/**
 * ABAC primitives: resource/action matching, IP allowlist, time windows, rate limits, argument pattern validation. Extracted from the legacy permission/engine.ts so both the legacy authorize() and the new unified policy engine can share one implementation.
 */

import { and, eq, gte } from "drizzle-orm";
import type { Database } from "../db/database.js";
import { rateLimits } from "../db/schema.js";
import { singleUseFor } from "../db/store/for-database.js";
import type { DenialCode } from "../permission/codes.js";
import { codeForConstraint } from "../permission/codes.js";
import type { Permission, PermissionConstraints } from "../types.js";
import type { AttestationFacts } from "./attestation-constraint.js";
import { checkAttestationConstraint } from "./attestation-constraint.js";
import type { ResourceMatching } from "./resource-match.js";
import { matchColonResource, matchPathResource } from "./resource-match.js";

export interface ConstraintEvaluationInput {
	subjectId: string; // agent id used for rate-limit row keying; "" if subject has no agent
	resource: string;
	arguments?: Record<string, unknown>;
	ip?: string;
	/** Verified attestation facts of the calling device, from the device record, never from the request. Absent for agents and users, so an `attestation` constraint denies them. */
	attestation?: AttestationFacts;
}

export interface ConstraintResult {
	allowed: boolean;
	reason?: string;
	/** Set on every denial. */
	code?: DenialCode;
	/** True when the constraint holds the call for human approval (escalate, not deny). */
	needsApproval?: boolean;
}

/**
 * Match a resource pattern against a requested resource. Supports wildcards: "mcp:github:*", "tool:*", "*". The optional mode is `colon` (default) or `path`, see resource-match.ts.
 */
export function matchResource(
	pattern: string,
	resource: string,
	mode: ResourceMatching = "colon",
): boolean {
	return mode === "path"
		? matchPathResource(pattern, resource)
		: matchColonResource(pattern, resource);
}

/** Check if an action is allowed by a permission's actions list. */
export function matchAction(allowedActions: string[], requestedAction: string): boolean {
	return allowedActions.includes(requestedAction) || allowedActions.includes("*");
}

/** False for `{}` and for keys that restrict nothing. */
export function hasConstraints(constraints: PermissionConstraints | undefined): boolean {
	return Object.values(constraints ?? {}).some(
		(v) => v !== undefined && v !== false && !(Array.isArray(v) && v.length === 0),
	);
}

/** True when every address `inner` selects is also selected by `outer`. */
export function ipEntryCovers(outer: string, inner: string): boolean {
	if (outer === inner) return true;
	const [address = "", prefix = "32"] = inner.split("/");
	const innerPrefix = parsePrefix(prefix);
	const outerPrefix = parsePrefix(outer.split("/")[1] ?? "32");
	return outerPrefix <= innerPrefix && matchesIPEntry(outer, address);
}

/** One strict reading for narrowing and matching; NaN never compares true. */
function parsePrefix(text: string): number {
	return /^\d{1,2}$/.test(text) && Number(text) <= 32 ? Number(text) : Number.NaN;
}

function parseIPv4(ip: string): number | null {
	const parts = ip.split(".");
	if (parts.length !== 4) return null;
	let result = 0;
	for (const part of parts) {
		if (!/^\d{1,3}$/.test(part)) return null;
		const num = Number(part);
		if (num > 255) return null;
		result = (result << 8) | num;
	}
	return result >>> 0;
}

/** Parse "HH:MM" (00:00 to 23:59) into minutes of day, or null if malformed. */
function parseClock(value: unknown): number | null {
	if (typeof value !== "string") return null;
	const m = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(value);
	return m ? Number(m[1]) * 60 + Number(m[2]) : null;
}

function matchesIPEntry(entry: string, ip: string): boolean {
	const slashIndex = entry.indexOf("/");
	if (slashIndex === -1) {
		return entry === ip;
	}

	const cidrIp = entry.slice(0, slashIndex);
	const prefixLen = parsePrefix(entry.slice(slashIndex + 1));
	if (Number.isNaN(prefixLen)) return false;

	const entryNum = parseIPv4(cidrIp);
	const ipNum = parseIPv4(ip);
	if (entryNum === null || ipNum === null) return false;

	const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
	return (entryNum & mask) === (ipNum & mask);
}

/** Check whether an IP is in the allowlist (exact IPs or CIDR ranges). Exported for the legacy permission engine. */
export function isIPAllowed(allowlist: string[], ip: string): boolean {
	return allowlist.some((entry) => matchesIPEntry(entry, ip));
}

/** Validate request arguments against allowed regex patterns. All string-typed argument values must match every pattern, otherwise the request is denied. */
export function validateArgPatterns(
	patterns: string[],
	args: Record<string, unknown>,
): { valid: boolean; reason?: string } {
	const regexes: Array<{ pattern: string; regex: RegExp }> = [];
	for (const pattern of patterns) {
		// Compiled once per pattern. An invalid pattern fails closed.
		try {
			regexes.push({ pattern, regex: new RegExp(pattern) });
		} catch {
			return { valid: false, reason: `Invalid argument pattern "${pattern}"` };
		}
	}
	return walkArgs(regexes, args, "", 0);
}

const MAX_ARG_DEPTH = 32;

function walkArgs(
	regexes: Array<{ pattern: string; regex: RegExp }>,
	value: unknown,
	path: string,
	depth: number,
): { valid: boolean; reason?: string } {
	if (typeof value === "string") {
		for (const { pattern, regex } of regexes) {
			if (!regex.test(value)) {
				return {
					valid: false,
					reason: `Argument "${path}" does not match pattern "${pattern}"`,
				};
			}
		}
		return { valid: true };
	}
	if (value === null || typeof value !== "object") return { valid: true };
	if (depth >= MAX_ARG_DEPTH) {
		return { valid: false, reason: `Argument "${path}" is nested too deeply to validate` };
	}
	const children: Array<[string, unknown]> = Array.isArray(value)
		? value.map((v, i): [string, unknown] => [`${path}[${i}]`, v])
		: Object.entries(value).map(([k, v]): [string, unknown] => [path ? `${path}.${k}` : k, v]);
	for (const [childPath, child] of children) {
		const result = walkArgs(regexes, child, childPath, depth + 1);
		if (!result.valid) return result;
	}
	return { valid: true };
}

/**
 * Sliding-window rate limit check. Increments the per-agent counter as a side effect when the request is allowed. Skipped entirely when subjectId is empty (RBAC-only requests for human users do not consume agent quota).
 */
export async function checkRateLimit(
	db: Database,
	agentId: string,
	resource: string,
	maxCallsPerHour: number,
): Promise<ConstraintResult> {
	if (!agentId) {
		return { allowed: true };
	}

	const now = Date.now();
	const bucket = new Date(Math.floor(now / (5 * 60 * 1000)) * (5 * 60 * 1000));
	// One atomic reserve: bump the bucket, then sum. A read then write here let parallel calls all pass.
	const { allowed, total } = await singleUseFor(db).rateLimits.reserve({
		agentId,
		resource,
		bucket,
		since: new Date(now - 60 * 60 * 1000),
		max: maxCallsPerHour,
	});
	if (!allowed) {
		return {
			allowed: false,
			reason: rateLimitReason(total, maxCallsPerHour, resource),
			code: "rate_limited",
		};
	}

	return { allowed: true };
}

/** Message used when an hourly call budget is spent. Shared by the real and simulated paths. */
export function rateLimitReason(totalCalls: number, max: number, resource: string): string {
	return `Rate limit exceeded: ${totalCalls}/${max} calls per hour for resource "${resource}"`;
}

/** Find the first permission that grants `action` on `resource`. Shared by the real authorize path and the simulator so both pick the same rule. A `relation` cannot be evaluated here, so such a rule never grants, and one with constraints blocks later rules from skipping them. */
export function findMatchingPermission(
	permissions: Permission[],
	action: string,
	resource: string,
	mode: ResourceMatching = "colon",
): { permission: Permission; index: number } | null {
	for (const [index, permission] of permissions.entries()) {
		if (!matchResource(permission.resource, resource, mode)) continue;
		if (!matchAction(permission.actions, action)) continue;
		if (!permission.relation) return { permission, index };
		if (hasConstraints(permission.constraints)) return null;
	}
	return null;
}

/** Read the calls recorded in the last hour for an agent and resource. Read-only: unlike checkRateLimit it never increments the counter. */
export async function readRateUsage(
	db: Database,
	agentId: string,
	resource: string,
	now: Date = new Date(),
): Promise<number> {
	if (!agentId) return 0;
	const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);
	const rows = await db
		.select()
		.from(rateLimits)
		.where(
			and(
				eq(rateLimits.agentId, agentId),
				eq(rateLimits.resource, resource),
				gte(rateLimits.windowStart, oneHourAgo),
			),
		);
	return rows.reduce((sum, r) => sum + r.count, 0);
}

export type ConstraintName =
	| "maxCallsPerHour"
	| "allowedArgPatterns"
	| "requireApproval"
	| "timeWindow"
	| "ipAllowlist"
	| "attestation";

export interface ConstraintStep {
	constraint: ConstraintName;
	/** pass, fail, or approval (the constraint holds the call for a human) */
	outcome: "pass" | "fail" | "approval";
	detail: string;
	/** The value the constraint was evaluated against, when there is one. */
	observed?: unknown;
	/** The configured limit or rule. */
	configured?: unknown;
}

export interface ConstraintInspection {
	allowed: boolean;
	needsApproval: boolean;
	reason?: string;
	/** Set when the walk stopped on a failure. */
	code?: DenialCode;
	steps: ConstraintStep[];
}

export interface InspectOptions {
	now: Date;
	/** Calls already recorded this hour. Leave undefined to skip the rate step, which evaluateConstraints runs itself because it must also count the call. */
	rateUsage?: number;
}

/**
 * Evaluate every constraint without touching storage. Constraint order is rate limit, arg patterns, attestation, approval, time window, IP allowlist, and the walk stops at the first failure, exactly like evaluateConstraints.
 */
export function inspectConstraints(
	input: ConstraintEvaluationInput,
	constraints: PermissionConstraints,
	options: InspectOptions,
): ConstraintInspection {
	const steps: ConstraintStep[] = [];
	const stop = (
		step: ConstraintStep,
		reason: string | undefined,
		needsApproval = false,
	): ConstraintInspection => {
		steps.push(step);
		return {
			allowed: false,
			needsApproval,
			reason,
			code: codeForConstraint(step.constraint),
			steps,
		};
	};

	if (constraints.maxCallsPerHour != null && options.rateUsage !== undefined) {
		const max = constraints.maxCallsPerHour;
		const used = options.rateUsage;
		if (used >= max) {
			const reason = rateLimitReason(used, max, input.resource);
			return stop(
				{
					constraint: "maxCallsPerHour",
					outcome: "fail",
					detail: reason,
					observed: used,
					configured: max,
				},
				reason,
			);
		}
		steps.push({
			constraint: "maxCallsPerHour",
			outcome: "pass",
			detail: `${used}/${max} calls used this hour`,
			observed: used,
			configured: max,
		});
	}

	if (constraints.allowedArgPatterns?.length) {
		// A caller that sends no arguments cannot be checked, so it is denied. `{}` means none.
		const patternResult = input.arguments
			? validateArgPatterns(constraints.allowedArgPatterns, input.arguments)
			: {
					valid: false,
					reason: "Arguments are required to check the allowed argument patterns",
				};
		if (!patternResult.valid) {
			return stop(
				{
					constraint: "allowedArgPatterns",
					outcome: "fail",
					detail: patternResult.reason ?? "Argument pattern mismatch",
					observed: input.arguments,
					configured: constraints.allowedArgPatterns,
				},
				patternResult.reason,
			);
		}
		steps.push({
			constraint: "allowedArgPatterns",
			outcome: "pass",
			detail: "All string arguments match the allowed patterns",
			observed: input.arguments,
			configured: constraints.allowedArgPatterns,
		});
	}

	// Before the approval step: a human is never asked to approve what this device cannot do.
	if (constraints.attestation) {
		const check = checkAttestationConstraint(constraints.attestation, input.attestation);
		if (!check.ok) {
			return stop(
				{
					constraint: "attestation",
					outcome: "fail",
					detail: check.reason ?? "Attestation requirement not met",
					...(input.attestation && { observed: input.attestation }),
					configured: constraints.attestation,
				},
				check.reason,
			);
		}
		steps.push({
			constraint: "attestation",
			outcome: "pass",
			detail: "Device attestation meets the requirement",
			observed: input.attestation,
			configured: constraints.attestation,
		});
	}

	if (constraints.requireApproval) {
		const reason = "This action requires human approval before execution";
		return stop(
			{ constraint: "requireApproval", outcome: "approval", detail: reason, configured: true },
			reason,
			true,
		);
	}

	if (constraints.timeWindow) {
		// Server-local time: the window is evaluated against the process timezone
		// (getHours/getMinutes), not a per-agent or UTC clock. Both edges are
		// inclusive; start > end means an overnight window (e.g. 22:00 to 06:00).
		const hours = options.now.getHours();
		const minutes = options.now.getMinutes();
		const currentTime = `${String(hours).padStart(2, "0")}:${String(minutes).padStart(2, "0")}`;
		const { start, end } = constraints.timeWindow;
		const startMin = parseClock(start);
		const endMin = parseClock(end);
		const nowMin = hours * 60 + minutes;
		const inWindow =
			startMin !== null &&
			endMin !== null &&
			(startMin <= endMin
				? nowMin >= startMin && nowMin <= endMin
				: nowMin >= startMin || nowMin <= endMin);
		if (!inWindow) {
			const reason = `Action is only allowed between ${start} and ${end}`;
			return stop(
				{
					constraint: "timeWindow",
					outcome: "fail",
					detail: reason,
					observed: currentTime,
					configured: constraints.timeWindow,
				},
				reason,
			);
		}
		steps.push({
			constraint: "timeWindow",
			outcome: "pass",
			detail: `${currentTime} is inside ${start} to ${end}`,
			observed: currentTime,
			configured: constraints.timeWindow,
		});
	}

	if (constraints.ipAllowlist && constraints.ipAllowlist.length > 0) {
		if (!input.ip) {
			const reason =
				"IP_NOT_ALLOWED: No IP address provided; resource requires an IP allowlist match";
			return stop(
				{
					constraint: "ipAllowlist",
					outcome: "fail",
					detail: reason,
					configured: constraints.ipAllowlist,
				},
				reason,
			);
		}
		if (!isIPAllowed(constraints.ipAllowlist, input.ip)) {
			const reason = `IP_NOT_ALLOWED: IP "${input.ip}" is not in the allowlist for this resource`;
			return stop(
				{
					constraint: "ipAllowlist",
					outcome: "fail",
					detail: reason,
					observed: input.ip,
					configured: constraints.ipAllowlist,
				},
				reason,
			);
		}
		steps.push({
			constraint: "ipAllowlist",
			outcome: "pass",
			detail: `IP "${input.ip}" is in the allowlist`,
			observed: input.ip,
			configured: constraints.ipAllowlist,
		});
	}

	return { allowed: true, needsApproval: false, steps };
}

/**
 * Evaluate every constraint on a permission. Returns the first failure, or { allowed: true } if all pass. Constraint order: rate limit, arg patterns, attestation, approval, time window, IP allowlist.
 * The rate limit step records the call; everything after it is delegated to inspectConstraints so the simulator evaluates the same rules.
 */
export async function evaluateConstraints(
	db: Database,
	input: ConstraintEvaluationInput,
	constraints: PermissionConstraints,
): Promise<ConstraintResult> {
	if (constraints.maxCallsPerHour != null) {
		const rateResult = await checkRateLimit(
			db,
			input.subjectId,
			input.resource,
			constraints.maxCallsPerHour,
		);
		if (!rateResult.allowed) {
			return rateResult;
		}
	}

	const inspection = inspectConstraints(input, constraints, { now: new Date() });
	return inspection.allowed
		? { allowed: true }
		: {
				allowed: false,
				reason: inspection.reason,
				code: inspection.code,
				needsApproval: inspection.needsApproval,
			};
}

/**
 * Returns true when the constraint result depends on per-call state or input, so the decision must NOT be cached:
 * - maxCallsPerHour: counter changes every call
 * - timeWindow: result flips at window boundaries
 * - allowedArgPatterns: result depends on context.arguments, which are not part of the cache key. Caching could otherwise let safe-args permits serve unsafe-args requests.
 */
export function isCacheUnsafe(constraints?: PermissionConstraints): boolean {
	if (!constraints) return false;
	return (
		constraints.maxCallsPerHour != null ||
		Boolean(constraints.timeWindow) ||
		Boolean(constraints.attestation) ||
		(Array.isArray(constraints.allowedArgPatterns) && constraints.allowedArgPatterns.length > 0)
	);
}
