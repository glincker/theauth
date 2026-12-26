import micromatch from "micromatch";
import type { GatewayPolicy } from "./types.js";

/** Rounds of percent-decoding looked at. A path that still changes after this many is refused. */
const MAX_DECODE_ROUNDS = 4;

const ENCODED_SLASH = /%(?:2f|5c)/i;

export interface PolicyMatchOptions {
	/** Match paths by exact case. Default false. */
	caseSensitive?: boolean;
	/** Accept percent-encoded slashes and backslashes. Default false: upstreams differ on where such a path splits. */
	allowEncodedSlashes?: boolean;
}

/** First policy whose path glob and method match the path exactly as given. The gateway enforces {@link matchPolicies}. */
export function matchPolicy(
	policies: GatewayPolicy[],
	pathname: string,
	method: string,
): GatewayPolicy | undefined {
	const verb = method.toUpperCase();
	const accepted = verb === "HEAD" ? ["HEAD", "GET"] : [verb];
	return firstMatch(policies, pathname === "" ? "/" : pathname, accepted, false);
}

/** Whether a caller must authenticate for this policy. Listed permissions or scopes always need a caller to check. */
export function policyRequiresAuth(policy: GatewayPolicy): boolean {
	if (policy.requiredPermissions?.length || policy.requiredScopes?.length) return true;
	return policy.public !== true && (policy.requireAuth ?? true);
}

/**
 * Policies that apply to a request. Upstreams differ in how they treat case, percent-encoding, repeated
 * slashes and dot segments, so the first match for every reading of the path is enforced. An open policy
 * applies only when no reading asks for authentication. An empty list means the default: a valid token.
 * Returns null for a path that is refused: encoded too many times to read, or holding an encoded
 * slash or backslash without `allowEncodedSlashes`.
 */
export function matchPolicies(
	policies: GatewayPolicy[],
	pathname: string,
	method: string,
	options: PolicyMatchOptions = {},
): GatewayPolicy[] | null {
	const readings = readPath(pathname, options.allowEncodedSlashes === true);
	if (!readings) return null;
	const folds = options.caseSensitive ? [false] : [false, true];
	const matched = new Set<GatewayPolicy>();
	let closed = false;
	// Upstreams answer HEAD with their GET handler, so both are read and the stricter holds.
	const verb = method.toUpperCase();
	const verbs = verb === "HEAD" ? ["HEAD", "GET"] : [verb];
	for (const nocase of folds) {
		for (const path of readings) {
			for (const accepted of verbs) {
				const policy = firstMatch(policies, path, [accepted], nocase);
				if (policy) matched.add(policy);
				// A HEAD with no policy of its own is covered by the GET reading.
				else if (accepted !== "HEAD") closed = true;
				// Many routers ignore a trailing slash. This reading can only add a stricter policy.
				if (path.length > 1 && path.endsWith("/")) {
					const bare = firstMatch(policies, path.slice(0, -1), [accepted], nocase);
					if (bare && policyRequiresAuth(bare)) matched.add(bare);
				}
			}
		}
	}
	const found = [...matched];
	const strict = found.filter(policyRequiresAuth);
	return closed || strict.length > 0 ? strict : found;
}

function firstMatch(
	policies: GatewayPolicy[],
	path: string,
	accepted: string[],
	nocase: boolean,
): GatewayPolicy | undefined {
	// Glob wildcards stop at a line break, so a decoded one is matched as an ordinary character.
	const line = path.replace(/[\n\r\u2028\u2029]/g, "_");
	const options = { dot: true, nocase };
	return policies.find(
		(policy) =>
			globsOf(policy).some((glob) => micromatch.isMatch(line, glob, options)) &&
			matchesMethod(policy.method, accepted),
	);
}

const globCache = new WeakMap<GatewayPolicy, string[]>();

/** The policy glob as written and percent-decoded, worked out once per policy. */
function globsOf(policy: GatewayPolicy): string[] {
	let globs = globCache.get(policy);
	if (!globs) {
		// A decoded character is literal, so glob syntax that was encoded stays escaped.
		const decoded = decode(policy.path, (char) => char.replace(/[*?[\]{}()!+@|\\]/g, "\\$&"));
		const written = [...new Set([policy.path, decoded])];
		// A protected `/admin/` also covers `/admin`. An open one is not widened.
		const bare = policyRequiresAuth(policy)
			? written.filter((g) => g.length > 1 && g.endsWith("/")).map((g) => g.slice(0, -1))
			: [];
		globs = [...written, ...bare];
		globCache.set(policy, globs);
	}
	return globs;
}

function readPath(pathname: string, allowEncodedSlashes: boolean): string[] | null {
	const readings = new Set<string>();
	const add = (path: string) => {
		readings.add(path);
		readings.add(normalise(path));
		// Some upstreams resolve dot segments before collapsing repeated slashes.
		readings.add(normalise(path, true));
		// Others only merge slashes and leave path parameters in place.
		readings.add(normalise(path, false, true));
	};
	let current = pathname === "" ? "/" : pathname;
	for (let round = 0; round <= MAX_DECODE_ROUNDS; round++) {
		if (!allowEncodedSlashes && ENCODED_SLASH.test(current)) return null;
		add(current);
		// Some upstreams decode inside a segment and leave an encoded slash as it is.
		add(
			decode(current, (char) => (char === "/" || char === "\\" ? encodeURIComponent(char) : char)),
		);
		const next = decode(current);
		if (next === current) return [...readings];
		current = next;
	}
	return null;
}

/** Percent-decode byte-wise. Bytes that are not valid UTF-8 become U+FFFD and do not block the rest. */
function decode(path: string, map: (char: string) => string = (char) => char): string {
	return path.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
		const bytes = Uint8Array.from(run.slice(1).split("%"), (hex) => Number.parseInt(hex, 16));
		return Array.from(new TextDecoder().decode(bytes), map).join("");
	});
}

/** Backslashes as slashes, path parameters dropped unless kept, repeated slashes collapsed, dot segments resolved. */
function normalise(input: string, keepEmpty = false, keepParams = false): string {
	let path = input;
	if (keepEmpty) {
		const kept: string[] = [];
		for (const raw of input.replace(/\\/g, "/").split("/").slice(1)) {
			const segment = raw.split(";")[0];
			if (segment === "..") kept.pop();
			else if (segment !== ".") kept.push(raw);
		}
		path = `/${kept.join("/")}${/\/\.{1,2}$/.test(input) ? "/" : ""}`;
	}
	const out: string[] = [];
	const segments = path.replace(/\\/g, "/").split("/");
	let last = "";
	for (const raw of segments) {
		last = keepParams ? raw : (raw.split(";")[0] ?? "");
		if (last === "..") out.pop();
		else if (last !== "" && last !== ".") out.push(last);
	}
	const trailing = out.length > 0 && (last === "" || last === "." || last === "..");
	return `/${out.join("/")}${trailing ? "/" : ""}`;
}

function matchesMethod(policyMethod: string | string[] | undefined, accepted: string[]): boolean {
	if (policyMethod === undefined) return true;
	return [policyMethod].flat().some((m) => accepted.includes(m.toUpperCase()));
}
