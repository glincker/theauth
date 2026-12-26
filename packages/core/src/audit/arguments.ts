/**
 * Argument values as they may leave the call: secret-looking keys redacted and the size capped. The approval hash always covers the raw values.
 */

import { MAX_PARAMS_BYTES, scrub } from "../admin-api/validate.js";
import { stripReservedAuditKeys } from "./reserved.js";

export function redactArguments(
	args: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
	if (!args) return args;
	try {
		// Round trip first so Dates and toJSON values keep their serialized form.
		const clean = scrub(JSON.parse(JSON.stringify(args))) as Record<string, unknown>;
		const size = new TextEncoder().encode(JSON.stringify(clean)).length;
		return size > MAX_PARAMS_BYTES ? { truncated: true, bytes: size } : clean;
	} catch {
		return { unserializable: true };
	}
}

/** Caller arguments for an audit row: reserved keys removed, then redacted. */
export function auditArguments(
	args: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
	return redactArguments(stripReservedAuditKeys(args));
}
