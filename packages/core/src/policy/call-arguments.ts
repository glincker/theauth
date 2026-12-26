/**
 * The argument record to authorize for a tool call. Every call has one, so argument patterns and approvals see what will run: a string or array is checked as `input`, no argument is `{}`.
 */
export function toCallArguments(value: unknown): Record<string, unknown> {
	if (value === undefined) return {};
	if (value !== null && typeof value === "object" && !Array.isArray(value)) {
		return value as Record<string, unknown>;
	}
	return { input: value };
}
