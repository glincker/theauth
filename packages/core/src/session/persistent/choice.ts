/** Reads a bounded copy of the body and the explicit remember choice in it or in the query. */

const FIELDS = ["remember", "rememberMe"] as const;
const BODY_LIMIT = 64 * 1024;

function parseChoice(value: unknown): boolean | undefined {
	if (typeof value === "boolean") return value;
	if (typeof value !== "string") return undefined;
	const text = value.trim().toLowerCase();
	if (["1", "true", "on", "yes"].includes(text)) return true;
	if (["0", "false", "off", "no"].includes(text)) return false;
	return undefined;
}

function fromFields(read: (field: string) => unknown): boolean | undefined {
	for (const field of FIELDS) {
		const choice = parseChoice(read(field));
		if (choice !== undefined) return choice;
	}
	return undefined;
}

/** The body text of a clone, or null when it is larger than the limit. The request stays readable. */
async function peekBody(request: Request): Promise<string | null> {
	if (Number(request.headers.get("content-length") ?? 0) > BODY_LIMIT) return null;
	const reader = request.clone().body?.getReader();
	if (!reader) return null;
	const decoder = new TextDecoder();
	let text = "";
	let size = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) return text + decoder.decode();
		size += value.byteLength;
		if (size > BODY_LIMIT) {
			// Not awaited: a cancelled tee branch only settles once the other branch ends too.
			void reader.cancel().catch(() => undefined);
			return null;
		}
		text += decoder.decode(value, { stream: true });
	}
}

export type RequestFields = Record<string, unknown>;

/** The fields of a JSON or form body, read from a clone. Empty when there is none to read. */
export async function bodyFields(request: Request): Promise<RequestFields> {
	if (request.method === "GET" || request.method === "HEAD") return {};
	const type = (request.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
	const json = type === "application/json";
	if (!json && type !== "application/x-www-form-urlencoded") return {};
	try {
		const text = await peekBody(request);
		if (text === null) return {};
		if (!json) return Object.fromEntries(new URLSearchParams(text));
		const body: unknown = JSON.parse(text);
		return typeof body === "object" && body !== null ? (body as RequestFields) : {};
	} catch {
		// A malformed body is the handler's to report.
		return {};
	}
}

export function explicitChoice(request: Request, body: RequestFields): boolean | undefined {
	const query = new URL(request.url).searchParams;
	return fromFields((f) => query.get(f)) ?? fromFields((f) => body[f]);
}
