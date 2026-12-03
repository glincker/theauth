/** Reads an explicit remember choice from the query or a bounded copy of the body. */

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

async function fromBody(request: Request): Promise<boolean | undefined> {
	if (request.method === "GET" || request.method === "HEAD") return undefined;
	const type = (request.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
	const json = type === "application/json";
	if (!json && type !== "application/x-www-form-urlencoded") return undefined;
	try {
		const text = await peekBody(request);
		if (text === null) return undefined;
		if (!json) {
			const form = new URLSearchParams(text);
			return fromFields((f) => form.get(f));
		}
		const body: unknown = JSON.parse(text);
		if (typeof body !== "object" || body === null) return undefined;
		return fromFields((f) => (body as Record<string, unknown>)[f]);
	} catch {
		// A malformed body is the handler's to report.
		return undefined;
	}
}

export async function explicitChoice(request: Request): Promise<boolean | undefined> {
	const query = new URL(request.url).searchParams;
	return fromFields((f) => query.get(f)) ?? (await fromBody(request));
}
