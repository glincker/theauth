export type PostResult = { ok: true; body: unknown } | { ok: false; message: string };

export function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null;
}

function messageOf(body: unknown): string | null {
	if (!isRecord(body)) return null;
	const error = body["error"];
	if (typeof error === "string") return error;
	return isRecord(error) && typeof error["message"] === "string" ? error["message"] : null;
}

/** POST to the theAuth handler from the browser. The session cookie travels on its own. */
export async function postJson(path: string, payload: object = {}): Promise<PostResult> {
	try {
		const response = await fetch(path, {
			method: "POST",
			credentials: "same-origin",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify(payload),
		});
		const body: unknown = await response.json().catch(() => null);
		if (response.ok) return { ok: true, body };
		return { ok: false, message: messageOf(body) ?? `Request failed (${response.status})` };
	} catch {
		return { ok: false, message: "Network error" };
	}
}
