/** A stand-in for a browser: keeps cookies and sends an Origin header, all in memory. */

export interface Reply {
	status: number;
	body: unknown;
	/** Cookies this response set, by name. */
	set: Record<string, string>;
}

export interface Browser {
	cookies: Map<string, string>;
	send(method: string, path: string, body?: unknown): Promise<Reply>;
}

export function createBrowser(
	origin: string,
	handle: (request: Request) => Promise<Response>,
): Browser {
	const cookies = new Map<string, string>();
	return {
		cookies,
		async send(method, path, body) {
			const headers = new Headers({ origin });
			if (cookies.size > 0) {
				headers.set("cookie", [...cookies].map(([k, v]) => `${k}=${v}`).join("; "));
			}
			if (body !== undefined) headers.set("content-type", "application/json");
			const response = await handle(
				new Request(`${origin}/api/theauth${path}`, {
					method,
					headers,
					...(body !== undefined && { body: JSON.stringify(body) }),
				}),
			);
			const set: Record<string, string> = {};
			for (const header of response.headers.getSetCookie()) {
				const pair = header.split(";", 1)[0] ?? "";
				const name = pair.slice(0, pair.indexOf("="));
				const value = pair.slice(name.length + 1);
				if (value) {
					cookies.set(name, value);
					set[name] = value;
				} else cookies.delete(name);
			}
			const text = await response.text();
			return { status: response.status, body: text ? (JSON.parse(text) as unknown) : null, set };
		},
	};
}
