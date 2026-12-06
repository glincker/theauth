"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, useState } from "react";
import { AGENT_PERMISSION } from "@/lib/permissions";
import { isRecord, postJson } from "@/lib/post-json";

function tokenOf(body: unknown): string | null {
	if (!isRecord(body) || !isRecord(body["data"])) return null;
	const token = body["data"]["token"];
	return typeof token === "string" && token ? token : null;
}

export function CreateAgentForm({ ownerId }: { ownerId: string }) {
	const router = useRouter();
	const [error, setError] = useState<string | null>(null);
	const [token, setToken] = useState<string | null>(null);
	const [busy, setBusy] = useState(false);

	async function submit(event: FormEvent<HTMLFormElement>) {
		event.preventDefault();
		const form = event.currentTarget;
		setBusy(true);
		setError(null);
		setToken(null);
		// The server rejects an ownerId other than the signed-in user's.
		const result = await postJson("/api/auth/agents", {
			ownerId,
			name: new FormData(form).get("name"),
			type: "autonomous",
			permissions: [AGENT_PERMISSION],
		});
		setBusy(false);
		if (!result.ok) {
			setError(result.message);
			return;
		}
		form.reset();
		setToken(tokenOf(result.body));
		router.refresh();
	}

	return (
		<form method="post" onSubmit={submit} className="form">
			<label htmlFor="agent-name">
				Agent name
				<input id="agent-name" name="name" type="text" autoComplete="off" required />
			</label>
			<button type="submit" className="button" disabled={busy}>
				Create agent
			</button>
			{error && (
				<p role="alert" className="error">
					{error}
				</p>
			)}
			{token && (
				<label htmlFor="agent-token">
					Agent token. It is shown only once, so copy it now.
					<input id="agent-token" type="text" readOnly value={token} />
				</label>
			)}
		</form>
	);
}
