"use client";

import { useState } from "react";
import { postJson } from "@/lib/post-json";

export function SignOutButton() {
	const [error, setError] = useState<string | null>(null);

	async function signOut() {
		const result = await postJson("/api/auth/auth/sign-out");
		if (result.ok) window.location.assign("/");
		else setError(result.message);
	}

	return (
		<>
			<button type="button" className="button button-secondary" onClick={signOut}>
				Sign out
			</button>
			{error && (
				<p role="alert" className="error">
					{error}
				</p>
			)}
		</>
	);
}
