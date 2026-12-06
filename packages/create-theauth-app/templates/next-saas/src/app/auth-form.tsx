"use client";

import Link from "next/link";
import { type FormEvent, useState } from "react";
import { isRecord, postJson } from "@/lib/post-json";

export function AuthForm({ mode }: { mode: "sign-in" | "sign-up" }) {
	const isSignUp = mode === "sign-up";
	const [error, setError] = useState<string | null>(null);
	const [notice, setNotice] = useState<string | null>(null);
	const [busy, setBusy] = useState(false);
	const [showPassword, setShowPassword] = useState(false);

	async function submit(event: FormEvent<HTMLFormElement>) {
		event.preventDefault();
		const form = new FormData(event.currentTarget);
		setBusy(true);
		setError(null);
		const result = await postJson(`/api/auth/auth/email/${mode}`, {
			email: form.get("email"),
			password: form.get("password"),
			...(isSignUp && { name: form.get("name") }),
		});
		setBusy(false);
		if (!result.ok) {
			setError(result.message);
			return;
		}
		if (isRecord(result.body) && result.body["verificationRequired"] === true) {
			setNotice("Check your email to verify the address, then sign in.");
			return;
		}
		// The session is the httpOnly cookie the server just set. The token in the body is
		// not read or stored. A full navigation drops anything rendered while signed out.
		window.location.assign("/agents");
	}

	return (
		<main className="page">
			<h1>{isSignUp ? "Create account" : "Sign in"}</h1>

			{/* method="post" keeps the password out of the URL if the form submits before hydration. */}
			<form method="post" onSubmit={submit} className="form">
				{isSignUp && (
					<label htmlFor="name">
						Name
						<input id="name" name="name" type="text" autoComplete="name" />
					</label>
				)}
				<label htmlFor="email">
					Email
					<input
						id="email"
						name="email"
						type="email"
						autoComplete="username"
						spellCheck={false}
						required
					/>
				</label>
				<label htmlFor="password">
					Password
					<input
						id="password"
						name="password"
						type={showPassword ? "text" : "password"}
						autoComplete={isSignUp ? "new-password" : "current-password"}
						minLength={isSignUp ? 8 : undefined}
						maxLength={128}
						required
					/>
				</label>
				<label className="inline" htmlFor="show-password">
					<input
						id="show-password"
						type="checkbox"
						checked={showPassword}
						onChange={(event) => setShowPassword(event.target.checked)}
					/>
					Show password
				</label>
				<button type="submit" className="button" disabled={busy}>
					{isSignUp ? "Create account" : "Sign in"}
				</button>
				{error && (
					<p role="alert" className="error">
						{error}
					</p>
				)}
				{notice && <p role="status">{notice}</p>}
			</form>

			<p className="muted">
				{isSignUp ? "Already have an account? " : "No account yet? "}
				<Link href={isSignUp ? "/sign-in" : "/sign-up"}>
					{isSignUp ? "Sign in" : "Create one"}
				</Link>
			</p>
		</main>
	);
}
