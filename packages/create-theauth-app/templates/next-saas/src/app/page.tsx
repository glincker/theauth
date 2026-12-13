import Link from "next/link";
import { currentUser } from "@/lib/session";
import { SignOutButton } from "./sign-out-button";

export default async function HomePage() {
	const user = await currentUser();

	return (
		<main className="page page-centered">
			<h1>__APP_NAME__</h1>
			<p className="muted">Built on TheAuth: agent-first auth for the modern web.</p>

			{user ? (
				<>
					<p className="muted">Signed in as {user.email}</p>
					<div className="actions">
						<Link href="/agents" className="button">
							My agents
						</Link>
						<SignOutButton />
					</div>
				</>
			) : (
				<div className="actions">
					<Link href="/sign-in" className="button">
						Sign in
					</Link>
					<Link href="/sign-up" className="button button-secondary">
						Create account
					</Link>
				</div>
			)}
		</main>
	);
}
