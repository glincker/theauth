import Link from "next/link";
import { redirect } from "next/navigation";
import { currentUser } from "@/lib/session";
import { getTheAuth } from "@/lib/theauth";
import { SignOutButton } from "../sign-out-button";
import { CreateAgentForm } from "./create-agent-form";

export default async function AgentsPage() {
	const user = await currentUser();
	if (!user) redirect("/sign-in");

	const theauth = await getTheAuth();
	// Filter by the session's user id, never by a value from the URL or the browser.
	const agents = await theauth.agent.list({ userId: user.id });

	return (
		<main className="page">
			<div className="actions">
				<Link href="/" className="button button-secondary">
					Home
				</Link>
				<SignOutButton />
			</div>
			<h1>Your agents</h1>
			<p className="muted">Signed in as {user.email}</p>

			<CreateAgentForm ownerId={user.id} />

			{agents.length === 0 ? (
				<p className="muted">No agents yet.</p>
			) : (
				<ul className="list">
					{agents.map((agent) => (
						<li key={agent.id}>
							<span>
								<strong>{agent.name}</strong> <span className="muted">{agent.type}</span>
							</span>
							<span className="muted">{agent.status}</span>
						</li>
					))}
				</ul>
			)}
		</main>
	);
}
