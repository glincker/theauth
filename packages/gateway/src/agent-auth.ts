import type { TheAuth } from "@glinr/theauth";
import type { AgentConfirmation } from "@glinr/theauth/agent";
import { confirmationVerdict } from "@glinr/theauth/agent";
import { agentCredentialOf } from "@glinr/theauth/http";
import type { ResolvedIdentity } from "./types.js";

export type AgentAuthResult =
	| { ok: true; identity: ResolvedIdentity | null }
	/** The token is known but its key or certificate was not proven. */
	| { ok: false; response: Response };

function refuse(theauth: TheAuth, message: string): Response {
	const scheme = theauth.agentConfirmation?.config.dpop ? "DPoP" : "Bearer";
	return new Response(JSON.stringify({ error: { code: "UNAUTHORIZED", message } }), {
		status: 401,
		headers: {
			"Content-Type": "application/json",
			"WWW-Authenticate": `${scheme} error="invalid_token", error_description="${message}"`,
		},
	});
}

/**
 * Resolve the agent token on a request. A token bound to a key or certificate (`cnf`) counts only with its
 * proof, on every policy: the token alone is not a credential.
 */
export async function authenticateAgent(
	theauth: TheAuth,
	request: Request,
): Promise<AgentAuthResult> {
	const credential = agentCredentialOf(request);
	if (!credential) return { ok: true, identity: null };
	const { token, scheme } = credential;
	const agent = await theauth.agent.validateToken(token);
	if (!agent) return { ok: true, identity: null };

	const verifier = theauth.agentConfirmation;
	let confirmation: AgentConfirmation | undefined;
	if (verifier) {
		const proved = await verifier.verify(request, token, scheme);
		if (!proved.ok) return { ok: false, response: proved.response };
		confirmation = proved.confirmation;
	}
	const unbound = verifier?.config.required === true && !agent.cnf;
	if (unbound || confirmationVerdict(agent.cnf, confirmation) !== "ok") {
		return { ok: false, response: refuse(theauth, "Proof of possession required") };
	}
	return {
		ok: true,
		identity: {
			agentId: agent.id,
			ownerId: agent.ownerId,
			token,
			kind: "agent-token",
			...(confirmation ? { confirmation } : {}),
		},
	};
}
