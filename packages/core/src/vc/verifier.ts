/**
 * W3C Verifiable Credential verification for TheAuth.
 * Verifies credentials in both JWT and JSON-LD formats. Extracts TheAuth-specific permissions from verified credentials.
 */

import { compactVerify, importJWK, errors as joseErrors, jwtVerify } from "jose";
import { keyMatchesDidKey } from "../did/key-method.js";
import type { Result, TheAuthError } from "../mcp/types.js";
import type {
	CredentialFormat,
	ExtractedPermissions,
	VCVerifierConfig,
	VerifiableCredential,
	VerifiablePresentation,
	VerifiedCredential,
	VerifiedPresentation,
	VerifyPresentationOptions,
} from "./types.js";
import { VerifiableCredentialSchema, VerifiablePresentationSchema } from "./types.js";

function makeError(code: string, message: string, details?: Record<string, unknown>): TheAuthError {
	return { code, message, ...(details !== undefined ? { details } : {}) };
}

function getIssuerString(issuer: string | { id: string; name?: string }): string {
	if (typeof issuer === "string") return issuer;
	return issuer.id;
}

export interface VCVerifier {
	/** Verify a single credential (JWT string or JSON-LD object) */
	verifyCredential(
		vc: string | VerifiableCredential,
		publicKeyJwk?: JsonWebKey,
	): Promise<Result<VerifiedCredential>>;
	/** Verify a presentation. `publicKeyJwk` is the holder's key and checks the presentation only. */
	verifyPresentation(
		vp: string | VerifiablePresentation,
		publicKeyJwk?: JsonWebKey,
		options?: VerifyPresentationOptions,
	): Promise<Result<VerifiedPresentation>>;
	/** Extract TheAuth permissions from a verified credential */
	extractPermissions(vc: VerifiableCredential): ExtractedPermissions;
}

/**
 * Create a VC verifier that checks signatures, expiry, and revocation.
 * The verifier accepts both JWT-encoded and JSON-LD credentials.
 */
export function createVCVerifier(config: VCVerifierConfig = {}): VCVerifier {
	const { resolveDidKey, checkRevocationStatus } = config;

	async function resolveKey(did: string, providedKey?: JsonWebKey): Promise<Result<JsonWebKey>> {
		if (providedKey) {
			// A did:key names its own key, so no other key can speak for it.
			if (did.startsWith("did:key:") && !keyMatchesDidKey(did, providedKey)) {
				return {
					success: false,
					error: makeError("VC_KEY_MISMATCH", `The key does not belong to ${did}`),
				};
			}
			return { success: true, data: providedKey };
		}

		if (resolveDidKey) {
			const resolved = await resolveDidKey(did);
			if (resolved) {
				return { success: true, data: resolved };
			}
		}

		return {
			success: false,
			error: makeError("VC_KEY_NOT_FOUND", `Could not resolve public key for DID: ${did}`),
		};
	}

	/** Whether a caller-passed key is the DID's own. "unproven" when the DID cannot be resolved. */
	async function bindKey(
		did: string,
		providedKey?: JsonWebKey,
	): Promise<"bound" | "mismatch" | "unproven"> {
		if (!providedKey) return "bound";
		if (did.startsWith("did:key:")) {
			return keyMatchesDidKey(did, providedKey) ? "bound" : "mismatch";
		}
		let known: JsonWebKey | null = null;
		try {
			known = resolveDidKey ? await resolveDidKey(did) : null;
		} catch {
			return "unproven";
		}
		if (!known) return "unproven";
		const same =
			known.kty === providedKey.kty && known.crv === providedKey.crv && known.x === providedKey.x;
		return same ? "bound" : "mismatch";
	}

	async function verifyJwtCredential(
		jwt: string,
		providedKey?: JsonWebKey,
	): Promise<Result<VerifiedCredential>> {
		try {
			// Decode the header to get the kid, then resolve the key
			const parts = jwt.split(".");
			if (parts.length !== 3) {
				return {
					success: false,
					error: makeError("VC_INVALID_JWT", "JWT must have three parts"),
				};
			}

			// First pass: decode without verification to extract issuer
			const payloadB64 = parts[1];
			if (!payloadB64) {
				return {
					success: false,
					error: makeError("VC_INVALID_JWT", "JWT payload is missing"),
				};
			}
			const rawPayload = JSON.parse(
				new TextDecoder().decode(
					Uint8Array.from(atob(payloadB64.replace(/-/g, "+").replace(/_/g, "/")), (c) =>
						c.charCodeAt(0),
					),
				),
			) as Record<string, unknown>;

			const issuerDid = typeof rawPayload.iss === "string" ? rawPayload.iss : null;
			if (!issuerDid) {
				return {
					success: false,
					error: makeError("VC_NO_ISSUER", "JWT has no iss claim"),
				};
			}

			const keyResult = await resolveKey(issuerDid, providedKey);
			if (!keyResult.success) return keyResult;

			const publicKey = await importJWK(keyResult.data, "EdDSA");
			const { payload } = await jwtVerify(jwt, publicKey);

			const vcClaim = payload.vc as Record<string, unknown> | undefined;
			if (!vcClaim) {
				return {
					success: false,
					error: makeError("VC_MISSING_VC_CLAIM", "JWT does not contain a vc claim"),
				};
			}

			// Reconstruct the full credential from the JWT claims
			const credential: VerifiableCredential = {
				...(vcClaim as unknown as VerifiableCredential),
				issuer: issuerDid,
			};

			const parsed = VerifiableCredentialSchema.safeParse(credential);
			if (!parsed.success) {
				return {
					success: false,
					error: makeError("VC_INVALID_CREDENTIAL", "Credential does not match W3C schema", {
						issues: parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`),
					}),
				};
			}

			const claimedExpiry =
				parsed.data.expirationDate !== undefined ? new Date(parsed.data.expirationDate) : null;
			if (
				(payload.exp && payload.exp < Math.floor(Date.now() / 1000)) ||
				(claimedExpiry && !(claimedExpiry > new Date()))
			) {
				return {
					success: false,
					error: makeError("VC_EXPIRED", "Credential has expired"),
				};
			}

			if (parsed.data.credentialStatus && checkRevocationStatus) {
				const revoked = await checkRevocationStatus(parsed.data.credentialStatus);
				if (revoked) {
					return {
						success: false,
						error: makeError("VC_REVOKED", "Credential has been revoked"),
					};
				}
			}

			return {
				success: true,
				data: {
					credential: parsed.data,
					format: "jwt" as CredentialFormat,
					issuer: issuerDid,
					issuedAt: new Date((payload.iat ?? 0) * 1000),
					expiresAt: payload.exp ? new Date(payload.exp * 1000) : claimedExpiry,
					...(parsed.data.credentialStatus && !checkRevocationStatus
						? { revocationUnchecked: true }
						: {}),
				},
			};
		} catch (err) {
			// Distinguish between expiry and other errors
			if (err instanceof joseErrors.JWTExpired) {
				return {
					success: false,
					error: makeError("VC_EXPIRED", "Credential has expired"),
				};
			}
			return {
				success: false,
				error: makeError(
					"VC_VERIFY_FAILED",
					err instanceof Error ? err.message : "Failed to verify JWT credential",
				),
			};
		}
	}

	async function verifyJsonLdCredential(
		vc: VerifiableCredential,
		providedKey?: JsonWebKey,
	): Promise<Result<VerifiedCredential>> {
		const parsed = VerifiableCredentialSchema.safeParse(vc);
		if (!parsed.success) {
			return {
				success: false,
				error: makeError("VC_INVALID_CREDENTIAL", "Credential does not match W3C schema", {
					issues: parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`),
				}),
			};
		}

		const credential = parsed.data;

		if (!credential.proof) {
			return {
				success: false,
				error: makeError("VC_NO_PROOF", "JSON-LD credential has no embedded proof"),
			};
		}

		if (!credential.proof.jws) {
			return {
				success: false,
				error: makeError("VC_NO_JWS", "Proof does not contain a JWS value"),
			};
		}

		const issuerDid = getIssuerString(credential.issuer);

		const keyResult = await resolveKey(issuerDid, providedKey);
		if (!keyResult.success) return keyResult;

		try {
			const publicKey = await importJWK(keyResult.data, "EdDSA");

			const { payload } = await compactVerify(credential.proof.jws, publicKey);

			// Compare signed content against current credential (minus proof)
			const { proof: _proof, ...vcWithoutProof } = credential;
			const signedContent = new TextDecoder().decode(payload);
			const currentContent = JSON.stringify(vcWithoutProof);

			if (signedContent !== currentContent) {
				return {
					success: false,
					error: makeError("VC_TAMPERED", "Credential content does not match the signed payload"),
				};
			}

			if (credential.expirationDate !== undefined) {
				// An unparseable date compares false, so it counts as expired.
				if (!(new Date(credential.expirationDate) > new Date())) {
					return {
						success: false,
						error: makeError("VC_EXPIRED", "Credential has expired"),
					};
				}
			}

			if (credential.credentialStatus && checkRevocationStatus) {
				const revoked = await checkRevocationStatus(credential.credentialStatus);
				if (revoked) {
					return {
						success: false,
						error: makeError("VC_REVOKED", "Credential has been revoked"),
					};
				}
			}

			return {
				success: true,
				data: {
					credential,
					format: "json-ld" as CredentialFormat,
					issuer: issuerDid,
					issuedAt: new Date(credential.issuanceDate),
					expiresAt: credential.expirationDate ? new Date(credential.expirationDate) : null,
					...(credential.credentialStatus && !checkRevocationStatus
						? { revocationUnchecked: true }
						: {}),
				},
			};
		} catch (err) {
			return {
				success: false,
				error: makeError(
					"VC_VERIFY_FAILED",
					err instanceof Error ? err.message : "Failed to verify JSON-LD credential",
				),
			};
		}
	}

	async function verifyCredential(
		vc: string | VerifiableCredential,
		publicKeyJwk?: JsonWebKey,
	): Promise<Result<VerifiedCredential>> {
		if (typeof vc === "string") {
			return verifyJwtCredential(vc, publicKeyJwk);
		}
		return verifyJsonLdCredential(vc, publicKeyJwk);
	}

	async function verifyPresentation(
		vp: string | VerifiablePresentation,
		publicKeyJwk?: JsonWebKey,
		options: VerifyPresentationOptions = {},
	): Promise<Result<VerifiedPresentation>> {
		let presentation: VerifiablePresentation;
		// The DID whose key signed the presentation; null while unproven.
		let signer: string | null = null;
		const refuse = (code: string, message: string): Result<never> => ({
			success: false,
			error: makeError(code, message),
		});

		if (typeof vp === "string") {
			try {
				const parts = vp.split(".");
				if (parts.length !== 3 || !parts[1]) {
					return {
						success: false,
						error: makeError("VC_INVALID_JWT", "Presentation JWT must have three parts"),
					};
				}

				const payloadB64 = parts[1];
				const rawPayload = JSON.parse(
					new TextDecoder().decode(
						Uint8Array.from(atob(payloadB64.replace(/-/g, "+").replace(/_/g, "/")), (c) =>
							c.charCodeAt(0),
						),
					),
				) as Record<string, unknown>;

				const issuerDid = typeof rawPayload.iss === "string" ? rawPayload.iss : null;
				if (!issuerDid) {
					return {
						success: false,
						error: makeError("VC_NO_ISSUER", "Presentation JWT has no iss claim"),
					};
				}

				const binding = await bindKey(issuerDid, publicKeyJwk);
				if (binding === "mismatch") {
					return refuse("VC_HOLDER_MISMATCH", "The key does not belong to the presentation iss");
				}

				const keyResult = await resolveKey(issuerDid, publicKeyJwk);
				if (!keyResult.success) return keyResult;

				const publicKey = await importJWK(keyResult.data, "EdDSA");
				const { payload } = await jwtVerify(vp, publicKey);

				const vpClaim = payload.vp as Record<string, unknown> | undefined;
				if (!vpClaim) {
					return {
						success: false,
						error: makeError("VC_MISSING_VP_CLAIM", "JWT does not contain a vp claim"),
					};
				}

				const audiences = [payload.aud ?? []].flat();
				// A presentation bound to an audience is refused when the caller names none.
				if (
					options.audience === undefined
						? payload.aud !== undefined
						: !audiences.includes(options.audience)
				) {
					return refuse("VC_AUDIENCE_MISMATCH", "Presentation is not for this audience");
				}
				if (options.nonce !== undefined && payload.nonce !== options.nonce) {
					return refuse("VC_NONCE_MISMATCH", "Presentation nonce does not match");
				}

				presentation = vpClaim as unknown as VerifiablePresentation;
				if (presentation.holder !== undefined && presentation.holder !== issuerDid) {
					return refuse("VC_HOLDER_MISMATCH", "holder is not the presentation signer");
				}
				signer = binding === "bound" ? issuerDid : null;
			} catch (err) {
				return {
					success: false,
					error: makeError(
						"VC_VERIFY_FAILED",
						err instanceof Error ? err.message : "Failed to verify presentation JWT",
					),
				};
			}
		} else {
			presentation = vp;
			if (options.audience !== undefined || options.nonce !== undefined) {
				return refuse("VC_UNBOUND", "audience and nonce can only be checked on a JWT presentation");
			}
			const { proof, ...body } = vp;
			const holder = vp.holder;
			if (proof?.jws && holder) {
				const binding = await bindKey(holder, publicKeyJwk);
				if (binding === "mismatch") {
					return refuse("VC_HOLDER_MISMATCH", "The key does not belong to the holder");
				}
				const keyResult = await resolveKey(holder, publicKeyJwk);
				if (keyResult.success) {
					try {
						const key = await importJWK(keyResult.data, "EdDSA");
						const { payload } = await compactVerify(proof.jws, key);
						if (new TextDecoder().decode(payload) !== JSON.stringify(body)) {
							return refuse("VC_TAMPERED", "Presentation does not match the signed payload");
						}
					} catch (err) {
						return refuse(
							"VC_VERIFY_FAILED",
							err instanceof Error ? err.message : "Failed to verify presentation proof",
						);
					}
					signer = binding === "bound" ? holder : null;
				}
			}
		}

		const parsed = VerifiablePresentationSchema.safeParse(presentation);
		if (!parsed.success) {
			return {
				success: false,
				error: makeError("VC_INVALID_PRESENTATION", "Presentation does not match W3C schema", {
					issues: parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`),
				}),
			};
		}

		// Verify each credential in the presentation
		const verifiedCredentials: VerifiedCredential[] = [];
		for (const vc of parsed.data.verifiableCredential) {
			// The holder's key counts for a credential only when the issuer DID is that very key.
			const issuerDid = typeof vc === "string" ? null : getIssuerString(vc.issuer);
			const issuerKey =
				options.issuerKeyJwk ??
				(issuerDid && publicKeyJwk && keyMatchesDidKey(issuerDid, publicKeyJwk)
					? publicKeyJwk
					: undefined);
			const result = await verifyCredential(vc, issuerKey);
			if (!result.success) {
				return {
					success: false,
					error: makeError(
						"VC_PRESENTATION_CREDENTIAL_INVALID",
						`Failed to verify credential in presentation: ${result.error.message}`,
						{ originalError: result.error },
					),
				};
			}
			verifiedCredentials.push(result.data);
		}

		return {
			success: true,
			data: {
				presentation: parsed.data,
				credentials: verifiedCredentials,
				holder: signer,
			},
		};
	}

	function extractPermissions(vc: VerifiableCredential): ExtractedPermissions {
		const subject = vc.credentialSubject;
		return {
			agentId: subject.agentId ?? subject.id ?? null,
			permissions: subject.permissions ?? [],
			trustLevel: subject.trustLevel ?? null,
			delegationScope: subject.delegationScope ?? [],
		};
	}

	return {
		verifyCredential,
		verifyPresentation,
		extractPermissions,
	};
}
