import { z } from "zod";
import { InputSourcesSchema } from "../audit/provenance-wire.js";
import { PermissionSchema } from "../http/schemas.js";

const GroupsSchema = z.array(z.string().min(1).max(64)).max(32);
const NameSchema = z.string().min(1).max(128);
const HardwareIdSchema = z.string().min(1).max(128);

const PublicJwkSchema = z
	.object({ kty: z.string(), crv: z.string(), x: z.string(), y: z.string().optional() })
	.passthrough()
	.describe("Public EC P-256, EC P-384 or OKP Ed25519 key. Private members are refused.");

export const DeviceCredentialInputSchema = z.discriminatedUnion("kind", [
	z.object({ kind: z.literal("psk") }),
	z.object({ kind: z.literal("jwk"), jwk: PublicJwkSchema }),
	z.object({
		kind: z.literal("x509"),
		thumbprint: z
			.string()
			.describe("x5t#S256: base64url SHA-256 of the DER certificate (RFC 8705)"),
	}),
]);

export const RegisterDeviceSchema = z.object({
	ownerId: z.string().min(1),
	name: NameSchema,
	kind: z.string().max(64).optional(),
	hardwareId: HardwareIdSchema.optional(),
	groups: GroupsSchema.optional(),
	permissions: z.array(PermissionSchema).optional(),
	metadata: z.record(z.string(), z.unknown()).optional(),
	expiresAt: z.coerce.date().optional(),
	credential: DeviceCredentialInputSchema.optional(),
});

export const UpdateDeviceSchema = z.object({
	name: NameSchema.optional(),
	kind: z.string().max(64).optional(),
	groups: GroupsSchema.optional(),
	permissions: z.array(PermissionSchema).optional(),
	metadata: z.record(z.string(), z.unknown()).optional(),
});

export const DeviceReasonSchema = z.object({ reason: z.string().max(500).optional() });

export const EnrollmentTokenInputSchema = z.object({
	ownerId: z.string().min(1),
	kind: z.enum(["claim", "bulk"]),
	maxUses: z.number().int().positive().optional(),
	ttlSeconds: z.number().int().positive().optional(),
	permissions: z.array(PermissionSchema).optional(),
	groups: GroupsSchema.optional(),
	deviceKind: z.string().max(64).optional(),
	deviceTtlSeconds: z.number().int().positive().optional(),
});

export const EnrollDeviceSchema = z.object({
	token: z.string().min(1).max(128),
	name: NameSchema,
	hardwareId: HardwareIdSchema.optional(),
	credential: DeviceCredentialInputSchema,
	evidence: z.string().min(1).max(16_384).optional(),
	nonce: z.string().min(1).max(128).optional(),
	metadata: z.record(z.string(), z.unknown()).optional(),
});

export const TpmActivationRequestSchema = z.object({
	ekPublic: z
		.string()
		.min(1)
		.max(4096)
		.describe("Endorsement key, TPMT_PUBLIC or TPM2B_PUBLIC as base64url"),
	akPublic: z
		.string()
		.min(1)
		.max(4096)
		.describe("Attestation key, TPMT_PUBLIC or TPM2B_PUBLIC as base64url"),
	nonce: z
		.string()
		.min(1)
		.max(128)
		.describe("A live nonce from POST /device/attestation-nonce. Not spent here."),
});

export const TpmActivationSchema = z.object({
	activationId: z.string().describe("Send back inside the enrollment evidence as activation.id"),
	credentialBlob: z
		.string()
		.describe("TPM2B_ID_OBJECT, the credentialBlob input of TPM2_ActivateCredential (base64url)"),
	encryptedSecret: z
		.string()
		.describe("TPM2B_ENCRYPTED_SECRET, the secret input of TPM2_ActivateCredential (base64url)"),
});

export const DeviceAuthorizeSchema = z.object({
	action: z.string().min(1),
	resource: z.string().min(1),
	arguments: z.record(z.string(), z.unknown()).optional(),
	approvalId: z.string().min(1).optional(),
	inputs: InputSourcesSchema.optional(),
});

export const BundleRequestSchema = z.object({
	ttlSeconds: z.number().int().positive().optional(),
});

// Response shapes, used by the OpenAPI document.

export const DeviceSchema = z.object({
	id: z.string(),
	agentId: z.string().describe("Backing agent that holds permissions, delegations and audit rows"),
	ownerId: z.string(),
	tenantId: z.string().optional(),
	name: z.string(),
	kind: z.string().optional(),
	hardwareId: z.string().optional(),
	status: z.enum(["active", "suspended", "revoked"]),
	statusReason: z.string().optional(),
	groups: z.array(z.string()),
	permissions: z.array(PermissionSchema),
	metadata: z.record(z.string(), z.unknown()),
	enrollmentId: z.string().optional(),
	attestation: z.record(z.string(), z.unknown()).optional(),
	expiresAt: z.string().nullable(),
	lastSeenAt: z.string().nullable(),
	lastSeenIp: z.string().optional(),
	createdAt: z.string(),
	updatedAt: z.string(),
});

export const DeviceCredentialSchema = z.object({
	id: z.string(),
	deviceId: z.string(),
	kind: z.enum(["psk", "jwk", "x509", "spiffe"]),
	lookup: z.string(),
	publicJwk: z.record(z.string(), z.unknown()).optional(),
	status: z.enum(["active", "revoked"]),
	expiresAt: z.string().nullable(),
	lastUsedAt: z.string().nullable(),
	createdAt: z.string(),
	secret: z.string().optional().describe("Pre shared key, returned once when created"),
});

export const RegisteredDeviceSchema = z.object({
	device: DeviceSchema,
	credential: DeviceCredentialSchema.optional(),
});

export const EnrollmentTokenSchema = z.object({
	id: z.string(),
	kind: z.enum(["claim", "bulk"]),
	token: z.string().describe("Plaintext claim code or bulk token, returned once"),
	ownerId: z.string(),
	maxUses: z.number().int(),
	expiresAt: z.string(),
});

export const EnrollmentTokenSummarySchema = z.object({
	id: z.string(),
	kind: z.enum(["claim", "bulk"]),
	ownerId: z.string(),
	maxUses: z.number().int(),
	uses: z.number().int(),
	groups: z.array(z.string()),
	deviceKind: z.string().optional(),
	status: z.enum(["active", "expired", "revoked", "used_up"]),
	expiresAt: z.string(),
	createdAt: z.string(),
	revokedAt: z.string().optional(),
});

export const AttestationNonceSchema = z.object({
	nonce: z.string().describe("Single use nonce to bind into the attestation evidence"),
	expiresAt: z.string().describe("ISO 8601 time after which the nonce is refused"),
});

export const DeviceBundleSchema = z.object({
	token: z.string().describe("Compact JWS, typ device-policy+jwt"),
	claims: z.record(z.string(), z.unknown()),
	revocations: z
		.object({
			token: z.string().describe("Compact JWS, typ device-revocations+jwt"),
			claims: z.record(z.string(), z.unknown()),
		})
		.optional()
		.describe(
			"Signed snapshot of revoked and suspended devices, present when devices.revocations is set",
		),
});

export const JwksSchema = z.object({ keys: z.array(z.record(z.string(), z.unknown())) });

export const RevokedDeviceSchema = z.object({ revokedDelegations: z.array(z.string()) });

export const DeviceFleetStatsSchema = z.object({
	total: z.number().int(),
	active: z.number().int(),
	suspended: z.number().int(),
	revoked: z.number().int(),
	seenLastHour: z.number().int(),
	seenLastDay: z.number().int(),
	neverSeen: z.number().int(),
});
