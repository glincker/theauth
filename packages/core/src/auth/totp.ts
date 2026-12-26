/**
 * TOTP two-factor authentication for TheAuth.
 * Implements RFC 6238 (TOTP) and RFC 4226 (HOTP) from scratch using the Web Crypto API, no external dependencies. `setup(userId)`, generate secret + backup codes (not yet active) 2. `enable(userId, code)`, verify the code, flip enabled = true 3. `verify(userId, code)`, called on each login after password check 4. `disable(userId, code)`, verify then delete the record
 */

import { eq } from "drizzle-orm";
import { hmacSha1Raw, randomBytes, sha256 } from "../crypto/web-crypto.js";
import type { Database } from "../db/database.js";
import { totpRecords } from "../db/schema.js";
import { singleUseFor } from "../db/store/for-database.js";
import { memoryStorage } from "../storage/memory.js";
import type { SecondaryStorage } from "../storage/types.js";
import type { ModuleRequestDeps } from "./request-user.js";
import { authenticationRequired, impersonationRefused, requestUserId } from "./request-user.js";
import type { TotpAttemptLimit, TotpAttempts } from "./totp-attempts.js";
import { createTotpAttempts, tooManyTotpAttempts } from "./totp-attempts.js";

export interface TotpConfig {
	/**
	 * Wrong codes a user may send over HTTP or the sign-in gate before a 429 (default: 5 per 300
	 * seconds). Calling `verify()` from your own code is not limited.
	 */
	attemptLimit?: TotpAttemptLimit;
	/**
	 * Where those counts live. `createTheAuth` passes its `rateLimit` secondary storage; on its own
	 * the module counts in process memory.
	 */
	attemptStorage?: SecondaryStorage;
	/** Accept a time step more than once (default: false, per RFC 6238 section 5.2). */
	allowCodeReuse?: boolean;
	/** App name shown in authenticator apps (default: "TheAuth") */
	appName?: string;
	/** TOTP period in seconds (default: 30) */
	period?: number;
	/** Number of backup codes to generate (default: 10) */
	backupCodeCount?: number;
	/** Accept codes from adjacent time periods for clock drift (default: 1) */
	window?: number;
	/** Called after 2FA is enabled or disabled. Used to emit a Shared Signals credential-change event. Errors are swallowed. */
	onChange?: (userId: string, change: "enabled" | "disabled") => void | Promise<void>;
}

export interface TotpSetup {
	/** Base32-encoded secret for the authenticator app */
	secret: string;
	/** otpauth:// URI for QR code generation */
	uri: string;
	/** One-time backup codes (shown once, store hashed) */
	backupCodes: string[];
}

export interface TotpModule {
	/** Generate a new TOTP secret for a user (doesn't enable 2FA yet) */
	setup: (userId: string) => Promise<TotpSetup>;
	/** Verify a TOTP code and enable 2FA for the user */
	enable: (userId: string, code: string) => Promise<{ enabled: boolean }>;
	/** Disable 2FA for a user */
	disable: (userId: string, code: string) => Promise<{ disabled: boolean }>;
	/** Verify a TOTP code (for login) */
	verify: (userId: string, code: string) => Promise<{ valid: boolean; usedBackupCode?: boolean }>;
	/** Check if a user has 2FA enabled */
	isEnabled: (userId: string) => Promise<boolean>;
	/** Regenerate backup codes */
	regenerateBackupCodes: (userId: string, code: string) => Promise<{ backupCodes: string[] }>;
	/** Handle HTTP request */
	handleRequest: (request: Request) => Promise<Response | null>;
}

interface BackupCodeEntry {
	hash: string;
	used: boolean;
}

// Base32 helpers (RFC 4648)

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Encode(bytes: Uint8Array): string {
	let bits = 0;
	let value = 0;
	let output = "";

	for (let i = 0; i < bytes.length; i++) {
		value = (value << 8) | (bytes[i] ?? 0);
		bits += 8;

		while (bits >= 5) {
			output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31] ?? "";
			bits -= 5;
		}
	}

	if (bits > 0) {
		output += BASE32_ALPHABET[(value << (5 - bits)) & 31] ?? "";
	}

	return output;
}

function base32Decode(encoded: string): Uint8Array {
	const str = encoded.toUpperCase().replace(/=+$/, "");
	let bits = 0;
	let value = 0;
	const output: number[] = [];

	for (let i = 0; i < str.length; i++) {
		const ch = str[i] ?? "";
		const idx = BASE32_ALPHABET.indexOf(ch);
		if (idx === -1) {
			throw new Error(`Invalid base32 character: ${ch}`);
		}
		value = (value << 5) | idx;
		bits += 5;

		if (bits >= 8) {
			output.push((value >>> (bits - 8)) & 255);
			bits -= 8;
		}
	}

	return new Uint8Array(output);
}

// TOTP core (RFC 6238 / RFC 4226)

async function generateTotp(secret: Uint8Array, time: number, period: number): Promise<string> {
	const counter = Math.floor(time / period);

	// Convert counter to 8-byte big-endian buffer
	const counterBuffer = new Uint8Array(8);
	let remaining = counter;
	for (let i = 7; i >= 0; i--) {
		counterBuffer[i] = remaining & 0xff;
		remaining = Math.floor(remaining / 256);
	}

	// HMAC-SHA1(secret, counterBuffer)
	const digest = await hmacSha1Raw(secret, counterBuffer);

	const offset = (digest[19] ?? 0) & 0xf;
	const code =
		((((digest[offset] ?? 0) & 0x7f) << 24) |
			(((digest[offset + 1] ?? 0) & 0xff) << 16) |
			(((digest[offset + 2] ?? 0) & 0xff) << 8) |
			((digest[offset + 3] ?? 0) & 0xff)) %
		1_000_000;

	return code.toString().padStart(6, "0");
}

async function verifyTotp(
	secret: Uint8Array,
	code: string,
	period: number,
	window: number,
): Promise<number | null> {
	const now = Math.floor(Date.now() / 1000);

	for (let delta = -window; delta <= window; delta++) {
		const expected = await generateTotp(secret, now + delta * period, period);
		if (expected === code) return Math.floor((now + delta * period) / period);
	}

	return null;
}

function generateSecret(): string {
	const bytes = randomBytes(20);
	return base32Encode(bytes);
}

const BACKUP_CODE_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no 0/O/1/I confusion

function generateBackupCode(): string {
	const bytes = randomBytes(8);
	let code = "";
	for (let i = 0; i < 8; i++) {
		const byte = bytes[i] ?? 0;
		code += BACKUP_CODE_CHARS[byte % BACKUP_CODE_CHARS.length] ?? "A";
	}
	return code;
}

async function hashBackupCode(code: string): Promise<string> {
	return sha256(code);
}

// Shared per database, so the HTTP routes and the sign-in gate see the same used codes.
const usedCodeStores = new WeakMap<Database, SecondaryStorage>();
const BACKUP_WRITE_TRIES = 5;

/** The row version for a conditional write. Seconds resolution, so it must always move forward. */
function nextVersion(previous: Date): Date {
	return new Date(Math.max(Date.now(), previous.getTime() + 1000));
}

function usedCodeStoreFor(db: Database): SecondaryStorage {
	let store = usedCodeStores.get(db);
	if (!store) {
		store = memoryStorage();
		usedCodeStores.set(db, store);
	}
	return store;
}

async function generateBackupCodes(
	count: number,
): Promise<{ plain: string[]; hashed: BackupCodeEntry[] }> {
	const plain: string[] = [];
	const hashed: BackupCodeEntry[] = [];

	for (let i = 0; i < count; i++) {
		const code = generateBackupCode();
		plain.push(code);
		hashed.push({ hash: await hashBackupCode(code), used: false });
	}

	return { plain, hashed };
}

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});
}

async function parseBody(request: Request): Promise<Record<string, unknown>> {
	try {
		return (await request.json()) as Record<string, unknown>;
	} catch {
		return {};
	}
}

/** Answer when HTTP enrolment would replace an enabled second factor without proof. */
export const TOTP_ALREADY_ENABLED = {
	error: "Two-factor authentication is already enabled. Send a current code to replace it.",
	code: "TOTP_ALREADY_ENABLED",
} as const;

/**
 * Enrolment for HTTP callers. A session alone may not replace an enabled second factor, so that
 * needs a current TOTP or unused backup code. Returns the response to send.
 */
export async function enrolWithProof(
	totp: Pick<TotpModule, "isEnabled" | "verify" | "setup">,
	attempts: TotpAttempts,
	userId: string,
	code: unknown,
): Promise<Response> {
	if (await totp.isEnabled(userId)) {
		const refused = (): Response => jsonResponse(TOTP_ALREADY_ENABLED, 403);
		if (typeof code !== "string" || !code) return refused();
		const proof = await attempts.guard(
			userId,
			() => totp.verify(userId, code),
			(r) => r.valid,
		);
		if (proof.limited) return tooManyTotpAttempts(proof.retryAfter);
		if (!proof.result.valid) return refused();
	}
	return jsonResponse(await totp.setup(userId));
}

export function createTotpModule(
	config: TotpConfig,
	db: Database,
	deps: ModuleRequestDeps = {},
): TotpModule {
	const appName = config.appName ?? "TheAuth";
	const period = config.period ?? 30;
	const backupCodeCount = config.backupCodeCount ?? 10;
	const window = config.window ?? 1;
	const attempts = createTotpAttempts(
		config.attemptStorage ?? memoryStorage(),
		config.attemptLimit,
	);

	const usedCodes = config.attemptStorage ?? usedCodeStoreFor(db);
	const backupQueue = new Map<string, Promise<unknown>>();

	/** True for the first caller to present `key`. */
	async function claim(key: string, ttlSeconds: number): Promise<boolean> {
		return (await usedCodes.incr(key, ttlSeconds)).count === 1;
	}

	/** RFC 6238 section 5.2: a time step is accepted once. */
	async function claimStep(userId: string, secret: string, step: number): Promise<boolean> {
		if (config.allowCodeReuse === true) return true;
		const tag = (await sha256(secret)).slice(0, 16);
		return claim(`totp-step:${userId}:${tag}:${step}`, period * (2 * window + 1));
	}

	/** Runs one backup code write at a time per user, so two writes cannot drop a used mark. */
	function serialize<T>(userId: string, work: () => Promise<T>): Promise<T> {
		const next = (backupQueue.get(userId) ?? Promise.resolve()).then(work, work);
		const settled = next.catch(() => undefined);
		backupQueue.set(userId, settled);
		void settled.then(() => {
			if (backupQueue.get(userId) === settled) backupQueue.delete(userId);
		});
		return next;
	}

	/** Answer one HTTP code check, or 429 once the user's guesses are spent. */
	async function limited<T>(
		userId: string,
		check: () => Promise<T>,
		passed: (result: T) => boolean,
		respond: (result: T) => Response | Promise<Response>,
	): Promise<Response> {
		const outcome = await attempts.guard(userId, check, passed);
		return outcome.limited ? tooManyTotpAttempts(outcome.retryAfter) : respond(outcome.result);
	}

	async function setup(userId: string): Promise<TotpSetup> {
		const secretStr = generateSecret();
		const { plain, hashed } = await generateBackupCodes(backupCodeCount);

		const uri = `otpauth://totp/${encodeURIComponent(appName)}:${encodeURIComponent(userId)}?secret=${secretStr}&issuer=${encodeURIComponent(appName)}&algorithm=SHA1&digits=6&period=${period}`;

		const now = new Date();

		// Upsert: replace any existing (pending) record for this user
		const existing = await db.select().from(totpRecords).where(eq(totpRecords.userId, userId));

		if (existing.length > 0) {
			await db
				.update(totpRecords)
				.set({
					secret: secretStr,
					enabled: false,
					backupCodes: hashed,
					updatedAt: now,
				})
				.where(eq(totpRecords.userId, userId));
		} else {
			await db.insert(totpRecords).values({
				userId,
				secret: secretStr,
				enabled: false,
				backupCodes: hashed,
				createdAt: now,
				updatedAt: now,
			});
		}

		return { secret: secretStr, uri, backupCodes: plain };
	}

	async function notifyChange(userId: string, change: "enabled" | "disabled"): Promise<void> {
		if (!config.onChange) return;
		try {
			await config.onChange(userId, change);
		} catch {
			// A notification failure must not undo the change.
		}
	}

	async function enable(userId: string, code: string): Promise<{ enabled: boolean }> {
		const rows = await db.select().from(totpRecords).where(eq(totpRecords.userId, userId));

		const record = rows[0];
		if (!record) {
			return { enabled: false };
		}

		const secretBytes = base32Decode(record.secret);
		const step = await verifyTotp(secretBytes, code, period, window);
		if (step === null || !(await claimStep(userId, record.secret, step))) {
			return { enabled: false };
		}

		await db
			.update(totpRecords)
			.set({ enabled: true, updatedAt: new Date() })
			.where(eq(totpRecords.userId, userId));

		await notifyChange(userId, "enabled");
		return { enabled: true };
	}

	async function verify(
		userId: string,
		code: string,
	): Promise<{ valid: boolean; usedBackupCode?: boolean }> {
		const rows = await db.select().from(totpRecords).where(eq(totpRecords.userId, userId));

		const record = rows[0];
		if (!record?.enabled) {
			return { valid: false };
		}

		const secretBytes = base32Decode(record.secret);
		const step = await verifyTotp(secretBytes, code, period, window);
		if (step !== null) {
			return { valid: await claimStep(userId, record.secret, step) };
		}

		return serialize(userId, () => useBackupCode(userId, code));
	}

	async function useBackupCode(
		userId: string,
		code: string,
	): Promise<{ valid: boolean; usedBackupCode?: boolean }> {
		const codeHash = await hashBackupCode(code.toUpperCase());

		// The write only lands on the row that was read, so another instance cannot spend the code too.
		for (let attempt = 0; attempt < BACKUP_WRITE_TRIES; attempt++) {
			const [record] = await db.select().from(totpRecords).where(eq(totpRecords.userId, userId));
			if (!record?.enabled) break;
			const backupCodes = record.backupCodes as BackupCodeEntry[];
			const matchIndex = backupCodes.findIndex((b) => b.hash === codeHash && !b.used);
			if (matchIndex === -1) break;

			const won = await singleUseFor(db).totp.swapBackupCodes(userId, record.updatedAt, {
				backupCodes: backupCodes.map((b, i) => (i === matchIndex ? { ...b, used: true } : b)),
				updatedAt: nextVersion(record.updatedAt),
			});
			if (won) return { valid: true, usedBackupCode: true };
		}
		return { valid: false };
	}

	async function disable(userId: string, code: string): Promise<{ disabled: boolean }> {
		const result = await verify(userId, code);
		if (!result.valid) {
			return { disabled: false };
		}

		await db.delete(totpRecords).where(eq(totpRecords.userId, userId));
		await notifyChange(userId, "disabled");
		return { disabled: true };
	}

	async function isEnabled(userId: string): Promise<boolean> {
		const rows = await db
			.select({ enabled: totpRecords.enabled })
			.from(totpRecords)
			.where(eq(totpRecords.userId, userId));

		return rows[0]?.enabled === true;
	}

	async function regenerateBackupCodes(
		userId: string,
		code: string,
	): Promise<{ backupCodes: string[] }> {
		const result = await verify(userId, code);
		if (!result.valid) {
			throw new Error("Invalid TOTP code, cannot regenerate backup codes");
		}

		const { plain, hashed } = await generateBackupCodes(backupCodeCount);

		await serialize(userId, async () => {
			const [record] = await db.select().from(totpRecords).where(eq(totpRecords.userId, userId));
			if (!record) return;
			await db
				.update(totpRecords)
				.set({ backupCodes: hashed, updatedAt: nextVersion(record.updatedAt) })
				.where(eq(totpRecords.userId, userId));
		});

		return { backupCodes: plain };
	}

	async function handleRequest(request: Request): Promise<Response | null> {
		const url = new URL(request.url);
		const path = url.pathname;
		const method = request.method.toUpperCase();

		if (method !== "POST") return null;
		// Every route acts on the signed-in user only. A body `userId` is ignored.

		if (path === "/auth/2fa/setup") {
			const userId = await requestUserId(request, deps.resolveUser);
			if (!userId) return authenticationRequired();
			if (await deps.isImpersonation?.(request)) return impersonationRefused();

			const body = await parseBody(request);

			try {
				return await enrolWithProof({ isEnabled, verify, setup }, attempts, userId, body.code);
			} catch (err) {
				return jsonResponse({ error: err instanceof Error ? err.message : "Setup failed" }, 500);
			}
		}

		if (path === "/auth/2fa/enable") {
			const userId = await requestUserId(request, deps.resolveUser);
			if (!userId) return authenticationRequired();
			if (await deps.isImpersonation?.(request)) return impersonationRefused();
			const body = await parseBody(request);
			const code = typeof body.code === "string" ? body.code : null;
			if (!code) return jsonResponse({ error: "code required" }, 400);

			// Also a code oracle on an enabled record, so it spends from the same budget.
			return limited(
				userId,
				() => enable(userId, code),
				(r) => r.enabled,
				jsonResponse,
			);
		}

		if (path === "/auth/2fa/verify") {
			const userId = await requestUserId(request, deps.resolveUser);
			if (!userId) return authenticationRequired();
			const body = await parseBody(request);
			const code = typeof body.code === "string" ? body.code : null;
			if (!code) return jsonResponse({ error: "code required" }, 400);

			return limited(
				userId,
				() => verify(userId, code),
				(r) => r.valid,
				async (result) => {
					// A code proven on a signed-in session is a step up (RFC 9470). Backup codes rate as `otp`.
					if (result.valid) {
						await deps.recordStepUp?.(request, result.usedBackupCode ? "otp" : "totp", userId);
					}
					return jsonResponse(result);
				},
			);
		}

		if (path === "/auth/2fa/disable") {
			const userId = await requestUserId(request, deps.resolveUser);
			if (!userId) return authenticationRequired();
			const body = await parseBody(request);
			const code = typeof body.code === "string" ? body.code : null;
			if (!code) return jsonResponse({ error: "code required" }, 400);

			return limited(
				userId,
				() => disable(userId, code),
				(r) => r.disabled,
				jsonResponse,
			);
		}

		if (path === "/auth/2fa/backup-codes") {
			const userId = await requestUserId(request, deps.resolveUser);
			if (!userId) return authenticationRequired();
			const body = await parseBody(request);
			const code = typeof body.code === "string" ? body.code : null;
			if (!code) return jsonResponse({ error: "code required" }, 400);

			try {
				// Throws on a wrong code, which leaves the guess spent.
				return await limited(
					userId,
					() => regenerateBackupCodes(userId, code),
					() => true,
					jsonResponse,
				);
			} catch (err) {
				return jsonResponse(
					{ error: err instanceof Error ? err.message : "Failed to regenerate codes" },
					400,
				);
			}
		}

		return null;
	}

	return {
		setup,
		enable,
		disable,
		verify,
		isEnabled,
		regenerateBackupCodes,
		handleRequest,
	};
}
