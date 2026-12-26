/**
 * Phone number (SMS OTP) authentication for TheAuth.
 * On verification the hash is compared in constant time to prevent timing attacks.
 *
 * @example
 * ```typescript
 * const theauth = await createTheAuth({
 *   database: { provider: 'sqlite', url: 'theauth.db' },
 *   auth: { session: { secret: process.env.SESSION_SECRET } },
 *   phone: {
 *     sendSms: async (phone, code) => {
 *       await twilio.messages.create({ to: phone, body: `Your code: ${code}` });
 *     },
 *   },
 * });
 * ```
 */

import { and, eq, gt, lt, sql } from "drizzle-orm";
import {
	constantTimeEqual,
	fromHex,
	generateId,
	randomBytesHex,
	sha256,
} from "../crypto/web-crypto.js";
import { claimCount } from "../db/claim.js";
import type { Database } from "../db/database.js";
import { phoneVerifications, users } from "../db/schema.js";
import type { DatabaseHookRunner } from "../hooks/database-hooks.js";
import { createDatabaseHookRunner } from "../hooks/database-hooks.js";
import type { SessionManager } from "../session/session.js";
import { memoryStorage } from "../storage/memory.js";
import type { SecondaryStorage } from "../storage/types.js";
import { isImportedRow, withPlus } from "./phone-format.js";
import type { SignInGate } from "./sign-in-gate.js";
import { createSignInGate, SignInGateError, signInGateResponse } from "./sign-in-gate.js";
import type { TotpAttemptLimit } from "./totp-attempts.js";
import { createTotpAttempts } from "./totp-attempts.js";

export interface PhoneAuthConfig {
	/** Called to deliver the OTP code to the user via SMS. */
	sendSms: (phoneNumber: string, code: string) => Promise<void>;
	/** Also sign in by phones an earlier Supabase import stored without checking confirmation (default: false). */
	trustImportedPhones?: boolean;
	/** Digit length of the generated code (default: 6) */
	codeLength?: number;
	/** Code expiry in seconds (default: 300) */
	codeExpiry?: number;
	/** Max verification attempts before code is invalidated (default: 5) */
	maxAttempts?: number;
	/**
	 * Guesses allowed per phone number across all codes sent to it, until a correct one.
	 * Default: 10 in 3600 seconds.
	 */
	attemptLimit?: TotpAttemptLimit;
	/** Where the per number count lives. `createTheAuth` passes its `rateLimit` storage. */
	attemptStorage?: SecondaryStorage;
	/** Minimum seconds between sends to the same number (default: 0, disabled). A send inside the window returns `{ sent: false, retryAfter }`. */
	resendCooldownSeconds?: number;
}

export interface PhoneAuthModule {
	/** Send a one-time code to the phone number. */
	sendCode: (phoneNumber: string) => Promise<{ sent: boolean; retryAfter?: number }>;
	/**
	 * Verify the code for the given phone number. Returns null when the code is wrong, expired, or attempts exceeded. Throws `SignInGateError` when the sign-in gate requires a forced password change or a second factor first (gate method `phone`; the code is consumed, finish with the challenge on the error).
	 */
	verifyCode: (
		phoneNumber: string,
		code: string,
		context?: { request?: Request },
	) => Promise<{
		user: { id: string; phone: string };
		session: { token: string; expiresAt: Date };
	} | null>;
	/**
	 * Handle an incoming HTTP request.
	 * Routes `POST /auth/phone/send-code` (JSON body `{ phoneNumber }`) and `POST /auth/phone/verify`
	 * (JSON body `{ phoneNumber, code }`). Returns null when the path does not match.
	 */
	handleRequest: (request: Request) => Promise<Response | null>;
}

// Defaults

const DEFAULT_CODE_LENGTH = 6;
const DEFAULT_CODE_EXPIRY_SECONDS = 300;
const DEFAULT_MAX_ATTEMPTS = 5;
const DEFAULT_PHONE_LIMIT: TotpAttemptLimit = { max: 10, window: 3600 };

async function hashCode(code: string): Promise<string> {
	return sha256(code);
}

async function codesEqual(stored: string, candidate: string): Promise<boolean> {
	const a = fromHex(stored);
	const candidateHash = await hashCode(candidate);
	const b = fromHex(candidateHash);
	if (a.byteLength !== b.byteLength) return false;
	return constantTimeEqual(a, b);
}

function generateNumericCode(length: number): string {
	const digits: string[] = [];
	while (digits.length < length) {
		for (const char of generateId().replace(/-/g, "")) {
			if (digits.length >= length) break;
			const num = parseInt(char, 16);
			if (num < 10) digits.push(String(num));
		}
	}
	return digits.join("");
}

function normalisePhone(phone: string): string {
	// Remove all whitespace; caller is responsible for E.164 formatting
	return phone.replace(/\s+/g, "");
}

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});
}

export function createPhoneAuthModule(
	config: PhoneAuthConfig,
	db: Database,
	sessionManager: SessionManager,
	signInGate?: SignInGate,
	databaseHooks: DatabaseHookRunner = createDatabaseHookRunner(undefined),
): PhoneAuthModule {
	const gate = signInGate ?? createSignInGate({ db });
	const codeLength = config.codeLength ?? DEFAULT_CODE_LENGTH;
	const codeExpiry = config.codeExpiry ?? DEFAULT_CODE_EXPIRY_SECONDS;
	const maxAttempts = config.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;
	const resendCooldown = config.resendCooldownSeconds ?? 0;
	const phoneBudget = createTotpAttempts(
		config.attemptStorage ?? memoryStorage(),
		config.attemptLimit ?? DEFAULT_PHONE_LIMIT,
		"phone-code",
	);

	async function findOrCreateUser(phone: string): Promise<{ id: string; phone: string }> {
		const allUsers = await db
			.select({ id: users.id, metadata: users.metadata, source: users.externalProvider })
			.from(users);

		const verified = allUsers.find((u) => u.metadata?.verifiedPhone === phone);
		// Older rows only have `phone`. Earlier Supabase imports filled it without confirmation, and
		// one that adopted an account kept that account's source, so the metadata keys mark it.
		const legacy = allUsers.find((u) => {
			const stored = u.metadata?.phone;
			if (typeof stored !== "string" || u.metadata?.verifiedPhone !== undefined) return false;
			const imported = isImportedRow(u.source, u.metadata);
			if (!imported) return stored === phone;
			return config.trustImportedPhones === true && withPlus(stored) === phone;
		});
		const match = verified ?? legacy;
		if (match) return { id: match.id, phone };

		const id = databaseHooks.newId("user");
		const now = new Date();
		// Random: an address derived from the number could be taken before the number signs in.
		const placeholderEmail = `${randomBytesHex(16)}@phone.local`;
		let storedMetadata: Record<string, unknown> = { phone, verifiedPhone: phone };
		let storedEmail = placeholderEmail;
		if (databaseHooks.has("user", "create")) {
			const hooked = await databaseHooks.before("user", "create", {
				id,
				email: placeholderEmail,
				name: null,
				metadata: storedMetadata,
			});
			storedEmail = hooked.email;
			// The phone number is the login key, a hook cannot drop or change it.
			storedMetadata = { ...(hooked.metadata ?? {}), phone, verifiedPhone: phone };
		}
		await db.insert(users).values({
			id,
			email: storedEmail,
			metadata: storedMetadata,
			createdAt: now,
			updatedAt: now,
		});
		await databaseHooks.after("user", "create", {
			id,
			email: storedEmail,
			name: null,
			metadata: storedMetadata,
		});

		return { id, phone };
	}

	async function sendCode(phoneNumber: string): Promise<{ sent: boolean; retryAfter?: number }> {
		const phone = normalisePhone(phoneNumber);
		if (resendCooldown > 0) {
			const prior = await db
				.select()
				.from(phoneVerifications)
				.where(eq(phoneVerifications.phoneNumber, phone));
			const last = prior[0];
			if (last) {
				const wait = Math.ceil(
					(last.createdAt.getTime() + resendCooldown * 1000 - Date.now()) / 1000,
				);
				if (wait > 0) return { sent: false, retryAfter: wait };
			}
		}
		const code = generateNumericCode(codeLength);
		const now = new Date();
		const expiresAt = new Date(now.getTime() + codeExpiry * 1000);

		// Replace any existing record for this phone number
		await db.delete(phoneVerifications).where(eq(phoneVerifications.phoneNumber, phone));

		await db.insert(phoneVerifications).values({
			id: generateId(),
			phoneNumber: phone,
			codeHash: await hashCode(code),
			attempts: 0,
			expiresAt,
			createdAt: now,
		});

		await config.sendSms(phone, code);

		return { sent: true };
	}

	/** One guess against a stored code. True for exactly one caller with the right code. */
	async function spendCode(
		record: { id: string; codeHash: string },
		code: string,
	): Promise<boolean> {
		// Conditional increment before the comparison, so parallel guesses cannot pass the cap.
		const reserved = await claimCount(
			db
				.update(phoneVerifications)
				.set({ attempts: sql`${phoneVerifications.attempts} + 1` })
				.where(
					and(eq(phoneVerifications.id, record.id), lt(phoneVerifications.attempts, maxAttempts)),
				),
		);
		if (reserved === 0 || !(await codesEqual(record.codeHash, code))) return false;
		const consumed = await claimCount(
			db.delete(phoneVerifications).where(eq(phoneVerifications.id, record.id)),
		);
		return consumed > 0;
	}

	async function verifyCode(
		phoneNumber: string,
		code: string,
		context?: { request?: Request },
	): Promise<{
		user: { id: string; phone: string };
		session: { token: string; expiresAt: Date };
	} | null> {
		const phone = normalisePhone(phoneNumber);
		const now = new Date();

		const rows = await db
			.select()
			.from(phoneVerifications)
			.where(and(eq(phoneVerifications.phoneNumber, phone), gt(phoneVerifications.expiresAt, now)));

		const record = rows[0];
		if (!record) return null;

		const spent = await phoneBudget.guard(
			phone,
			() => spendCode(record, code),
			(passed) => passed,
		);
		if (spent.limited || !spent.result) return null;

		const user = await findOrCreateUser(phone);
		const decision = await gate.evaluate({
			userId: user.id,
			method: "phone",
			...(context?.request && { request: context.request }),
		});
		if (decision.action !== "allow") throw new SignInGateError(decision);

		const { token, session } = await sessionManager.create(user.id, undefined, {
			authMethods: ["otp"],
		});

		return {
			user,
			session: { token, expiresAt: session.expiresAt },
		};
	}

	const HANDLED_PATHS = new Set(["/auth/phone/send-code", "/auth/phone/verify"]);

	async function handleRequest(request: Request): Promise<Response | null> {
		if (request.method !== "POST") return null;

		const url = new URL(request.url);
		const { pathname } = url;

		if (!HANDLED_PATHS.has(pathname)) return null;

		let body: unknown;
		try {
			body = await request.json();
		} catch {
			return jsonResponse({ error: "Invalid JSON body" }, 400);
		}

		const b = body as Record<string, unknown>;

		if (pathname === "/auth/phone/send-code") {
			if (typeof b.phoneNumber !== "string") {
				return jsonResponse({ error: "Missing required field: phoneNumber" }, 400);
			}
			const result = await sendCode(b.phoneNumber);
			if (!result.sent) {
				return new Response(JSON.stringify(result), {
					status: 429,
					headers: {
						"Content-Type": "application/json",
						...(result.retryAfter !== undefined
							? { "Retry-After": String(result.retryAfter) }
							: {}),
					},
				});
			}
			return jsonResponse(result);
		}

		if (pathname === "/auth/phone/verify") {
			if (typeof b.phoneNumber !== "string" || typeof b.code !== "string") {
				return jsonResponse({ error: "Missing required fields: phoneNumber, code" }, 400);
			}
			let result: Awaited<ReturnType<typeof verifyCode>>;
			try {
				result = await verifyCode(b.phoneNumber, b.code, { request });
			} catch (err) {
				if (err instanceof SignInGateError) return signInGateResponse(err);
				throw err;
			}
			if (!result) {
				return jsonResponse({ error: "Invalid or expired code" }, 401);
			}
			return jsonResponse(result);
		}

		return null;
	}

	return { sendCode, verifyCode, handleRequest };
}
