import { randomBytes, randomUUID } from "node:crypto";
import type { Database } from "@glinr/theauth";
import * as core from "@glinr/theauth";
import { createAccountLookups, rowToEmailUser } from "./account-rows.js";
import { createContests } from "./contests.js";
import { assertSyncSqlite, initTables, queryRaw, runRaw } from "./db-raw.js";
import { EmailAuthError, ErrorCodes } from "./errors.js";
import { createRequestHandler } from "./http.js";
import { hashPassword, validatePasswordStrength, verifyPassword } from "./password.js";
import { createPasswordChangeSessions } from "./password-change-sessions.js";
import { createSessionRecords } from "./session-records.js";
import { createSharedProof } from "./shared-proof.js";
import type {
	EmailAuthConfig,
	EmailAuthModule,
	EmailUser,
	PasswordConfig,
	SignInInput,
	SignUpInput,
} from "./types.js";

/**
 * One "@", no whitespace, and a "." in the domain with at least one character
 * on each side. A scan, not a regex: `[^\s@]+\.[^\s@]+` can match a dot in
 * many positions, which is quadratic on a long run of dots.
 */
function isValidEmail(email: string): boolean {
	const at = email.indexOf("@");
	if (at < 1 || at !== email.lastIndexOf("@")) return false;
	for (let i = 0; i < email.length; i += 1) {
		const c = email.charCodeAt(i);
		if (
			c <= 32 ||
			c === 0xa0 ||
			c === 0xfeff ||
			(c >= 0x2000 && c <= 0x200a) ||
			c === 0x2028 ||
			c === 0x2029 ||
			c === 0x202f ||
			c === 0x205f ||
			c === 0x3000 ||
			c === 0x1680
		) {
			return false;
		}
	}
	const domainStart = at + 1;
	const domainEnd = email.length - 1;
	for (let i = domainStart + 1; i < domainEnd; i += 1) {
		if (email.charCodeAt(i) === 46) return true;
	}
	return false;
}

function generateUserId(): string {
	return `usr_${randomUUID().replace(/-/g, "")}`;
}

function generateAccountId(): string {
	return `eml_${randomUUID().replace(/-/g, "")}`;
}

function generateToken(): string {
	return randomBytes(32).toString("hex");
}

/** Creates the email+password auth module on the TheAuth database. */
export function createEmailAuth(config: EmailAuthConfig, db: Database): EmailAuthModule {
	const passwordConfig: PasswordConfig = {
		minLength: config.password?.minLength ?? 8,
		maxLength: config.password?.maxLength ?? 128,
		requireUppercase: config.password?.requireUppercase ?? false,
		requireNumber: config.password?.requireNumber ?? false,
		requireSpecial: config.password?.requireSpecial ?? false,
	};
	const verificationExpiry = config.verificationExpiry ?? 86400; // 24h
	const resetExpiry = config.resetExpiry ?? 3600; // 1h
	const requireVerification = config.requireVerification ?? true;

	assertSyncSqlite(db);
	initTables(db);
	const { findUserByEmail, findUserById } = createAccountLookups(db);
	const records = createSessionRecords(db, config);
	const { createSessionRecord } = records;
	const passwordSessions = createPasswordChangeSessions(config, records);
	const contests = createContests(db);
	const shared = createSharedProof(db, config);

	// Hashed once, so a sign-in for an unknown address costs the same as a wrong password.
	let dummy: Promise<string> | null = null;
	const dummyHash = (): Promise<string> => {
		dummy ??= hashPassword(generateToken());
		return dummy;
	};

	async function signUp(
		input: SignUpInput,
	): Promise<{ user: EmailUser; token: string; verificationRequired?: boolean }> {
		if (!isValidEmail(input.email)) {
			throw new EmailAuthError(ErrorCodes.INVALID_EMAIL, "Invalid email address.");
		}

		const strength = validatePasswordStrength(input.password, passwordConfig);
		if (!strength.valid) {
			throw new EmailAuthError(
				ErrorCodes.INVALID_PASSWORD,
				strength.reason ?? "Password does not meet requirements.",
			);
		}

		const existing = findUserByEmail(input.email);
		if (existing) {
			if (existing.account.email_verified !== 1) {
				const same = await verifyPassword(input.password, existing.account.password_hash);
				contests.note(existing.user.id, same);
			}
			throw new EmailAuthError(
				ErrorCodes.DUPLICATE_EMAIL,
				"An account with this email already exists.",
			);
		}

		const userId = generateUserId();
		const accountId = generateAccountId();
		const now = Date.now();
		const passwordHash = await hashPassword(input.password);

		runRaw(
			db,
			`INSERT INTO theauth_users (id, email, name, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?)`,
			[userId, input.email, input.name ?? null, now, now],
		);

		const verificationToken = generateToken();
		const verificationExpires = now + verificationExpiry * 1000;

		runRaw(
			db,
			`INSERT INTO theauth_email_accounts
			   (id, user_id, password_hash, email_verified, verification_token, verification_expires, created_at, updated_at)
			 VALUES (?, ?, ?, 0, ?, ?, ?, ?)`,
			[accountId, userId, passwordHash, verificationToken, verificationExpires, now, now],
		);

		const verificationUrl = `${config.appUrl}/auth/verify-email?token=${verificationToken}`;
		await config.sendVerificationEmail(input.email, verificationToken, verificationUrl);

		const pending = requireVerification && config.sessionBeforeVerification !== true;
		const token = pending ? "" : createSessionRecord(userId).token;

		const emailUser: EmailUser = {
			id: userId,
			email: input.email,
			name: input.name ?? null,
			emailVerified: false,
			createdAt: new Date(now),
			updatedAt: new Date(now),
		};

		return { user: emailUser, token, ...(pending && { verificationRequired: true }) };
	}

	async function signIn(
		input: SignInInput,
		context?: { request?: Request },
	): Promise<{ user: EmailUser; session: { token: string; expiresAt: Date } }> {
		const result = findUserByEmail(input.email);

		if (!result) {
			await verifyPassword(input.password, await dummyHash());
			throw new EmailAuthError(ErrorCodes.INVALID_CREDENTIALS, "Invalid email or password.");
		}

		const { user, account } = result;

		const passwordOk = await verifyPassword(input.password, account.password_hash);
		if (!passwordOk) {
			throw new EmailAuthError(ErrorCodes.INVALID_CREDENTIALS, "Invalid email or password.");
		}

		if (await core.refuseBannedUser(db, user.id)) {
			throw new EmailAuthError(
				ErrorCodes.USER_BANNED,
				"Sign-in is not available for this account.",
			);
		}

		if (requireVerification && account.email_verified !== 1) {
			throw new EmailAuthError(
				ErrorCodes.EMAIL_NOT_VERIFIED,
				"Email address has not been verified. Check your inbox.",
			);
		}

		if (config.signInGate) {
			const decision = await config.signInGate.evaluate({
				userId: user.id,
				method: "password",
				...(context?.request && { request: context.request }),
			});
			if (decision.action === "password_change_required") {
				throw new EmailAuthError(
					ErrorCodes.PASSWORD_RESET_REQUIRED,
					"You must change your password before signing in.",
					{ challenge: decision.challenge, expiresAt: decision.expiresAt },
				);
			}
			if (decision.action === "two_factor_required") {
				throw new EmailAuthError(
					ErrorCodes.TWO_FACTOR_REQUIRED,
					"Two-factor authentication required.",
					{
						challenge: decision.challenge,
						methods: decision.methods,
						expiresAt: decision.expiresAt,
					},
				);
			}
		}

		const session = createSessionRecord(user.id);

		return {
			user: rowToEmailUser(user, account),
			session,
		};
	}

	async function verifyEmail(token: string): ReturnType<EmailAuthModule["verifyEmail"]> {
		const rows = queryRaw(
			db,
			`SELECT id, user_id, verification_expires
			 FROM theauth_email_accounts
			 WHERE verification_token = ?`,
			[token],
		) as Array<Record<string, unknown>>;

		const row = rows[0];
		if (!row) {
			throw new EmailAuthError(ErrorCodes.INVALID_TOKEN, "Verification token is invalid.");
		}

		const expires = row.verification_expires as number | null;
		if (expires === null || Date.now() > expires) {
			throw new EmailAuthError(ErrorCodes.TOKEN_EXPIRED, "Verification token has expired.");
		}

		const userId = row.user_id as string;
		let contested = contests.isContested(userId);
		// Neither password can be trusted, so the owner sets one through the reset flow.
		if (contested) await dropCredentials(userId);
		// Core credentials go too, and a repeated sign-up recorded only by core counts here.
		if ((await shared.settle(userId, contested)) && !contested) {
			contested = true;
			await dropCredentials(userId);
		}
		// Clicking the link does not prove who added the rest. Ends sessions too.
		if (!contested) {
			await shared.settleUnproven(userId, { keepPasswords: true, keepSecondFactors: true });
		}

		runRaw(
			db,
			`UPDATE theauth_email_accounts
			 SET email_verified = 1, verification_token = NULL, verification_expires = NULL, updated_at = ?
			 WHERE id = ?`,
			[Date.now(), row.id as string],
		);
		if (!contested) return { verified: true };
		contests.settle(userId);
		return { verified: true, passwordResetRequired: true };
	}

	/** Revokes on both sides of the write, whatever `revokeSessionsOnPasswordChange` says. */
	async function dropCredentials(userId: string): Promise<void> {
		await passwordSessions.revokeAll(userId);
		storeHash(userId, "cleared");
		if (config.signInGate) await config.signInGate.onPasswordChanged(userId);
		await passwordSessions.revokeAll(userId);
	}

	async function requestReset(email: string): Promise<void> {
		const result = findUserByEmail(email);
		if (!result) {
			// Silent return: do not reveal whether the email exists
			return;
		}

		const resetToken = generateToken();
		const resetExpires = Date.now() + resetExpiry * 1000;
		const now = Date.now();

		runRaw(
			db,
			`UPDATE theauth_email_accounts
			 SET reset_token = ?, reset_expires = ?, updated_at = ?
			 WHERE user_id = ?`,
			[resetToken, resetExpires, now, result.user.id],
		);

		const resetUrl = `${config.appUrl}/auth/reset-password?token=${resetToken}`;
		// With waitUntil, response time does not depend on whether the address has an account.
		// Without it we await, because a serverless host can drop work left after the response.
		const sending = (async () => config.sendResetEmail(email, resetToken, resetUrl))().catch(
			() => undefined,
		);
		if (config.waitUntil) config.waitUntil(sending);
		else await sending;
	}

	async function resetPassword(token: string, newPassword: string): Promise<{ success: boolean }> {
		const rows = queryRaw(
			db,
			`SELECT id, user_id, reset_expires
			 FROM theauth_email_accounts
			 WHERE reset_token = ?`,
			[token],
		) as Array<Record<string, unknown>>;

		const row = rows[0];
		if (!row) {
			throw new EmailAuthError(ErrorCodes.INVALID_TOKEN, "Reset token is invalid.");
		}

		const expires = row.reset_expires as number | null;
		if (expires === null || Date.now() > expires) {
			throw new EmailAuthError(ErrorCodes.TOKEN_EXPIRED, "Reset token has expired.");
		}

		const strength = validatePasswordStrength(newPassword, passwordConfig);
		if (!strength.valid) {
			throw new EmailAuthError(
				ErrorCodes.INVALID_PASSWORD,
				strength.reason ?? "Password does not meet requirements.",
			);
		}

		const passwordHash = await hashPassword(newPassword);
		const userId = row.user_id as string;
		const now = Date.now();

		// Before the write: clearing core credentials also empties this password row.
		const contestedHere = contests.isContested(userId);
		// Dead at once, so a failure below cannot leave a contested password usable.
		if (contestedHere) storeHash(userId, "cleared");
		const contested = (await shared.settle(userId, contestedHere)) || contestedHere;
		const cleared = contested || (await shared.settleUnproven(userId));

		runRaw(
			db,
			`UPDATE theauth_email_accounts
			 SET password_hash = ?, reset_token = NULL, reset_expires = NULL, updated_at = ?
			 WHERE id = ?`,
			[passwordHash, now, row.id as string],
		);

		// A reset token proves the mailbox, so a swept account is now verified.
		if (cleared) {
			runRaw(
				db,
				`UPDATE theauth_email_accounts
				 SET email_verified = 1, verification_token = NULL, verification_expires = NULL
				 WHERE id = ?`,
				[row.id as string],
			);
			contests.settle(userId);
		}
		await shared.confirmAddress(userId);

		// A completed reset satisfies an admin-forced password change.
		try {
			runRaw(db, `UPDATE theauth_users SET force_password_reset = 0 WHERE id = ?`, [userId]);
		} catch {
			// Older schemas without the column have nothing to clear.
		}
		if (config.signInGate) await config.signInGate.onPasswordChanged(userId);

		await passwordSessions.revokeAll(userId);

		return { success: true };
	}

	async function changePassword(
		userId: string,
		currentPassword: string,
		newPassword: string,
		context?: { request?: Request },
	): ReturnType<EmailAuthModule["changePassword"]> {
		const result = findUserById(userId);
		if (!result) {
			throw new EmailAuthError(ErrorCodes.USER_NOT_FOUND, "User not found.");
		}

		const { account } = result;

		const passwordOk = await verifyPassword(currentPassword, account.password_hash);
		if (!passwordOk) {
			throw new EmailAuthError(ErrorCodes.WRONG_PASSWORD, "Current password is incorrect.");
		}

		const strength = validatePasswordStrength(newPassword, passwordConfig);
		if (!strength.valid) {
			throw new EmailAuthError(
				ErrorCodes.INVALID_PASSWORD,
				strength.reason ?? "Password does not meet requirements.",
			);
		}

		const passwordHash = await hashPassword(newPassword);

		return passwordSessions.change(userId, context?.request, async () => {
			storeHash(userId, passwordHash);
			if (config.signInGate) await config.signInGate.onPasswordChanged(userId);
		});
	}

	function storeHash(userId: string, passwordHash: string): void {
		runRaw(
			db,
			`UPDATE theauth_email_accounts SET password_hash = ?, updated_at = ? WHERE user_id = ?`,
			[passwordHash, Date.now(), userId],
		);
	}

	// Let the gate finish an admin-forced password change for email accounts.
	if (config.signInGate) {
		config.signInGate.registerPasswordCredentialCheck(
			async (userId) => findUserById(userId) !== null,
		);
		config.signInGate.registerPasswordChanger(async (userId, newPassword) => {
			if (!findUserById(userId)) return "no_account";
			const strength = validatePasswordStrength(newPassword, passwordConfig);
			if (!strength.valid)
				return { error: strength.reason ?? "Password does not meet requirements." };
			const passwordHash = await hashPassword(newPassword);
			await passwordSessions.writeEndingSessions(userId, async () =>
				storeHash(userId, passwordHash),
			);
			return "changed";
		});
	}

	async function getUser(userId: string): Promise<EmailUser | null> {
		const result = findUserById(userId);
		if (!result) return null;
		return rowToEmailUser(result.user, result.account);
	}

	async function getUserByEmail(email: string): Promise<EmailUser | null> {
		const result = findUserByEmail(email);
		if (!result) return null;
		return rowToEmailUser(result.user, result.account);
	}

	const cookie = { cookieName: config.sessionManager?.cookieName };
	const handleRequest = createRequestHandler(
		cookie,
		{
			signUp,
			signIn,
			verifyEmail,
			requestReset,
			resetPassword,
			changePassword,
		},
		passwordSessions.sessionUser,
	);

	return {
		signUp,
		signIn,
		verifyEmail,
		requestReset,
		resetPassword,
		changePassword,
		getUser,
		getUserByEmail,
		handleRequest,
	};
}
