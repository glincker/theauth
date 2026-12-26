/**
 * The writes that guard accounts (counters, claim cleanup, single use rows) against real servers.
 * Each provider is skipped unless THEAUTH_TEST_PG_URL or THEAUTH_TEST_MYSQL_URL is set.
 */

import { and, eq, sql } from "drizzle-orm";
import * as jose from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
	claimVerifiedMailbox,
	contestUnverifiedAccount,
	holdProofForNewAddress,
	isMailboxProven,
	settleContestedAccount,
} from "../../src/auth/email-claim.js";
import { createJwtSessionModule } from "../../src/auth/jwt-session.js";
import { MOBILE_EXCHANGE } from "../../src/auth/oauth/mobile.js";
import { oauthAccounts } from "../../src/auth/oauth/schema.js";
import { createOidcProviderModule } from "../../src/auth/oidc-provider.js";
import { createPasskeyModule, PASSKEY_ERROR, PasskeyError } from "../../src/auth/passkey.js";
import { createPhoneAuthModule } from "../../src/auth/phone.js";
import { createRequestUserResolver } from "../../src/auth/request-user.js";
import { createTotpModule } from "../../src/auth/totp.js";
import { createTotpAttempts } from "../../src/auth/totp-attempts.js";
import { claimCount } from "../../src/db/claim.js";
import type { Database } from "../../src/db/database.js";
import * as schema from "../../src/db/schema.js";
import { createSessionManager } from "../../src/session/session.js";
import { databaseStorage } from "../../src/storage/database.js";
import { vaultConnections } from "../../src/vault/schema.js";
import { totpCode } from "../totp-code.js";
import type { Provider } from "./security-writes-db.js";
import {
	CLEAR_ON_CLAIM,
	dropScratch,
	openScratch,
	run,
	withoutOptionalTables,
} from "./security-writes-db.js";

const SERVERS: [Provider, string | undefined][] = [
	["postgres", process.env.THEAUTH_TEST_PG_URL],
	["mysql", process.env.THEAUTH_TEST_MYSQL_URL],
];

const PARALLEL = 24;
const RACERS = 8;
const SECRET = "security-writes-session-secret-at-least-32-chars";

let seq = 0;
const uid = (prefix: string): string => `${prefix}-${++seq}`;

async function addUser(db: Database, id = uid("user")): Promise<string> {
	const now = new Date();
	await db
		.insert(schema.users)
		.values({ id, email: `${id}@example.com`, createdAt: now, updatedAt: now });
	return id;
}

/** Run `hook` once, right after the nth statement issued through the returned database settles. */
function interleaveAfter(db: Database, nth: number, hook: () => Promise<void>): Database {
	let statements = 0;
	const wrap = (target: object): object =>
		new Proxy(target, {
			get(obj, prop) {
				const member: unknown = Reflect.get(obj, prop);
				if (typeof member !== "function") return member;
				if (prop === "then") {
					return (resolve: (v: unknown) => void, reject: (e: unknown) => void) => {
						const current = ++statements;
						new Promise<unknown>((ok, fail) => Reflect.apply(member, obj, [ok, fail]))
							.then(async (value) => {
								if (current === nth) await hook();
								return value;
							})
							.then(resolve, reject);
					};
				}
				return (...args: unknown[]) => {
					const result: unknown = Reflect.apply(member, obj, args);
					return typeof result === "object" && result !== null ? wrap(result) : result;
				};
			},
		});
	return wrap(db) as Database;
}

type Then = (ok: unknown, fail: unknown) => unknown;

/** Holds each SELECT until `RACERS` of them are waiting, so every racer reads before any writes. */
function lockstep(db: Database): { db: Database; arm: (rounds?: number) => void } {
	let rounds = 0;
	let waiting: Array<() => void> = [];
	const barrier = () =>
		new Promise<void>((resolve) => {
			waiting.push(resolve);
			if (waiting.length < RACERS) return;
			const release = waiting;
			waiting = [];
			rounds = Math.max(0, rounds - 1);
			for (const r of release) r();
		});
	const wrap = (target: object): object =>
		new Proxy(target, {
			get(obj, prop) {
				const member: unknown = Reflect.get(obj, prop, obj);
				if (typeof member !== "function") return member;
				if (prop === "then") {
					const gate = rounds > 0 ? barrier() : Promise.resolve();
					return (ok: unknown, fail: unknown) =>
						gate
							.then(() => new Promise((a, b) => (member as Then).call(obj, a, b)))
							.then(ok as (v: unknown) => unknown, fail as (e: unknown) => unknown);
				}
				return (...args: unknown[]) => {
					const out: unknown = Reflect.apply(member, obj, args);
					return typeof out === "object" && out !== null ? wrap(out) : out;
				};
			},
		});
	const view = new Proxy(db, {
		get(target, prop) {
			const member: unknown = Reflect.get(target, prop, target);
			if (typeof member !== "function") return member;
			if (prop !== "select") return member.bind(target);
			return (...args: unknown[]) => wrap(Reflect.apply(member, target, args) as object);
		},
	});
	return {
		db: view,
		arm: (n = 1) => {
			rounds = n;
		},
	};
}

/** Credentials of every kind the claim removes. */
async function plant(db: Database, userId: string): Promise<void> {
	const now = new Date();
	const later = new Date(Date.now() + 3_600_000);
	const id = (kind: string) => `${userId}-${kind}`;
	await createSessionManager({ secret: SECRET }, db).create(userId);
	await db.insert(schema.totpRecords).values({
		userId,
		secret: "S",
		enabled: true,
		backupCodes: [],
		createdAt: now,
		updatedAt: now,
	});
	await db.insert(schema.apiKeys).values({
		id: id("key"),
		userId,
		name: "n",
		keyHash: id("kh"),
		keyPrefix: "p",
		permissions: [],
		createdAt: now,
	});
	await db.insert(schema.trustedDevices).values({
		id: id("dev"),
		userId,
		fingerprint: "fp",
		label: "l",
		trustedAt: now,
		expiresAt: later,
	});
	await db.insert(schema.oidcRefreshTokens).values({
		id: id("oidc"),
		tokenHash: id("oh"),
		clientId: "c",
		userId,
		scopes: "openid",
		expiresAt: later,
		createdAt: now,
	});
	await db
		.insert(schema.jwtRefreshTokens)
		.values({ id: id("jwt"), tokenHash: id("jh"), userId, expiresAt: later, createdAt: now });
	await db
		.insert(schema.refreshTokenFamilies)
		.values({ id: id("fam"), userId, absoluteExpiresAt: later, createdAt: now });
	await db.insert(schema.refreshTokens).values({
		id: id("rt"),
		familyId: id("fam"),
		tokenHash: id("rh"),
		expiresAt: later,
		createdAt: now,
	});
	await db.insert(schema.usernameAccounts).values({
		id: id("un"),
		userId,
		username: id("name"),
		passwordHash: "h",
		createdAt: now,
		updatedAt: now,
	});
	await db.insert(oauthAccounts).values({
		id: id("oa"),
		userId,
		provider: "github",
		providerAccountId: id("pa"),
		accessToken: "t",
		createdAt: now,
		updatedAt: now,
	});
	await db.insert(schema.passkeyCredentials).values({
		id: id("pk"),
		userId,
		credentialId: id("cred"),
		publicKey: "k",
		createdAt: now,
		lastUsedAt: now,
	});
	await db.insert(schema.oneTimeTokens).values({
		id: id("ot"),
		tokenHash: id("th"),
		purpose: "custom",
		identifier: MOBILE_EXCHANGE,
		metadata: { userId },
		expiresAt: later,
		createdAt: now,
	});
	await db.insert(schema.oauthClients).values({
		id: id("client"),
		clientId: id("cid"),
		redirectUris: ["https://app.example.com/cb"],
		grantTypes: ["authorization_code"],
		responseTypes: ["code"],
		createdAt: now,
		updatedAt: now,
	});
	await db.insert(schema.oauthAuthorizationCodes).values({
		id: id("code"),
		code: id("c"),
		clientId: id("cid"),
		userId,
		redirectUri: "https://app.example.com/cb",
		scopes: "read",
		expiresAt: later,
		createdAt: now,
	});
	await db.insert(schema.oidcAuthCodes).values({
		id: id("oac"),
		codeHash: id("och"),
		clientId: "c",
		userId,
		redirectUri: "https://app.example.com/cb",
		scopes: "openid",
		expiresAt: later,
		createdAt: now,
	});
	await db.insert(schema.agents).values({
		id: id("agent"),
		ownerId: userId,
		name: "a",
		type: "autonomous",
		tokenHash: id("ah"),
		tokenPrefix: "tp",
		createdAt: now,
		updatedAt: now,
	});
	await run(
		db,
		`INSERT INTO theauth_email_accounts VALUES ('${userId}', 'salt:hash', 0, 'v', 'r', 0)`,
	);
}

async function credentialCounts(db: Database, userId: string): Promise<number[]> {
	const owned = [
		schema.sessions,
		schema.totpRecords,
		schema.apiKeys,
		schema.trustedDevices,
		schema.oidcRefreshTokens,
		schema.jwtRefreshTokens,
		schema.refreshTokenFamilies,
		schema.usernameAccounts,
		oauthAccounts,
		schema.passkeyCredentials,
		schema.oauthAuthorizationCodes,
		schema.oidcAuthCodes,
	] as const;
	const counts: number[] = [];
	for (const table of owned) {
		counts.push((await db.select().from(table).where(eq(table.userId, userId))).length);
	}
	const tokens = await db
		.select()
		.from(schema.refreshTokens)
		.where(eq(schema.refreshTokens.familyId, `${userId}-fam`));
	const codes = await db
		.select()
		.from(schema.oneTimeTokens)
		.where(eq(schema.oneTimeTokens.id, `${userId}-ot`));
	return [...counts, tokens.length, codes.length];
}

const agentStatus = async (db: Database, userId: string) =>
	(await db.select().from(schema.agents).where(eq(schema.agents.ownerId, userId)))[0]?.status;

async function emailRow(db: Database, userId: string) {
	const rows = await (
		db as unknown as { execute: (q: ReturnType<typeof sql>) => Promise<unknown> }
	).execute(
		sql`SELECT password_hash, email_verified, verification_token, reset_token FROM theauth_email_accounts WHERE user_id = ${userId}`,
	);
	// node-postgres answers { rows }, mysql2 answers [rows, fields].
	const result = rows as { rows?: unknown[] } & unknown[][];
	return result.rows ? result.rows[0] : result[0]?.[0];
}

for (const [provider, url] of SERVERS) {
	describe.skipIf(!url)(`security writes on ${provider}`, { timeout: 120_000 }, () => {
		let db: Database;

		beforeAll(async () => {
			db = await openScratch(provider, url as string);
		}, 120_000);

		afterAll(async () => {
			if (db) await dropScratch(db, provider, url as string);
		}, 120_000);

		describe("database storage incr", () => {
			const expire = (key: string) =>
				db
					.update(schema.secondaryStorageEntries)
					.set({ expiresAt: 1 })
					.where(eq(schema.secondaryStorageEntries.storageKey, key));

			it("counts every parallel increment of a new key", async () => {
				const storage = databaseStorage(db);
				const key = uid("fresh");
				const results = await Promise.all(
					Array.from({ length: PARALLEL }, () => storage.incr(key, 60)),
				);
				expect(await storage.get(key)).toBe(String(PARALLEL));
				expect(Math.max(...results.map((r) => r.count))).toBe(PARALLEL);
				expect(new Set(results.map((r) => r.expiresAt)).size).toBe(1);
			});

			it("opens one new window when parallel callers find an expired one", async () => {
				const storage = databaseStorage(db);
				const key = uid("expired");
				await storage.incr(key, 60);
				await expire(key);
				await Promise.all(Array.from({ length: PARALLEL }, () => storage.incr(key, 60)));
				expect(await storage.get(key)).toBe(String(PARALLEL));
			});

			it.each([
				1, 2, 3,
			])("counts both callers when another lands after statement %i", async (nth) => {
				const other = databaseStorage(db);
				const key = uid("window");
				let otherCount = 0;
				const racing = databaseStorage(
					interleaveAfter(db, nth, async () => {
						otherCount = (await other.incr(key, 60)).count;
					}),
				);
				const mine = (await racing.incr(key, 60)).count;
				expect([mine, otherCount].sort((a, b) => a - b)).toEqual([1, 2]);
				expect(await other.get(key)).toBe("2");
			});

			it("deletes a counter", async () => {
				const storage = databaseStorage(db);
				const key = uid("gone");
				await storage.incr(key, 60);
				await storage.delete(key);
				expect(await storage.get(key)).toBeNull();
				expect((await storage.incr(key, 60)).count).toBe(1);
			});
		});

		describe("stored access and phone codes", () => {
			it("removes stored OAuth tokens and vault grants in the claim", async () => {
				const user = await addUser(db);
				const client = uid("client");
				const now = new Date();
				await db.insert(schema.oauthClients).values({
					id: `${client}-id`,
					clientId: client,
					redirectUris: ["https://app.example.com/cb"],
					grantTypes: ["authorization_code"],
					responseTypes: ["code"],
					createdAt: now,
					updatedAt: now,
				});
				await db.insert(schema.oauthAccessTokens).values({
					id: `${user}-token`,
					accessToken: `${user}-access`,
					refreshToken: `${user}-refresh`,
					clientId: client,
					userId: user,
					scopes: "mcp",
					accessTokenExpiresAt: new Date(Date.now() + 60_000),
					createdAt: now,
				});
				await db.insert(vaultConnections).values({
					id: `${user}-vc`,
					userId: user,
					provider: "github",
					providerAccountId: "acct",
					accessTokenEnc: "enc",
					keyId: "k1",
					scopes: [],
					createdAt: now,
					updatedAt: now,
				});
				const seconds = Math.floor(Date.now() / 1000);
				await db.insert(schema.agents).values({
					id: `${user}-agent`,
					ownerId: user,
					name: "d",
					type: "device",
					tokenHash: `${user}-th`,
					tokenPrefix: "tp",
					createdAt: now,
					updatedAt: now,
				});
				await db.insert(schema.devices).values({
					id: `${user}-device`,
					agentId: `${user}-agent`,
					ownerId: user,
					name: "d",
					status: "active",
					groups: [],
					createdAt: seconds,
					updatedAt: seconds,
				});
				await db.insert(schema.deviceCredentials).values({
					id: `${user}-dc`,
					deviceId: `${user}-device`,
					kind: "psk",
					lookup: `${user}-lookup`,
					status: "active",
					createdAt: seconds,
				});

				await claimVerifiedMailbox(db, user, CLEAR_ON_CLAIM);

				const tokens = await db
					.select({ id: schema.oauthAccessTokens.id })
					.from(schema.oauthAccessTokens)
					.where(eq(schema.oauthAccessTokens.userId, user));
				expect(tokens).toHaveLength(0);
				const vault = await db
					.select({ id: vaultConnections.id })
					.from(vaultConnections)
					.where(eq(vaultConnections.userId, user));
				expect(vault).toHaveLength(0);
				const device = await db
					.select({ status: schema.deviceCredentials.status })
					.from(schema.deviceCredentials)
					.where(eq(schema.deviceCredentials.id, `${user}-dc`));
				expect(device[0]?.status).toBe("revoked");
			});

			it("settles a contested account once and leaves an unusable password row", async () => {
				const user = await addUser(db);
				const now = new Date();
				await db.insert(schema.usernameAccounts).values({
					id: `${user}-pw`,
					userId: user,
					username: `email:${user}@example.com`,
					passwordHash: "hash",
					createdAt: now,
					updatedAt: now,
				});
				await Promise.all([
					contestUnverifiedAccount(db, user, false),
					contestUnverifiedAccount(db, user, false),
				]);
				expect(await settleContestedAccount(db, user)).toBe(true);
				expect(await settleContestedAccount(db, user)).toBe(false);
				const rows = await db
					.select({ hash: schema.usernameAccounts.passwordHash })
					.from(schema.usernameAccounts)
					.where(eq(schema.usernameAccounts.userId, user));
				expect(rows).toEqual([{ hash: "cleared" }]);
			});

			it("caps parallel phone guesses and redeems a code once", async () => {
				let code = "";
				const phone = createPhoneAuthModule(
					{
						maxAttempts: 5,
						attemptLimit: { max: 100, window: 300 },
						sendSms: async (_number, sent) => {
							code = sent;
						},
					},
					db,
					createSessionManager({ secret: SECRET }, db),
				);
				await phone.sendCode("+14155550001");
				const wrong = code === "000000" ? "111111" : "000000";
				await Promise.all(
					Array.from({ length: PARALLEL }, () => phone.verifyCode("+14155550001", wrong)),
				);
				const spent = await db
					.select({ attempts: schema.phoneVerifications.attempts })
					.from(schema.phoneVerifications)
					.where(eq(schema.phoneVerifications.phoneNumber, "+14155550001"));
				expect(spent[0]?.attempts).toBe(5);
				expect(await phone.verifyCode("+14155550001", code)).toBeNull();

				await phone.sendCode("+14155550002");
				const results = await Promise.all(
					Array.from({ length: 4 }, () => phone.verifyCode("+14155550002", code)),
				);
				expect(results.filter((r) => r !== null)).toHaveLength(1);
			});
		});

		describe("TOTP guess budget", () => {
			it("never lets parallel guesses overrun the limit", async () => {
				const storage = databaseStorage(db);
				const attempts = createTotpAttempts(storage, { max: 5, window: 300 });
				const user = uid("guesser");
				let checks = 0;
				const guess = () =>
					attempts.guard(
						user,
						async () => ++checks,
						() => false,
					);
				const results = await Promise.all(Array.from({ length: PARALLEL }, guess));
				const allowed = results.filter((r) => !r.limited).length;
				expect(allowed).toBeGreaterThanOrEqual(1);
				expect(allowed).toBeLessThanOrEqual(5);
				expect(checks).toBe(allowed);
				expect((await guess()).limited).toBe(true);
				await attempts.clear(user);
				expect((await guess()).limited).toBe(false);
			});

			it("limits the HTTP route and clears the count on a correct code", async () => {
				const user = await addUser(db);
				const sessions = createSessionManager({ secret: SECRET }, db);
				const totp = createTotpModule(
					// The guess budget is under test, and the same code is used twice.
					{ attemptStorage: databaseStorage(db), allowCodeReuse: true },
					db,
					{
						resolveUser: createRequestUserResolver(db, sessions, null),
					},
				);
				const { token } = await sessions.create(user);
				const record = await totp.setup(user);
				expect((await totp.enable(user, await totpCode(record.secret))).enabled).toBe(true);
				const verify = async (code: string) =>
					(
						await totp.handleRequest(
							new Request("http://localhost/auth/2fa/verify", {
								method: "POST",
								headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
								body: JSON.stringify({ code }),
							}),
						)
					)?.status;
				for (let i = 0; i < 4; i++) expect(await verify("not-a-code")).not.toBe(429);
				expect(await verify(await totpCode(record.secret))).toBe(200);
				for (let i = 0; i < 5; i++) expect(await verify("not-a-code")).not.toBe(429);
				expect(await verify(await totpCode(record.secret))).toBe(429);
			});
		});

		describe("mailbox claim cleanup", () => {
			it("removes the claimed user's credentials and nobody else's", async () => {
				const squatted = await addUser(db);
				const bystander = await addUser(db);
				await plant(db, squatted);
				await plant(db, bystander);
				const before = await credentialCounts(db, bystander);
				expect(before.every((n) => n === 1)).toBe(true);
				const sessions = createSessionManager({ secret: SECRET }, db);

				await claimVerifiedMailbox(db, squatted, CLEAR_ON_CLAIM, (id) => sessions.revokeAll(id));

				expect((await credentialCounts(db, squatted)).every((n) => n === 0)).toBe(true);
				expect(await credentialCounts(db, bystander)).toEqual(before);
				expect(await agentStatus(db, squatted)).toBe("revoked");
				expect(await agentStatus(db, bystander)).toBe("active");
				expect(await emailRow(db, squatted)).toEqual({
					password_hash: "cleared",
					email_verified: 1,
					verification_token: null,
					reset_token: null,
				});
				expect(await emailRow(db, bystander)).toMatchObject({ password_hash: "salt:hash" });
				expect(await isMailboxProven(db, squatted)).toBe(true);
				expect(await isMailboxProven(db, bystander)).toBe(false);
			});

			it("survives two claims running at once", async () => {
				const user = await addUser(db);
				await plant(db, user);
				await Promise.all([
					claimVerifiedMailbox(db, user, CLEAR_ON_CLAIM),
					claimVerifiedMailbox(db, user, CLEAR_ON_CLAIM),
				]);
				expect((await credentialCounts(db, user)).every((n) => n === 0)).toBe(true);
				expect(await isMailboxProven(db, user)).toBe(true);
			});

			it("keeps credentials when a moved account proves its new address", async () => {
				const user = await addUser(db);
				await plant(db, user);
				const flag = (emailVerified: number) =>
					db.update(schema.users).set({ emailVerified }).where(eq(schema.users.id, user));
				await flag(1);
				const before = await credentialCounts(db, user);
				await holdProofForNewAddress(db, user);
				await flag(0);
				expect(await isMailboxProven(db, user)).toBe(false);
				await claimVerifiedMailbox(db, user, CLEAR_ON_CLAIM);
				expect(await isMailboxProven(db, user)).toBe(true);
				expect(await credentialCounts(db, user)).toEqual(before);
			});

			it("skips tables a deployment never created", async () => {
				const user = await addUser(db);
				await withoutOptionalTables(db, async () => {
					await claimVerifiedMailbox(db, user, CLEAR_ON_CLAIM);
					expect(await isMailboxProven(db, user)).toBe(true);
				});
			});
		});

		describe("conditional writes have one winner", () => {
			it("reports one changed row across parallel deletes and updates", async () => {
				const user = await addUser(db);
				const now = new Date();
				const id = uid("claim");
				await db.insert(schema.jwtRefreshTokens).values({
					id,
					tokenHash: id,
					userId: user,
					expiresAt: new Date(Date.now() + 60_000),
					createdAt: now,
				});
				const mark = () =>
					claimCount(
						db
							.update(schema.jwtRefreshTokens)
							.set({ used: true })
							.where(
								and(eq(schema.jwtRefreshTokens.id, id), eq(schema.jwtRefreshTokens.used, false)),
							),
					);
				const drop = () =>
					claimCount(db.delete(schema.jwtRefreshTokens).where(eq(schema.jwtRefreshTokens.id, id)));
				for (const claim of [mark, drop]) {
					const won = await Promise.all(Array.from({ length: PARALLEL }, claim));
					expect(won.reduce((a, b) => a + b, 0)).toBe(1);
				}
			});

			it("spends a JWT refresh token once", async () => {
				const user = await addUser(db);
				const race = lockstep(db);
				const mod = createJwtSessionModule({ secret: SECRET }, race.db);
				const created = await mod.createSession({ id: user });
				if (!created.success) throw new Error("createSession failed");
				race.arm();
				const results = await Promise.all(
					Array.from({ length: RACERS }, () => mod.refreshSession(created.data.refreshToken)),
				);
				expect(results.filter((r) => r.success)).toHaveLength(1);
			});

			it("spends an OIDC code and an OIDC refresh token once", async () => {
				const user = await addUser(db);
				const race = lockstep(db);
				const { privateKey } = await jose.generateKeyPair("RS256", { extractable: true });
				const mod = createOidcProviderModule(
					{ issuer: "https://auth.test.com", signingKey: privateKey as CryptoKey },
					race.db,
					async (sub) => ({ sub }),
				);
				const client = await mod.registerClient({
					clientName: "Race App",
					redirectUris: ["https://app.example.com/callback"],
				});
				if (!client.success) throw new Error("registerClient failed");
				const credentials = {
					clientId: client.data.clientId,
					clientSecret: client.data.clientSecret ?? undefined,
				};
				const authorized = await mod.authorize({
					clientId: client.data.clientId,
					redirectUri: "https://app.example.com/callback",
					responseType: "code",
					scope: "openid email",
					state: "s",
					userId: user,
					consentGranted: true,
				});
				if (!authorized.success) throw new Error("authorize failed");
				// The code is read once before the claim, the refresh path reads the client and the token.
				race.arm();
				const exchanged = await Promise.all(
					Array.from({ length: RACERS }, () =>
						mod.exchangeToken({
							...credentials,
							grantType: "authorization_code",
							code: authorized.data.code,
							redirectUri: "https://app.example.com/callback",
						}),
					),
				);
				const winners = exchanged.flatMap((r) => (r.success ? [r.data] : []));
				expect(winners).toHaveLength(1);
				const refreshToken = winners[0]?.refreshToken;
				if (!refreshToken) throw new Error("no refresh token");
				race.arm(2);
				const refreshed = await Promise.all(
					Array.from({ length: RACERS }, () =>
						mod.exchangeToken({ ...credentials, grantType: "refresh_token", refreshToken }),
					),
				);
				// A reused token ends the family, so the winner may be refused too and keeps nothing.
				const rotated = refreshed.flatMap((r) => (r.success ? [r.data] : []));
				expect(rotated.length).toBeLessThanOrEqual(1);
				for (const { refreshToken: next } of rotated) {
					if (!next) continue;
					const reused = await mod.exchangeToken({
						...credentials,
						grantType: "refresh_token",
						refreshToken: next,
					});
					expect(reused.success).toBe(false);
				}
			});

			it("spends a passkey challenge once", async () => {
				const race = lockstep(db);
				const mod = createPasskeyModule(
					{
						rpName: "Test",
						rpId: "example.com",
						origin: "https://example.com",
						attestation: "none",
						userVerification: "preferred",
						challengeTimeout: 60_000,
					},
					race.db,
				);
				const challenge = uid("challenge");
				await db.insert(schema.passkeyChallenges).values({
					id: challenge,
					challenge,
					userId: null,
					type: "authentication",
					expiresAt: new Date(Date.now() + 60_000),
					createdAt: new Date(),
				});
				const b64 = (s: string) => Buffer.from(s, "binary").toString("base64url");
				const clientDataJSON = b64(
					JSON.stringify({ type: "webauthn.get", challenge, origin: "https://example.com" }),
				);
				const attempt = () =>
					mod
						.verifyAuthentication({
							id: "no-cred",
							rawId: "no-cred",
							type: "public-key",
							response: {
								clientDataJSON,
								authenticatorData: b64("\0".repeat(37)),
								signature: b64("\0".repeat(64)),
							},
						})
						.then(
							() => "ok",
							(err: unknown) => (err instanceof PasskeyError ? err.code : String(err)),
						);
				race.arm();
				const codes = await Promise.all(Array.from({ length: RACERS }, attempt));
				expect(codes.filter((c) => c === PASSKEY_ERROR.CHALLENGE_NOT_FOUND)).toHaveLength(
					RACERS - 1,
				);
				expect(codes).toContain(PASSKEY_ERROR.CREDENTIAL_NOT_FOUND);
			});
		});
	});
}
