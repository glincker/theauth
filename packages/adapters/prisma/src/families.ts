/** Persistent session families over Prisma. The conditional updates mirror the core store. */

import type { PrismaSessionFamily, PrismaSessionFamilyAdapter } from "./family-types.js";

type Where = Record<string, unknown>;

interface FamilyDelegate {
	findFirst(args: { where?: Where }): Promise<unknown>;
	findMany(args: {
		where?: Where;
		orderBy?: Array<Record<string, "asc" | "desc">>;
	}): Promise<unknown[]>;
	create(args: { data: unknown }): Promise<unknown>;
	updateMany(args: { where: Where; data: unknown }): Promise<{ count: number }>;
	deleteMany(args: { where?: Where }): Promise<{ count: number }>;
}

export interface FamilyDelegates {
	theAuthSessionFamily: FamilyDelegate;
	theAuthSessionFamilyToken: FamilyDelegate;
}

/** Optional on purpose: a client generated from an older schema keeps type checking. */
export interface FamilyClient extends Partial<FamilyDelegates> {
	$transaction<T>(fn: (tx: Partial<FamilyDelegates>) => Promise<T>): Promise<T>;
}

const NUMBERS = [
	"generation",
	"parentGeneration",
	"rerotatedFrom",
	"authTime",
	"createdAt",
	"rotatedAt",
	"lastUsedAt",
	"usedAt",
	"idleTimeoutSeconds",
	"expiresAt",
	"forgottenAt",
	"revokedAt",
] as const;

/** Prisma returns BigInt columns as bigint. Every value here fits a number exactly. */
function toFamily(row: unknown): PrismaSessionFamily {
	const out = { ...(row as Record<string, unknown>) };
	for (const key of NUMBERS) if (out[key] !== null) out[key] = Number(out[key]);
	return out as unknown as PrismaSessionFamily;
}

const codeOf = (error: unknown): unknown => (error as { code?: unknown } | null)?.code;

function delegates(client: Partial<FamilyDelegates>): FamilyDelegates {
	const { theAuthSessionFamily, theAuthSessionFamilyToken } = client;
	if (!theAuthSessionFamily || !theAuthSessionFamilyToken) {
		throw new Error(
			"theauth-prisma: the client has no theAuthSessionFamily models. Copy them from schema.prisma, migrate and run prisma generate.",
		);
	}
	return { theAuthSessionFamily, theAuthSessionFamilyToken };
}

async function erase(client: FamilyDelegates, userId: string): Promise<void> {
	const rows = await client.theAuthSessionFamily.findMany({ where: { userId } });
	const ids = rows.map((row) => (row as { id: string }).id);
	if (ids.length > 0) {
		await client.theAuthSessionFamilyToken.deleteMany({ where: { familyId: { in: ids } } });
	}
	await client.theAuthSessionFamily.deleteMany({ where: { userId } });
}

/** For user deletion: nothing to erase when persistent sessions were never set up. */
export async function eraseFamiliesIfPresent(client: FamilyClient, userId: string): Promise<void> {
	if (!client.theAuthSessionFamily || !client.theAuthSessionFamilyToken) return;
	try {
		await erase(delegates(client), userId);
	} catch (error) {
		// P2021: the table does not exist.
		if (codeOf(error) !== "P2021") throw error;
	}
}

export function createSessionFamilyMethods(client: FamilyClient): PrismaSessionFamilyAdapter {
	const families = () => delegates(client).theAuthSessionFamily;
	const tokens = () => delegates(client).theAuthSessionFamilyToken;

	const update = async (where: Where, data: unknown): Promise<number> =>
		(await families().updateMany({ where, data })).count;

	async function first(where: Where): Promise<PrismaSessionFamily | null> {
		const row = await families().findFirst({ where });
		return row ? toFamily(row) : null;
	}

	async function generationOf(familyId: string, verifierHash: string): Promise<number | null> {
		const row = await tokens().findFirst({ where: { familyId, verifierHash } });
		return row ? Number((row as { generation: unknown }).generation) : null;
	}

	return {
		async createSessionFamily(family) {
			delegates(client);
			await client.$transaction(async (tx) => {
				const scoped = delegates(tx);
				await scoped.theAuthSessionFamily.create({ data: family });
				await scoped.theAuthSessionFamilyToken.create({
					data: {
						familyId: family.id,
						verifierHash: family.verifierHash,
						generation: family.generation,
						createdAt: family.createdAt,
					},
				});
			});
		},
		findSessionFamilyById: (id) => first({ id }),
		async findSessionFamilyBySessionId(sessionId) {
			return (await first({ sessionId })) ?? first({ previousSessionId: sessionId });
		},
		findSessionFamilyTokenGeneration: generationOf,
		async addSessionFamilyToken(token) {
			try {
				await tokens().create({ data: token });
			} catch (error) {
				if (codeOf(error) !== "P2002") throw error;
				if ((await generationOf(token.familyId, token.verifierHash)) === null) throw error;
			}
		},
		advanceSessionFamily(input) {
			return update(
				{
					id: input.familyId,
					generation: input.fromGeneration,
					sessionId: input.fromSessionId,
					revokedAt: null,
					forgottenAt: null,
					...(input.rerotate && { rerotatedFrom: { not: input.parentGeneration } }),
				},
				{
					generation: input.fromGeneration + 1,
					parentGeneration: input.parentGeneration,
					...(input.rerotate && { rerotatedFrom: input.parentGeneration }),
					verifierHash: input.verifierHash,
					securityStamp: input.securityStamp,
					sessionId: input.sessionId,
					previousSessionId: input.fromSessionId,
					userAgent: input.userAgent,
					ip: input.ip,
					rotatedAt: input.at,
					lastUsedAt: input.at,
					usedAt: null,
					idleTimeoutSeconds: input.idleTimeoutSeconds,
					expiresAt: input.expiresAt,
				},
			);
		},
		async markSessionFamilyUsed(sessionId, at) {
			await update({ sessionId, usedAt: null, revokedAt: null }, { usedAt: at, lastUsedAt: at });
		},
		rebindSessionFamily: (id, from, to) =>
			update({ id, sessionId: from, revokedAt: null }, { sessionId: to, previousSessionId: from }),
		revokeSessionFamily: (id, reason, at) =>
			update({ id, revokedAt: null }, { revokedAt: at, revokeReason: reason }),
		forgetSessionFamily: (id, at) =>
			update({ id, revokedAt: null, forgottenAt: null }, { forgottenAt: at }),
		async renameSessionFamily(id, label) {
			await update({ id }, { label });
		},
		async restampSessionFamilies(userId, from, to) {
			await update({ userId, securityStamp: { in: from }, revokedAt: null }, { securityStamp: to });
		},
		async listSessionFamilies(userId, exceptSessionId) {
			const rows = await families().findMany({
				where: {
					userId,
					revokedAt: null,
					...(exceptSessionId && { sessionId: { not: exceptSessionId } }),
				},
				orderBy: [{ createdAt: "desc" }, { id: "desc" }],
			});
			return rows.map(toFamily);
		},
		async eraseSessionFamilies(userId) {
			delegates(client);
			await client.$transaction((tx) => erase(delegates(tx), userId));
		},
	};
}
