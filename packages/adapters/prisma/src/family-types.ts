/** Persistent session storage, matching migration 0016. Times are whole epoch seconds. */

/** One remembered device sign-in. */
export interface PrismaSessionFamily {
	id: string;
	userId: string;
	sessionId: string;
	previousSessionId: string | null;
	generation: number;
	parentGeneration: number;
	rerotatedFrom: number;
	verifierHash: string;
	securityStamp: string;
	method: string;
	authMethods: unknown;
	authTime: number;
	userAgent: string;
	ip: string;
	label: string;
	createdAt: number;
	rotatedAt: number;
	lastUsedAt: number;
	usedAt: number | null;
	idleTimeoutSeconds: number;
	expiresAt: number;
	forgottenAt: number | null;
	revokedAt: number | null;
	revokeReason: string;
}

export interface PrismaSessionFamilyToken {
	familyId: string;
	verifierHash: string;
	generation: number;
	createdAt: number;
}

export interface AdvanceSessionFamilyInput {
	familyId: string;
	fromGeneration: number;
	parentGeneration: number;
	rerotate: boolean;
	verifierHash: string;
	securityStamp: string;
	sessionId: string;
	fromSessionId: string;
	userAgent: string;
	ip: string;
	at: number;
	idleTimeoutSeconds: number;
	expiresAt: number;
}

export interface PrismaSessionFamilyAdapter {
	/** Writes the family and the hash of its first token together. */
	createSessionFamily(family: PrismaSessionFamily): Promise<void>;
	findSessionFamilyById(id: string): Promise<PrismaSessionFamily | null>;
	/** The family whose current session is `sessionId`, else the one that held it just before. */
	findSessionFamilyBySessionId(sessionId: string): Promise<PrismaSessionFamily | null>;
	findSessionFamilyTokenGeneration(familyId: string, verifierHash: string): Promise<number | null>;
	/** An identical existing row is not an error. */
	addSessionFamilyToken(token: PrismaSessionFamilyToken): Promise<void>;
	/** One conditional update, so parallel callers agree on a single winner. Returns the count. */
	advanceSessionFamily(input: AdvanceSessionFamilyInput): Promise<number>;
	markSessionFamilyUsed(sessionId: string, at: number): Promise<void>;
	rebindSessionFamily(id: string, fromSessionId: string, toSessionId: string): Promise<number>;
	/** Keeps an earlier revocation. Returns how many rows this call revoked. */
	revokeSessionFamily(id: string, reason: string, at: number): Promise<number>;
	forgetSessionFamily(id: string, at: number): Promise<number>;
	renameSessionFamily(id: string, label: string): Promise<void>;
	/** Replaces the security stamp of a user's families that hold one of `from`. */
	restampSessionFamilies(userId: string, from: string[], to: string): Promise<void>;
	/** Unrevoked families of a user, forgotten ones included, newest first. */
	listSessionFamilies(userId: string, exceptSessionId?: string): Promise<PrismaSessionFamily[]>;
	/** Deletes every family and token row of a user. */
	eraseSessionFamilies(userId: string): Promise<void>;
}
