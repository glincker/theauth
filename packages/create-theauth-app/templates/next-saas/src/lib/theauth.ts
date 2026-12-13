import { createTheAuth } from "@glinr/theauth";
import { isAllowedGrant } from "./permissions";

type Instance = Awaited<ReturnType<typeof createTheAuth>>;

// Created on first use so `next build` never opens a database. The promise is cached,
// so requests that arrive together share one instance.
let instance: Promise<Instance> | null = null;

const DRIVER = "__DB_DRIVER__" as string;
// SQLite uses a file on disk (better-sqlite3), so data survives restarts.
const PROVIDER = DRIVER === "pg" ? "postgres" : DRIVER === "sql.js" ? "sqlite" : "sqlite-native";

const isDev = process.env["NODE_ENV"] === "development";

function requireSecret(): string {
	const value = process.env["THEAUTH_SECRET"];
	if (!value) throw new Error("THEAUTH_SECRET is not set. Fill it in .env.");
	return value;
}

/** The public origin. It decides the Secure cookie attribute, so only `next dev` may omit it. */
export function publicUrl(): string | undefined {
	const value = process.env["THEAUTH_URL"] || undefined;
	if (!isDev && !value?.startsWith("https://")) {
		throw new Error("THEAUTH_URL must be the https origin of this app outside `next dev`.");
	}
	return value;
}

async function create(): Promise<Instance> {
	const secret = requireSecret();
	return createTheAuth({
		database: {
			provider: PROVIDER,
			url: process.env["DATABASE_URL"] ?? "./theauth.db",
		},
		secret,
		baseUrl: publicUrl(),
		// Creates the agent tables.
		agents: { enabled: true },
		auth: { session: { secret } },
		// Unverified sign-up is for `next dev` only. Everywhere else theAuth refuses to
		// start until you add `emailVerification` with a function that sends the email.
		emailPassword: { requireVerification: !isDev },
		// Any signed-in user can call POST /api/auth/agents, so the server limits what
		// they may grant. This also runs when an agent is updated.
		hooks: {
			beforeAgentCreate: async ({ permissions }) =>
				isAllowedGrant(permissions)
					? undefined
					: { allow: false, reason: "Permission is not available to users of this app" },
		},
	});
}

export function getTheAuth(): Promise<Instance> {
	instance ??= create().catch((error: unknown) => {
		instance = null;
		throw error;
	});
	return instance;
}
