/** Shared state of the conformance harness. */

import { eq } from "drizzle-orm";
import { createTotpModule } from "../../src/auth/totp.js";
import { sessionFamilies, totpRecords } from "../../src/db/schema.js";
import type { Session } from "../../src/session/session.js";
import type { Reply, ScenarioConfig, TestUser, World } from "./world.js";
import { REMEMBER_COOKIE, SESSION_COOKIE } from "./world.js";

export type Step = Record<string, unknown> & { op: string };

export interface Scenario {
	name: string;
	config: ScenarioConfig;
	steps: Step[];
}

export interface Saved {
	user: string;
	session: string;
	remember: string;
	sessionRaw: string;
	rememberRaw: string;
	signedIn: Session;
}

export interface Expectation {
	ok?: boolean;
	code?: string;
	rotated?: boolean;
	generation?: number;
	sameAs?: string;
	family?: boolean;
	method?: string;
	distinct?: number;
	count?: number;
	dormant?: number;
}

export interface Harness {
	world: World;
	users: Map<string, TestUser & { totp?: string }>;
	saved: Map<string, Saved>;
	skipped: Set<string>;
	skips: string[];
	issued: string[];
}

export const str = (step: Step, key: string): string => (step[key] as string | undefined) ?? "";

export function need<T>(value: T | undefined | null, what: string): T {
	if (value === undefined || value === null) throw new Error(`missing ${what}`);
	return value;
}

export const userOf = (h: Harness, name: string) => need(h.users.get(name), `user ${name}`);
export const savedOf = (h: Harness, name: string) => need(h.saved.get(name), `saved ${name}`);
export const sessions = (h: Harness) =>
	need(h.world.instance().auth.auth.session, "session manager");
export const devices = (h: Harness) =>
	need(h.world.instance().auth.persistentSessions, "persistent sessions");

export async function familyOf(h: Harness, token: string) {
	const id = token.split(".")[0] ?? "";
	const rows = await h.world.db.select().from(sessionFamilies).where(eq(sessionFamilies.id, id));
	return rows[0];
}

export function keep(h: Harness, user: string, reply: Reply, previous?: Saved): Saved {
	const next: Saved = {
		...(previous ?? {
			session: "",
			remember: "",
			sessionRaw: "",
			rememberRaw: "",
			signedIn: {} as Session,
		}),
		user,
	};
	if (reply.cookies[SESSION_COOKIE]) {
		next.session = reply.cookies[SESSION_COOKIE];
		next.sessionRaw = reply.raw[SESSION_COOKIE] ?? "";
	}
	if (reply.cookies[REMEMBER_COOKIE]) {
		next.remember = reply.cookies[REMEMBER_COOKIE];
		next.rememberRaw = reply.raw[REMEMBER_COOKIE] ?? "";
	}
	h.issued.push(...[next.session, next.remember].filter(Boolean));
	return next;
}

export async function ensureTotp(h: Harness, name: string): Promise<string> {
	const user = userOf(h, name);
	if (user.totp) return user.totp;
	const { secret } = await createTotpModule({}, h.world.db).setup(user.id);
	await h.world.db
		.update(totpRecords)
		.set({ enabled: true })
		.where(eq(totpRecords.userId, user.id));
	user.totp = secret;
	return secret;
}
