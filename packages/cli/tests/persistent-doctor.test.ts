import type { TheAuthConfig } from "@glinr/theauth";
import { describe, expect, it } from "vitest";
import type { RuleConfig, RuleEnv } from "../src/doctor-rules.js";
import { configRules } from "../src/doctor-rules.js";
import type { SecurityConfig } from "../src/security-doctor.js";
import { lintSecurity } from "../src/security-doctor.js";

const STRONG = "k9Vq2mXw7Lr4Tz8Nb1Hc6Yp3Js5Gd0FaQe";
const DAY = 86_400_000;

type Persistent = NonNullable<
	NonNullable<NonNullable<RuleConfig["auth"]>["session"]>["persistent"]
>;

const config = (persistent?: Persistent): RuleConfig & SecurityConfig => ({
	baseUrl: "https://app.glinr.com",
	auth: {
		session: { secret: STRONG, cookieName: "__Host-theauth", ...(persistent && { persistent }) },
	},
});

const doctor = (persistent?: Persistent, env: RuleEnv = {}) =>
	configRules(config(persistent), env).filter((r) => r.id.startsWith("persistent."));
const security = (persistent?: Persistent, env: RuleEnv = {}) =>
	lintSecurity(config(persistent), env).filter((f) => f.id.startsWith("sec.persistent."));

interface Case {
	name: string;
	persistent?: Persistent;
	env?: RuleEnv;
	fires: string[];
}

const cases: Case[] = [
	{ name: "the feature off", fires: [] },
	{ name: "the default lifetimes", persistent: {}, fires: [] },
	{
		name: "an idle timeout over 30 days",
		persistent: { idleTimeoutMs: 31 * DAY },
		fires: ["persistent.lifetime_long"],
	},
	{
		name: "an absolute lifetime over 90 days",
		persistent: { absoluteLifetimeMs: 91 * DAY },
		fires: ["persistent.lifetime_long"],
	},
	{
		name: "an idle timeout equal to the absolute lifetime",
		persistent: { idleTimeoutMs: 14 * DAY, absoluteLifetimeMs: 14 * DAY },
		fires: ["persistent.idle_missing"],
	},
	{
		name: "an absolute lifetime under the default idle timeout",
		persistent: { absoluteLifetimeMs: 7 * DAY },
		fires: ["persistent.idle_missing"],
	},
	{
		name: "both problems",
		persistent: { idleTimeoutMs: 365 * DAY, absoluteLifetimeMs: 365 * DAY },
		fires: ["persistent.idle_missing", "persistent.lifetime_long"],
	},
	{
		name: "a raised idle ceiling from the environment",
		persistent: { idleTimeoutMs: 45 * DAY },
		env: { THEAUTH_DOCTOR_PERSISTENT_MAX_IDLE_MS: String(60 * DAY) },
		fires: [],
	},
	{
		name: "a lowered absolute ceiling from the environment",
		persistent: {},
		env: { THEAUTH_DOCTOR_PERSISTENT_MAX_ABSOLUTE_MS: String(60 * DAY) },
		fires: ["persistent.lifetime_long"],
	},
	{
		name: "an unreadable ceiling from the environment",
		persistent: { idleTimeoutMs: 31 * DAY },
		env: { THEAUTH_DOCTOR_PERSISTENT_MAX_IDLE_MS: "soon" },
		fires: ["persistent.lifetime_long"],
	},
];

describe("persistent session doctor rules", () => {
	it.each(cases)("theauth doctor: $name", ({ persistent, env, fires }) => {
		const found = doctor(persistent, env);
		expect(found.map((r) => r.id).sort()).toEqual(fires);
		for (const r of found) {
			expect(r).toMatchObject({ status: "warn", severity: "warn" });
			expect(r.fix?.length).toBeGreaterThan(0);
		}
	});

	it.each(cases)("theauth doctor --security: $name", ({ persistent, env, fires }) => {
		const found = security(persistent, env);
		expect(found.map((f) => f.id).sort()).toEqual(fires.map((id) => `sec.${id}`));
		for (const f of found) {
			expect(f.severity).toBe("medium");
			expect(f.docs).toBe(`/security-doctor#${f.id.replace(/[._]/g, "-")}`);
		}
	});

	it("reads the fields under their real names", () => {
		const real = {
			database: { provider: "sqlite", url: ":memory:" },
			auth: {
				session: { secret: STRONG, persistent: { secret: STRONG, idleTimeoutMs: 120 * DAY } },
			},
		} satisfies TheAuthConfig;
		const rules: RuleConfig = real;
		const lint: SecurityConfig = real;
		expect(configRules(rules, {}).map((r) => r.id)).toContain("persistent.lifetime_long");
		expect(lintSecurity(lint).map((f) => f.id)).toContain("sec.persistent.idle_missing");
	});

	it("never prints the secret", () => {
		const bad = { secret: STRONG, idleTimeoutMs: 400 * DAY } as Persistent;
		expect(JSON.stringify([doctor(bad), security(bad)])).not.toContain(STRONG);
	});
});
