/** Runs the language neutral persistent session scenarios against createTheAuthHandler. */

import { expect } from "vitest";
import { createExecutor } from "../../src/db/migrate/executor.js";
import { REVOKE } from "./revocations.js";
import { SIGN_IN } from "./signins.js";
import type { Expectation, Harness, Saved, Scenario, Step } from "./state.js";
import { familyOf, keep, need, savedOf, sessions, str, userOf } from "./state.js";
import type { Backend, Reply } from "./world.js";
import { call, createUser, createWorld, REMEMBER_COOKIE, SESSION_COOKIE } from "./world.js";

export type { Scenario } from "./state.js";

/** Paths and methods this implementation does not have. A scenario using anything else unsupported fails. */
export const UNSUPPORTED: Record<string, string> = {
	"method:login_approval": "the SDK has no login approval sign-in",
	"path:account_recovery": "the SDK has no account recovery flow",
};

const expectation = (step: Step): Expectation => (step.expect as Expectation | undefined) ?? {};

function unsupported(h: Harness, key: string, step: Step): boolean {
	const reason = UNSUPPORTED[key];
	if (!reason) return false;
	h.skips.push(key);
	for (const name of [str(step, "save"), str(step, "target")]) if (name) h.skipped.add(name);
	return true;
}

async function signIn(h: Harness, step: Step): Promise<void> {
	const method = str(step, "method");
	if (unsupported(h, `method:${method}`, step)) return;
	const run = need(SIGN_IN[method], `harness for method ${method}`);
	const saved = await run(h, str(step, "user"), step.remember === true);
	expect(saved.session, `${method} set a session`).not.toBe("");
	saved.signedIn = need(await sessions(h).validate(saved.session), "signed in session");
	h.saved.set(str(step, "save"), saved);
	const wanted = expectation(step);
	if (wanted.family !== undefined) expect(saved.remember !== "").toBe(wanted.family);
	if (wanted.method && saved.remember) {
		expect((await familyOf(h, saved.remember))?.method).toBe(wanted.method);
	}
}

function refreshCall(h: Harness, saved: Saved, session: string | undefined, instance: string) {
	return call(h.world, "POST", "/auth/session/refresh", {
		cookies: { [REMEMBER_COOKIE]: saved.remember, [SESSION_COOKIE]: session },
		instance: h.world.instance(instance || undefined),
	});
}

function checkRefresh(reply: Reply, wanted: Expectation, label: string): void {
	if (wanted.ok !== undefined) {
		expect(reply.status === 200, `${label}: ${reply.status} ${reply.code}`).toBe(wanted.ok);
	}
	if (wanted.code) expect(reply.code, label).toBe(wanted.code);
	if (reply.status !== 200) return;
	if (wanted.rotated !== undefined) expect(reply.body.rotated, label).toBe(wanted.rotated);
	if (reply.body.rotated) {
		expect(reply.raw[SESSION_COOKIE], label).toBeTruthy();
		expect(reply.raw[REMEMBER_COOKIE], label).toBeTruthy();
	}
}

async function refresh(h: Harness, step: Step): Promise<void> {
	const saved = savedOf(h, str(step, "remember"));
	const other = str(step, "session");
	const session = other ? savedOf(h, other).session : undefined;
	const reply = await refreshCall(h, saved, session, str(step, "instance"));
	const wanted = expectation(step);
	checkRefresh(reply, wanted, `refresh ${str(step, "remember")}`);
	if (reply.status !== 200) return;
	const next = keep(h, saved.user, reply, session ? { ...saved, session } : saved);
	if (wanted.sameAs) {
		const original = savedOf(h, wanted.sameAs);
		expect(next.sessionRaw).toBe(original.sessionRaw);
		expect(next.rememberRaw).toBe(original.rememberRaw);
	}
	if (wanted.generation !== undefined) {
		expect((await familyOf(h, next.remember))?.generation).toBe(wanted.generation);
	}
	if (str(step, "save")) h.saved.set(str(step, "save"), next);
}

async function refreshParallel(h: Harness, step: Step): Promise<void> {
	const saved = savedOf(h, str(step, "remember"));
	const replies = await Promise.all(
		Array.from({ length: step.count as number }, () =>
			refreshCall(h, saved, undefined, str(step, "instance")),
		),
	);
	const wanted = expectation(step);
	for (const reply of replies) checkRefresh(reply, wanted, "parallel refresh");
	const distinct = new Set(
		replies.map((r) => `${r.raw[SESSION_COOKIE]}|${r.raw[REMEMBER_COOKIE]}`),
	);
	if (wanted.distinct) expect(distinct.size).toBe(wanted.distinct);
	const next = keep(h, saved.user, need(replies[0], "reply"), saved);
	if (wanted.generation !== undefined) {
		expect((await familyOf(h, next.remember))?.generation).toBe(wanted.generation);
	}
	h.saved.set(str(step, "save"), next);
}

async function revoke(h: Harness, step: Step): Promise<void> {
	const path = str(step, "path");
	if (unsupported(h, `path:${path}`, step)) return;
	const run = need(REVOKE[path], `harness for revocation path ${path}`);
	const kept = str(step, "keep");
	await run(h, savedOf(h, str(step, "target")), kept ? savedOf(h, kept) : undefined);
}

async function deviceStep(h: Harness, step: Step): Promise<void> {
	const actor = savedOf(h, str(step, "actor"));
	const id = need(await familyOf(h, savedOf(h, str(step, "target")).remember), "family").id;
	const cookies = { [SESSION_COOKIE]: actor.session };
	const instance = h.world.instance();
	const base = `/auth/session-families/${id}`;
	const reply =
		step.op === "rename"
			? await call(h.world, "PATCH", base, { body: { label: step.label }, cookies, instance })
			: step.op === "forget"
				? await call(h.world, "POST", `${base}/forget`, { cookies, instance })
				: await call(h.world, "DELETE", base, { cookies, instance });
	const wanted = expectation(step);
	if (wanted.code) {
		expect([reply.status, reply.code]).toEqual([404, wanted.code]);
	} else {
		expect(reply.status, `${step.op}: ${reply.code}`).toBe(204);
	}
}

const LIST_TABLES = {
	sqlite: "SELECT name FROM sqlite_master WHERE type = 'table'",
	postgres:
		"SELECT table_name AS name FROM information_schema.tables WHERE table_schema = current_schema()",
	mysql: "SELECT table_name AS name FROM information_schema.tables WHERE table_schema = DATABASE()",
};

/** No issued token, or the verifier inside one, may appear anywhere in the database. */
async function expectHashesOnly(h: Harness): Promise<void> {
	const exec = createExecutor(h.world.db, h.world.dialect);
	const names = (await exec.all(LIST_TABLES[exec.dialect])).map((row) => String(row.name));
	expect(names).toContain("theauth_session_family_tokens");
	let dump = "";
	for (const name of names) dump += JSON.stringify(await exec.all(`SELECT * FROM ${name}`));
	expect(dump.length).toBeGreaterThan(1000);
	expect(h.issued.length).toBeGreaterThan(4);
	for (const token of h.issued) {
		expect(dump).not.toContain(token);
		const verifier = token.split(".")[1] ?? "";
		if (verifier.length === 43) expect(dump).not.toContain(verifier);
	}
}

const STEPS: Record<string, (h: Harness, step: Step) => Promise<void>> = {
	async user(h, step) {
		h.users.set(str(step, "name"), await createUser(h.world, str(step, "name")));
	},
	async advance(h, step) {
		h.world.clock.ms += (step.seconds as number) * 1000;
	},
	signin: signIn,
	refresh,
	refresh_parallel: refreshParallel,
	async authenticate(h, step) {
		const reply = await call(h.world, "GET", "/auth/session", {
			cookies: { [SESSION_COOKIE]: savedOf(h, str(step, "session")).session },
		});
		expect(reply.status === 200, `authenticate ${str(step, "session")}`).toBe(expectation(step).ok);
	},
	async step_up(h, step) {
		const { session } = savedOf(h, str(step, "session"));
		const current = need(await sessions(h).validate(session), "session");
		need(await sessions(h).recordAuth(current.id, "totp"), "step up");
	},
	async expect_session(h, step) {
		const current = need(
			await sessions(h).validate(savedOf(h, str(step, "session")).session),
			"session",
		);
		const original = savedOf(h, str(step, "freshAuthFrom")).signedIn;
		if (step.elevated === false) expect(current.auth?.acr).toBe(original.auth?.acr);
		expect(current.auth?.authTime).toBe(original.auth?.authTime);
		expect(current.auth?.amr).toEqual(original.auth?.amr);
		expect(current.createdAt.getTime()).toBeLessThanOrEqual(original.createdAt.getTime());
	},
	async expect_family(h, step) {
		const family = await familyOf(h, savedOf(h, str(step, "of")).remember);
		// A deleted user takes the family rows along, which is as revoked as it gets.
		if (step.revoked !== undefined) {
			expect(!family || family.revokedAt !== null, `family of ${str(step, "of")}`).toBe(
				step.revoked,
			);
		}
		if (step.generation !== undefined) expect(family?.generation).toBe(step.generation);
	},
	revoke,
	async check_hook(h, step) {
		h.world.policy.decision = str(step, "decision");
	},
	async limits_hook(h, step) {
		h.world.policy.limits.set(userOf(h, str(step, "user")).id, {
			idle: step.idleTimeout as number,
			absolute: step.absoluteLifetime as number,
		});
	},
	async instance(h, step) {
		await h.world.start(str(step, "name"));
	},
	async restart(h, step) {
		await h.world.start(str(step, "instance"));
	},
	async list(h, step) {
		const reply = await call(h.world, "GET", "/auth/session-families", {
			cookies: { [SESSION_COOKIE]: savedOf(h, str(step, "as")).session },
		});
		expect(reply.status).toBe(200);
		const found = reply.body.devices as Array<{ live: boolean }>;
		expect(found).toHaveLength(need(expectation(step).count, "count"));
		expect(found.filter((d) => !d.live)).toHaveLength(need(expectation(step).dormant, "dormant"));
	},
	rename: deviceStep,
	forget: deviceStep,
	revoke_device: deviceStep,
	expect_hashes_only: expectHashesOnly,
};

/** Runs one scenario and returns the declared skips it used. */
export async function runScenario(scenario: Scenario, backend?: Backend): Promise<string[]> {
	const h: Harness = {
		world: await createWorld({ scenario: scenario.config, ...(backend && { backend }) }),
		users: new Map(),
		saved: new Map(),
		skipped: new Set(),
		skips: [],
		issued: [],
	};
	for (const [index, step] of scenario.steps.entries()) {
		const refs = ["remember", "session", "of", "target", "keep", "actor", "as"];
		if (refs.some((key) => h.skipped.has(str(step, key)))) {
			if (str(step, "save")) h.skipped.add(str(step, "save"));
			continue;
		}
		const run = need(STEPS[step.op], `harness for op ${step.op}`);
		try {
			await run(h, step);
		} catch (error) {
			throw new Error(`step ${index} ${JSON.stringify(step)}: ${String(error)}`, { cause: error });
		}
	}
	return h.skips;
}
