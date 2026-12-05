/** Device grant: guess budget under parallel approvals, poll writes, and client binding. */
import { describe, expect, it } from "vitest";
import { createDeviceAuthModule, DEVICE_CODE_GRANT_TYPE } from "../src/auth/device-auth.js";
import { memoryStorage } from "../src/storage/memory.js";
import type { SecondaryStorage } from "../src/storage/types.js";

const URI = "https://app.example.com/device";

function poll(deviceCode: string, extra: Record<string, string> = {}) {
	return new Request("https://app.example.com/auth/device/token", {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({
			device_code: deviceCode,
			grant_type: DEVICE_CODE_GRANT_TYPE,
			...extra,
		}),
	});
}

async function errorOf(res: Response | null) {
	return ((await res?.json()) as { error?: string; interval?: number }) ?? {};
}

/** Runs a hook once, right after the first read of a stored grant. */
function interleaved(hook: () => Promise<void>, armed: { on: boolean }): SecondaryStorage {
	const inner = memoryStorage();
	return {
		...inner,
		async get(key) {
			const value = await inner.get(key);
			if (armed.on && key.startsWith("device:")) {
				armed.on = false;
				await hook();
			}
			return value;
		},
	};
}

describe("device user code attempts", () => {
	it("does not let parallel wrong codes pass the limit", async () => {
		const mod = createDeviceAuthModule({ verificationUri: URI, userCodeAttemptLimit: 3 });
		const outcomes = await Promise.all(
			Array.from({ length: 12 }, () =>
				mod.authorize("BBBB-CCCC", "mallory").catch((err: { code?: string }) => err.code),
			),
		);
		expect(outcomes.filter((code) => code === "invalid_user_code")).toHaveLength(3);
	});

	it("does not spend the budget on correct codes", async () => {
		const mod = createDeviceAuthModule({ verificationUri: URI, userCodeAttemptLimit: 2 });
		for (let i = 0; i < 5; i++) {
			const { userCode } = await mod.requestCode();
			await expect(mod.authorize(userCode, "alice")).resolves.toBeUndefined();
		}
	});
});

describe("device token polling", () => {
	for (const [decision, expected] of [
		["authorize", "authorized"],
		["deny", "denied"],
	] as const) {
		it(`keeps a decision made while a fast poll is in flight (${decision})`, async () => {
			const armed = { on: false };
			let act: () => Promise<void> = async () => undefined;
			const mod = createDeviceAuthModule({
				verificationUri: URI,
				storage: interleaved(() => act(), armed),
			});
			const { deviceCode, userCode } = await mod.requestCode();
			act = () => mod[decision](userCode, "alice");
			await mod.handleRequest(poll(deviceCode));
			armed.on = true;
			const second = await errorOf(await mod.handleRequest(poll(deviceCode)));
			expect(second.error).toBe("slow_down");
			expect((await mod.checkAuthorization(deviceCode)).status).toBe(expected);
		});
	}

	it("raises the interval on each fast poll", async () => {
		const mod = createDeviceAuthModule({ verificationUri: URI, pollIntervalSeconds: 5 });
		const { deviceCode } = await mod.requestCode();
		await mod.handleRequest(poll(deviceCode));
		expect((await errorOf(await mod.handleRequest(poll(deviceCode)))).interval).toBe(10);
		expect((await errorOf(await mod.handleRequest(poll(deviceCode)))).interval).toBe(15);
	});

	it("refuses a poll from another client or without the client id", async () => {
		const mod = createDeviceAuthModule({ verificationUri: URI });
		const { deviceCode, userCode } = await mod.requestCode({ clientId: "cli" });
		await mod.authorize(userCode, "alice");
		for (const extra of [{ client_id: "other" }, {}]) {
			const res = await mod.handleRequest(poll(deviceCode, extra));
			expect((await errorOf(res)).error).toBe("invalid_grant");
		}
		const own = await mod.handleRequest(poll(deviceCode, { client_id: "cli" }));
		expect(own?.status).toBe(200);
	});
});
