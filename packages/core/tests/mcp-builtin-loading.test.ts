/** Node modules are asked of the runtime, so a bundler cannot break the lookup. */
import { afterEach, describe, expect, it, vi } from "vitest";
import { loadNodeDns, setNodeDnsForTests } from "../src/mcp/safe-fetch-dns.js";

afterEach(() => setNodeDnsForTests(undefined));

describe("loadNodeDns", () => {
	it("uses process.getBuiltinModule where the runtime has it", async () => {
		const spy = vi.spyOn(process, "getBuiltinModule");
		setNodeDnsForTests(undefined);
		expect(await loadNodeDns()).not.toBeNull();
		expect(spy).toHaveBeenCalledWith("node:dns/promises");
		spy.mockRestore();
	});
});
