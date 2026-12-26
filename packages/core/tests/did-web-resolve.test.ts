/** did:web documents are fetched through the guarded fetcher and must name the DID that was asked for. */
import { afterEach, describe, expect, it, vi } from "vitest";
import { resolveDidWeb } from "../src/did/web-method.js";

const DID = "did:web:example.com:agents:1";
const doc = (id: string) => ({ "@context": ["https://www.w3.org/ns/did/v1"], id });
const publicDns = async () => ["93.184.216.34"];
const respond = (body: unknown) =>
	vi.fn<typeof fetch>(
		async () =>
			new Response(JSON.stringify(body), { headers: { "content-type": "application/did+json" } }),
	);

describe("resolveDidWeb", () => {
	afterEach(() => vi.unstubAllGlobals());

	it("returns a document whose id is the DID", async () => {
		const fetchImpl = respond(doc(DID));
		const out = await resolveDidWeb(DID, { fetchImpl, resolver: publicDns });
		expect(out?.id).toBe(DID);
		expect(fetchImpl.mock.calls[0]?.[0]).toBe("https://example.com/agents/1/did.json");
	});

	it("refuses a document for another DID", async () => {
		const fetchImpl = respond(doc("did:web:example.com:agents:2"));
		expect(await resolveDidWeb(DID, { fetchImpl, resolver: publicDns })).toBeNull();
	});

	it("never contacts hosts that are not public", async () => {
		const global = respond(doc("did:web:127.0.0.1"));
		vi.stubGlobal("fetch", global);
		expect(await resolveDidWeb("did:web:127.0.0.1")).toBeNull();
		expect(await resolveDidWeb("did:web:localhost%3A8080")).toBeNull();
		const fetchImpl = respond(doc(DID));
		expect(await resolveDidWeb(DID, { fetchImpl, resolver: async () => ["10.0.0.1"] })).toBeNull();
		expect(global).not.toHaveBeenCalled();
		expect(fetchImpl).not.toHaveBeenCalled();
	});
});
