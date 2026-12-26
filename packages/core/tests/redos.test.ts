/** Hostile inputs for parsers that used to backtrack. Each runs in milliseconds when linear. */

import { describe, expect, it } from "vitest";
import { toMysqlBaseline } from "../src/db/ddl/mysql.js";
import type { TaggedStatement } from "../src/db/ddl/types.js";
import { pemCertificateBlocks } from "../src/device/attestation/x509.js";
import { bundleFromRoots } from "../src/device/spiffe/bundle.js";

const BUDGET_MS = Number(process.env.THEAUTH_TEST_REDOS_BUDGET_MS ?? 2000);
const BEGIN = "-----BEGIN CERTIFICATE-----";
const END = "-----END CERTIFICATE-----";

function elapsed(fn: () => void): number {
	const start = performance.now();
	fn();
	return performance.now() - start;
}

describe("linear time on hostile input", () => {
	it("splits PEM blocks without rescanning unterminated ones", () => {
		expect(pemCertificateBlocks(`x${BEGIN}\na\n${END}\n${BEGIN}b${END}`)).toEqual([
			`${BEGIN}\na\n${END}`,
			`${BEGIN}b${END}`,
		]);
		expect(pemCertificateBlocks(`${BEGIN}${END}`)).toEqual([]);
		const hostile = BEGIN.repeat(50_000);
		expect(
			elapsed(() => expect(bundleFromRoots("example.org", [hostile]).ok).toBe(false)),
		).toBeLessThan(BUDGET_MS);
	});

	it("rejects an unbalanced CREATE INDEX column list at once", () => {
		const sql = `create index 0 on 0(${"(()".repeat(40)}`;
		expect(elapsed(() => toMysqlBaseline([{ table: "t", sql } as TaggedStatement]))).toBeLessThan(
			BUDGET_MS,
		);
	});

	it("still reads a column prefix length inside an index list", () => {
		const sql = "CREATE INDEX i ON t (a(10), b DESC)";
		expect(toMysqlBaseline([{ table: "t", sql } as TaggedStatement])[0]?.sql).toContain("a(10)");
	});
});
