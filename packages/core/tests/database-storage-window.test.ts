import { describe, expect, it } from "vitest";
import type { Database } from "../src/db/database.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { databaseStorage } from "../src/storage/index.js";

type Hook = () => Promise<void>;

/** Run `hook` once, right after the nth statement issued through the returned database settles. */
function interleaveAfter(db: Database, nth: number, hook: Hook): Database {
	let statements = 0;
	const wrap = (target: object): object =>
		new Proxy(target, {
			get(obj, prop) {
				const member: unknown = Reflect.get(obj, prop);
				if (typeof member !== "function") return member;
				if (prop === "then") {
					return (resolve: (v: unknown) => void, reject: (e: unknown) => void) => {
						const current = ++statements;
						Promise.resolve(obj)
							.then(async (value) => {
								if (current === nth) await hook();
								return value;
							})
							.then(resolve, reject);
					};
				}
				return (...args: unknown[]) => {
					const result: unknown = Reflect.apply(member, obj, args);
					return typeof result === "object" && result !== null ? wrap(result) : result;
				};
			},
		});
	return wrap(db) as Database;
}

describe("databaseStorage window opening", () => {
	it.each([1, 2, 3])("counts both callers when another lands after statement %i", async (nth) => {
		const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
		await createTables(db, "sqlite");
		const other = databaseStorage(db);
		let otherCount = 0;
		const racing = databaseStorage(
			interleaveAfter(db, nth, async () => {
				otherCount = (await other.incr("k", 60)).count;
			}),
		);

		const mine = (await racing.incr("k", 60)).count;

		expect([mine, otherCount].sort((a, b) => a - b)).toEqual([1, 2]);
		expect(await other.get("k")).toBe("2");
	});
});
