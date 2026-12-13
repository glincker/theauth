import Database from "better-sqlite3";
import type { D1DatabaseBinding } from "../src/db/database.js";

type Binding = D1DatabaseBinding & { queries: () => number; raw: InstanceType<typeof Database> };

/**
 * A D1 binding over better-sqlite3 that keeps the traits migrations depend on: every call is async,
 * `exec` treats each line as a statement and `batch` is one transaction. `queries` counts calls the
 * way D1's per invocation limit does, so a batch is one.
 */
export function fakeD1(): Binding {
	const sqlite = new Database(":memory:");
	let count = 0;
	const later = <T>(run: () => T): Promise<T> =>
		new Promise((resolve, reject) => {
			setImmediate(() => {
				try {
					resolve(run());
				} catch (error) {
					reject(error);
				}
			});
		});

	function statement(sql: string, values: unknown[]) {
		const execute = () => {
			const stmt = sqlite.prepare(sql);
			if (stmt.reader) return { results: stmt.all(...values), success: true, meta: {} };
			const info = stmt.run(...values);
			return { results: [], success: true, meta: { changes: info.changes } };
		};
		const exec = () => {
			count += 1;
			return execute();
		};
		return {
			execute,
			bind: (...next: unknown[]) => statement(sql, next),
			run: () => later(exec),
			all: () => later(exec),
			first: () => later(() => (exec().results as unknown[])[0] ?? null),
			raw: () =>
				later(() => {
					count += 1;
					const stmt = sqlite.prepare(sql);
					if (stmt.reader) return stmt.raw(true).all(...values);
					stmt.run(...values);
					return [];
				}),
		};
	}

	const binding = {
		prepare: (sql: string) => statement(sql, []),
		batch: (statements: Array<ReturnType<typeof statement>>) =>
			later(() => {
				count += 1;
				return sqlite.transaction(() => statements.map((s) => s.execute()))();
			}),
		exec: (sql: string) =>
			later(() => {
				const lines = sql.split("\n").filter((line) => line.trim() !== "");
				for (const line of lines) sqlite.prepare(line).run();
				return { count: lines.length, duration: 0 };
			}),
		queries: () => count,
		raw: sqlite,
	};
	return binding as unknown as Binding;
}
