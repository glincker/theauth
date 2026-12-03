/** In-memory stand-in for the two session family delegates, with the Prisma filter subset we use. */

export type Row = Record<string, unknown>;

function matches(row: Row, where: Row = {}): boolean {
	return Object.entries(where).every(([key, wanted]) => {
		const value = row[key];
		if (wanted === null || typeof wanted !== "object") return value === wanted;
		const filter = wanted as { not?: unknown; in?: unknown[] };
		if (filter.in) return filter.in.includes(value);
		if ("not" in filter) return filter.not === null ? value !== null : value !== filter.not;
		throw new Error(`unsupported filter on ${key}`);
	});
}

/** BigInt columns come back as bigint from a real client. */
const stored = (data: Row): Row =>
	Object.fromEntries(
		Object.entries(data).map(([k, v]) => [k, typeof v === "number" ? BigInt(v) : v]),
	);

export function fakeModel(unique: string[]) {
	const rows: Row[] = [];
	const plain = (where: Row = {}) => stored(where) as Row;
	const find = (where?: Row) => rows.filter((row) => matches(row, normalize(where)));
	function normalize(where: Row = {}): Row {
		return Object.fromEntries(
			Object.entries(plain(where)).map(([k, v]) => {
				const filter = v as { not?: unknown; in?: unknown[] } | null;
				if (filter && typeof filter === "object" && typeof filter.not === "number") {
					return [k, { not: BigInt(filter.not) }];
				}
				return [k, v];
			}),
		);
	}
	return {
		rows,
		async findFirst(args: { where?: Row }) {
			return find(args.where)[0] ?? null;
		},
		async findUnique(args: { where: Row }) {
			return find(args.where)[0] ?? null;
		},
		async findMany(args: { where?: Row; orderBy?: Array<Record<string, "asc" | "desc">> } = {}) {
			const found = [...find(args.where)];
			for (const order of [...(args.orderBy ?? [])].reverse()) {
				const [key, dir] = Object.entries(order)[0] as [string, string];
				found.sort((a, b) => {
					const x = a[key] as string | bigint;
					const y = b[key] as string | bigint;
					return (x < y ? -1 : x > y ? 1 : 0) * (dir === "desc" ? -1 : 1);
				});
			}
			return found;
		},
		async create(args: { data: unknown }) {
			const row = stored(args.data as Row);
			if (rows.some((r) => unique.every((k) => r[k] === row[k]))) {
				throw Object.assign(new Error("unique"), { code: "P2002" });
			}
			rows.push(row);
			return row;
		},
		async updateMany(args: { where: Row; data: unknown }) {
			const found = find(args.where);
			for (const row of found) Object.assign(row, stored(args.data as Row));
			return { count: found.length };
		},
		async deleteMany(args: { where?: Row } = {}) {
			const found = new Set(find(args.where));
			for (let i = rows.length - 1; i >= 0; i--) if (found.has(rows[i] as Row)) rows.splice(i, 1);
			return { count: found.size };
		},
	};
}

export function fakeFamilyClient() {
	const client = {
		theAuthSessionFamily: fakeModel(["id"]),
		theAuthSessionFamilyToken: fakeModel(["familyId", "verifierHash"]),
		theAuthUser: { delete: async () => ({}) },
		async $transaction<T>(fn: (tx: unknown) => Promise<T>): Promise<T> {
			return fn(client);
		},
	};
	return client;
}
