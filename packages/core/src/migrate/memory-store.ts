import { heldPhone } from "../auth/phone-format.js";
import { generateId } from "../crypto/web-crypto.js";
import { keptPhoneKeys, nativePhoneOf, withPhoneKeys } from "./phone-keys.js";
import type { ImportedUser, MigrationRecord, MigrationStore, StoredUser } from "./types.js";

/** In-memory store for tests, dry runs against a scratch copy, and examples. */
export function createMemoryMigrationStore(): MigrationStore & {
	users: Map<string, StoredUser & { imported: ImportedUser }>;
} {
	const users = new Map<string, StoredUser & { imported: ImportedUser }>();
	const hashes = new Map<string, string>();
	const ledger: MigrationRecord[] = [];
	const isPhoneTaken = (phone: string, exceptId?: string): boolean =>
		[...users.values()].some(
			(u) => u.id !== exceptId && heldPhone(u.source, u.imported.metadata) === phone,
		);
	const store: MigrationStore & { users: typeof users } = {
		users,
		async findBySourceId(source, externalId) {
			for (const u of users.values()) {
				if (u.source === source && u.externalId === externalId) return strip(u);
			}
			return null;
		},
		async findByEmail(email) {
			for (const u of users.values()) if (u.email === email.toLowerCase()) return strip(u);
			return null;
		},
		async createUser(user, source) {
			const id = generateId();
			const row = { id, email: user.email, externalId: user.externalId, source, imported: user };
			users.set(id, row);
			return strip(row);
		},
		async updateUser(id, user) {
			const row = users.get(id);
			if (!row) return;
			const { nativePhone } = nativePhoneOf(row.source, row.imported.metadata);
			const taken = nativePhone !== undefined && isPhoneTaken(nativePhone, id);
			const kept = taken ? {} : keptPhoneKeys(row.source, row.imported.metadata);
			const metadata = { ...user.metadata, ...kept };
			users.set(id, { ...row, imported: { ...user, metadata } });
		},
		async isPhoneTaken(phone, exceptId) {
			return isPhoneTaken(phone, exceptId);
		},
		async updatePhoneKeys(id, keys, dryRun) {
			const row = users.get(id);
			const next = row && withPhoneKeys(row.imported.metadata, keys);
			if (!row || !next) return false;
			if (!dryRun) users.set(id, { ...row, imported: { ...row.imported, metadata: next } });
			return true;
		},
		async getPasswordHash(userId) {
			return hashes.get(userId) ?? null;
		},
		async setPasswordHash(userId, encoded) {
			hashes.set(userId, encoded);
		},
		async recordMigration(record) {
			ledger.push(record);
		},
		async listMigrations() {
			return [...ledger];
		},
	};
	return store;
}

function strip(u: StoredUser & { imported: ImportedUser }): StoredUser {
	const { imported, ...stored } = u;
	return { ...stored, ...nativePhoneOf(u.source, imported.metadata) };
}
