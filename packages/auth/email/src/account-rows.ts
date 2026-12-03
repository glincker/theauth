import type { Database } from "@glinr/theauth";
import { queryRaw } from "./db-raw.js";
import type { EmailUser } from "./types.js";

export interface UserRow {
	id: string;
	email: string;
	name: string | null;
	created_at: number;
	updated_at: number;
}

export interface AccountRow {
	id: string;
	user_id: string;
	password_hash: string;
	email_verified: number;
	verification_token: string | null;
	verification_expires: number | null;
	reset_token: string | null;
	reset_expires: number | null;
	created_at: number;
	updated_at: number;
}

export function rowToEmailUser(user: UserRow, account: AccountRow): EmailUser {
	return {
		id: user.id,
		email: user.email,
		name: user.name,
		emailVerified: account.email_verified === 1,
		createdAt: new Date(user.created_at),
		updatedAt: new Date(user.updated_at),
	};
}

/** Account lookups bound to one database. */
export function createAccountLookups(db: Database) {
	function findUserByEmail(email: string): { user: UserRow; account: AccountRow } | null {
		const rows = queryRaw(
			db,
			`SELECT u.id, u.email, u.name, u.created_at, u.updated_at,
			        a.id as account_id, a.user_id, a.password_hash, a.email_verified,
			        a.verification_token, a.verification_expires,
			        a.reset_token, a.reset_expires,
			        a.created_at as account_created_at, a.updated_at as account_updated_at
			 FROM theauth_users u
			 INNER JOIN theauth_email_accounts a ON a.user_id = u.id
			 WHERE u.email = ?`,
			[email],
		) as Array<Record<string, unknown>>;

		const row = rows[0];
		if (!row) return null;

		const user: UserRow = {
			id: row.id as string,
			email: row.email as string,
			name: (row.name as string | null) ?? null,
			created_at: row.created_at as number,
			updated_at: row.updated_at as number,
		};
		const account: AccountRow = {
			id: row.account_id as string,
			user_id: row.user_id as string,
			password_hash: row.password_hash as string,
			email_verified: row.email_verified as number,
			verification_token: (row.verification_token as string | null) ?? null,
			verification_expires: (row.verification_expires as number | null) ?? null,
			reset_token: (row.reset_token as string | null) ?? null,
			reset_expires: (row.reset_expires as number | null) ?? null,
			created_at: row.account_created_at as number,
			updated_at: row.account_updated_at as number,
		};
		return { user, account };
	}

	function findUserById(userId: string): { user: UserRow; account: AccountRow } | null {
		const rows = queryRaw(
			db,
			`SELECT u.id, u.email, u.name, u.created_at, u.updated_at,
			        a.id as account_id, a.user_id, a.password_hash, a.email_verified,
			        a.verification_token, a.verification_expires,
			        a.reset_token, a.reset_expires,
			        a.created_at as account_created_at, a.updated_at as account_updated_at
			 FROM theauth_users u
			 INNER JOIN theauth_email_accounts a ON a.user_id = u.id
			 WHERE u.id = ?`,
			[userId],
		) as Array<Record<string, unknown>>;

		const row = rows[0];
		if (!row) return null;

		const user: UserRow = {
			id: row.id as string,
			email: row.email as string,
			name: (row.name as string | null) ?? null,
			created_at: row.created_at as number,
			updated_at: row.updated_at as number,
		};
		const account: AccountRow = {
			id: row.account_id as string,
			user_id: row.user_id as string,
			password_hash: row.password_hash as string,
			email_verified: row.email_verified as number,
			verification_token: (row.verification_token as string | null) ?? null,
			verification_expires: (row.verification_expires as number | null) ?? null,
			reset_token: (row.reset_token as string | null) ?? null,
			reset_expires: (row.reset_expires as number | null) ?? null,
			created_at: row.account_created_at as number,
			updated_at: row.account_updated_at as number,
		};
		return { user, account };
	}

	return { findUserByEmail, findUserById };
}
