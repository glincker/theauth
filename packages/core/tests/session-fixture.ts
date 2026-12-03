/** Shared setup for tests of handlers that act on the session user. */

import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { users } from "../src/db/schema.js";
import type { SessionConfig } from "../src/session/session.js";
import { createSessionManager } from "../src/session/session.js";

export const TEST_SESSION_SECRET = "test-session-secret-that-is-at-least-32-chars!!";

export async function sessionFixture(userIds: string[], config: Partial<SessionConfig> = {}) {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const now = new Date();
	for (const id of userIds) {
		await db
			.insert(users)
			.values({ id, email: `${id}@example.com`, createdAt: now, updatedAt: now });
	}
	const sessions = createSessionManager({ secret: TEST_SESSION_SECRET, ...config }, db);
	const tokenFor = async (userId: string, metadata?: Record<string, unknown>) =>
		(await sessions.create(userId, metadata)).token;
	const caller =
		(handle: (request: Request) => Promise<Response | null>) =>
		(method: string, path: string, body?: unknown, token?: string) =>
			handle(
				new Request(`http://localhost${path}`, {
					method,
					headers: {
						"Content-Type": "application/json",
						...(token ? { Authorization: `Bearer ${token}` } : {}),
					},
					...(body !== undefined && { body: JSON.stringify(body) }),
				}),
			);
	return { db, sessions, tokenFor, caller };
}

export function testSessions(db: Awaited<ReturnType<typeof createDatabase>>) {
	return createSessionManager({ secret: TEST_SESSION_SECRET }, db);
}

/** Attach a fresh session of `userId` to a request. */
export async function signedIn(
	db: Awaited<ReturnType<typeof createDatabase>>,
	userId: string,
	request: Request,
): Promise<Request> {
	const { token } = await testSessions(db).create(userId);
	request.headers.set("authorization", `Bearer ${token}`);
	return request;
}
