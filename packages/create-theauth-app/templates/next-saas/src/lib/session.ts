import { cookies } from "next/headers";
import { getTheAuth } from "./theauth";

export interface CurrentUser {
	id: string;
	email: string;
}

/** The signed-in user of this request, from the httpOnly session cookie. Server only. */
export async function currentUser(): Promise<CurrentUser | null> {
	// Read cookies first: it marks the page dynamic before anything opens the database.
	const jar = await cookies();
	const theauth = await getTheAuth();
	const sessions = theauth.auth.session;
	if (!sessions) return null;
	const token = jar.get(sessions.cookieName ?? "theauth_session")?.value;
	if (!token) return null;
	const session = await sessions.validate(token);
	if (!session) return null;
	const user = await theauth.user.get(session.userId);
	return user ? { id: user.id, email: user.email } : null;
}
