import { theAuthNextjs } from "@glinr/theauth-nextjs";
import { AGENT_PERMISSION } from "@/lib/permissions";
import { getTheAuth, publicUrl } from "@/lib/theauth";

// Build the handlers on first request so the database connection is not opened
// while `next build` evaluates this module.
type Handlers = ReturnType<typeof theAuthNextjs>;
let handlers: Handlers | null = null;

async function getHandlers(): Promise<Handlers> {
	if (!handlers) {
		const auth = await getTheAuth();
		const origin = publicUrl();
		// Management routes accept only a valid session and limit it to its own rows.
		// Passing `authenticate` here would remove that limit.
		handlers = theAuthNextjs(auth, {
			basePath: "/api/auth",
			routes: { mcp: false, explain: false, devices: false },
			// Users cannot grant their agents anything that is not listed here.
			grantablePermissions: [AGENT_PERMISSION],
			...(origin && { trustedOrigins: [origin] }),
		});
	}
	return handlers;
}

export async function GET(request: Request): Promise<Response> {
	return (await getHandlers()).GET(request);
}

export async function POST(request: Request): Promise<Response> {
	return (await getHandlers()).POST(request);
}
