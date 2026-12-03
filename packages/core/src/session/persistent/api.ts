/** `theauth.persistentSessions`. */

import { grantRemember } from "./grant.js";
import {
	forgetOwned,
	listFamilies,
	renameFamily,
	revokeBySession,
	revokeOwned,
	revokeUserFamilies,
} from "./manage.js";
import { refreshSession } from "./refresh.js";
import { refreshFromRequest } from "./request.js";
import type { PersistentSessions } from "./types.js";
import type { PersistWeb } from "./web.js";

export function createPersistentApi(web: PersistWeb): PersistentSessions {
	const { ctx } = web;
	return {
		refresh: (input) => refreshSession(ctx, input),
		refreshFromRequest: (request, options) => refreshFromRequest(web, request, options),
		list: (userId, currentSessionId) => listFamilies(ctx, userId, currentSessionId),
		rename: (userId, familyId, label) => renameFamily(ctx, userId, familyId, label),
		revoke: (userId, familyId) => revokeOwned(ctx, userId, familyId),
		revokeOthers: (userId, keepSessionId) =>
			revokeUserFamilies(ctx, userId, "revoked", { exceptSessionId: keepSessionId }),
		revokeAll: (userId) => revokeUserFamilies(ctx, userId, "revoked"),
		async revokeBySession(sessionId) {
			await revokeBySession(ctx, sessionId, "revoked");
		},
		forget: (userId, familyId) => forgetOwned(ctx, userId, familyId),
		remember: (sessionToken, options) => grantRemember(web, sessionToken, options),
	};
}
