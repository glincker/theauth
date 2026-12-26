/** SCIM group PATCH (RFC 7644 3.5.2). Computes the result before anything is written. */

import { ScimPatchError } from "./scim-patch.js";
import type { PatchOperation } from "./scim-types.js";

export interface GroupPatch {
	displayName: string;
	externalId?: string;
	members: Set<string>;
	membersTouched: boolean;
	/** True for replace and remove-all, where the result is the whole list. */
	membersReplaced: boolean;
}

const CORE_PREFIX = "urn:ietf:params:scim:schemas:core:2.0:group:";

const stripCore = (name: string): string =>
	name.toLowerCase().startsWith(CORE_PREFIX) ? name.slice(CORE_PREFIX.length) : name;

const unsupported = (what: string): ScimPatchError =>
	new ScimPatchError(`Unsupported group PATCH: ${what}`, "invalidPath");

function text(value: unknown, attr: string): string {
	if (typeof value !== "string" || value.length === 0) {
		throw new ScimPatchError(`${attr} must be a non-empty string`, "invalidValue");
	}
	return value;
}

export function memberValues(value: unknown): string[] {
	const list: unknown[] = Array.isArray(value) ? value : [value];
	return list.map((entry) =>
		text((entry as { value?: unknown } | null | undefined)?.value, "members.value"),
	);
}

function setAttribute(
	state: GroupPatch,
	op: "add" | "replace",
	attr: string,
	value: unknown,
): void {
	switch (attr.toLowerCase()) {
		case "displayname":
			state.displayName = text(value, "displayName");
			return;
		case "externalid":
			state.externalId = text(value, "externalId");
			return;
		case "members":
			if (op === "replace") {
				state.members.clear();
				state.membersReplaced = true;
			}
			for (const id of memberValues(value)) state.members.add(id);
			state.membersTouched = true;
			return;
		default:
			throw unsupported(`attribute "${attr}"`);
	}
}

export function applyGroupPatch(
	groupId: string,
	current: { displayName: string; members: Set<string> },
	operations: PatchOperation[],
): GroupPatch {
	const state: GroupPatch = { ...current, membersTouched: false, membersReplaced: false };

	for (const raw of operations) {
		if (!raw || typeof raw !== "object") throw unsupported("an operation that is not an object");
		const op = raw.op?.toLowerCase();
		const path = raw.path ? stripCore(raw.path) : undefined;

		if (op === "remove") {
			const match = path?.match(/^members\[value\s+eq\s+"([^"]+)"\]$/i);
			if (match?.[1]) state.members.delete(match[1]);
			else if (path?.toLowerCase() !== "members") throw unsupported(`remove "${raw.path}"`);
			else if (raw.value === undefined) {
				state.members.clear();
				state.membersReplaced = true;
			} else for (const id of memberValues(raw.value)) state.members.delete(id);
			state.membersTouched = true;
		} else if (op === "add" || op === "replace") {
			if (path) {
				setAttribute(state, op, path, raw.value);
				continue;
			}
			// Azure and Okta send a bare array for members, or an object that repeats id and schemas.
			if (Array.isArray(raw.value)) {
				setAttribute(state, op, "members", raw.value);
				continue;
			}
			if (!raw.value || typeof raw.value !== "object") throw unsupported("value without a path");
			for (const [key, value] of Object.entries(raw.value)) {
				const attr = stripCore(key);
				if (attr.toLowerCase() === "schemas") continue;
				if (attr.toLowerCase() === "id" && value === groupId) continue;
				setAttribute(state, op, attr, value);
			}
		} else {
			throw unsupported(`op "${raw.op}"`);
		}
	}

	return state;
}
