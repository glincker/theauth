/** Pure helpers over a stored family: deadlines and the public view. */

import type { FamilyRow } from "./store.js";
import type { RememberMethod, SessionFamilyView } from "./types.js";

export const toDate = (seconds: number): Date => new Date(seconds * 1000);

function lastActivity(family: FamilyRow): number {
	return Math.max(family.lastUsedAt, family.rotatedAt, family.usedAt ?? 0);
}

export function idleDeadline(family: FamilyRow): number {
	return lastActivity(family) + family.idleTimeoutSeconds;
}

/** True once the device can no longer refresh because of idle or absolute expiry. */
export function familyExpired(family: FamilyRow, now: number): boolean {
	return now >= family.expiresAt || now >= idleDeadline(family);
}

export function rememberExpiry(family: FamilyRow): number {
	return Math.min(family.rotatedAt + family.idleTimeoutSeconds, family.expiresAt);
}

const BROWSERS: ReadonlyArray<readonly [string, string]> = [
	["Edg/", "Edge"],
	["EdgA/", "Edge"],
	["OPR/", "Opera"],
	["Firefox/", "Firefox"],
	["FxiOS/", "Firefox"],
	["CriOS/", "Chrome"],
	["Chrome/", "Chrome"],
	["Safari/", "Safari"],
	["curl/", "curl"],
];

const SYSTEMS: ReadonlyArray<readonly [string, string]> = [
	["iPhone", "iOS"],
	["iPad", "iPadOS"],
	["Android", "Android"],
	["CrOS", "ChromeOS"],
	["Windows", "Windows"],
	["Mac OS X", "macOS"],
	["Macintosh", "macOS"],
	["Linux", "Linux"],
];

/** A short "Browser on OS" label. */
export function deviceLabel(userAgent: string): string {
	const find = (table: ReadonlyArray<readonly [string, string]>) =>
		table.find(([needle]) => userAgent.includes(needle))?.[1];
	const browser = find(BROWSERS);
	const system = find(SYSTEMS);
	if (browser && system) return `${browser} on ${system}`;
	return browser ?? system ?? "Unknown device";
}

function expandIpv6(ip: string): string[] | null {
	const [head = "", tail, extra] = ip.split("::");
	if (extra !== undefined) return null;
	const left = head ? head.split(":") : [];
	const right = tail ? tail.split(":") : [];
	const gap = tail === undefined ? 0 : 8 - left.length - right.length;
	if (gap < 0) return null;
	const groups = [...left, ...new Array<string>(gap).fill("0"), ...right];
	const valid = groups.length === 8 && groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g));
	return valid ? groups : null;
}

/** Masks to /24 (IPv4) or /48 (IPv6), so a device list shows roughly where without the address. */
export function ipPrefix(ip: string): string {
	const plain = ip.trim().replace(/^::ffff:(?=\d+\.)/i, "");
	const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(plain);
	if (v4) return `${v4[1]}.${v4[2]}.${v4[3]}.0/24`;
	const groups = expandIpv6(plain);
	if (!groups) return "";
	const kept = groups.slice(0, 3).map((g) => Number.parseInt(g, 16).toString(16));
	while (kept.at(-1) === "0") kept.pop();
	return `${kept.join(":")}::/48`;
}

export function familyView(
	family: FamilyRow,
	state: { live: boolean; current: boolean },
): SessionFamilyView {
	return {
		id: family.id,
		sessionId: family.sessionId,
		live: state.live,
		persistent: family.forgottenAt === null,
		current: state.current,
		method: family.method as RememberMethod,
		label: family.label,
		deviceLabel: deviceLabel(family.userAgent),
		userAgent: family.userAgent,
		ipPrefix: ipPrefix(family.ip),
		signedInAt: toDate(family.createdAt),
		lastUsedAt: toDate(family.lastUsedAt),
		idleDeadline: toDate(idleDeadline(family)),
		absoluteDeadline: toDate(family.expiresAt),
	};
}
