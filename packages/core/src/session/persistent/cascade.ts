/**
 * Lets modules that delete session rows directly (ban, deprovision, erasure) end remembered devices too.
 * Imports nothing but types, so any module can call it. A no-op unless persistent sessions are on for the database.
 */

import type { Database } from "../../db/database.js";

export interface EndDevicesOptions {
	/** End only the remember families and leave the live sessions alone. */
	keepSessions?: boolean;
	/** Also delete the family rows, which hold the user agent and IP address. */
	erase?: boolean;
}

type DeviceEnder = (
	userId: string,
	reason: string,
	options?: EndDevicesOptions,
) => Promise<unknown>;

const enders = new WeakMap<object, DeviceEnder>();

export function registerDeviceCascade(db: Database, ender: DeviceEnder): void {
	enders.set(db, ender);
}

export async function endRememberedDevices(
	db: Database,
	userId: string,
	reason: string,
	options?: EndDevicesOptions,
): Promise<void> {
	await enders.get(db)?.(userId, reason, options);
}
