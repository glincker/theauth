/**
 * Lets modules that delete session rows directly (ban, deprovision, erasure) end remembered devices too.
 * Imports nothing but types, so any module can call it. A no-op unless persistent sessions are on for the database.
 */

import type { Database } from "../../db/database.js";
import type { TheAuthLogger } from "../../observability/types.js";

export interface EndDevicesOptions {
	/** End only the remember families and leave the live sessions alone. */
	keepSessions?: boolean;
	/** Keep the device whose current session is this one. */
	exceptSessionId?: string;
	/** Also delete the family rows, which hold the user agent and IP address. */
	erase?: boolean;
}

type DeviceEnder = (
	userId: string,
	reason: string,
	options?: EndDevicesOptions,
) => Promise<unknown>;

const enders = new WeakMap<object, { end: DeviceEnder; logger: TheAuthLogger }>();

export function registerDeviceCascade(db: Database, end: DeviceEnder, logger: TheAuthLogger): void {
	enders.set(db, { end, logger });
}

export async function endRememberedDevices(
	db: Database,
	userId: string,
	reason: string,
	options?: EndDevicesOptions,
): Promise<void> {
	await enders.get(db)?.end(userId, reason, options);
}

/**
 * For paths with more revocations to run: a failure is logged and returned instead of thrown.
 * Refresh stays closed, since it cannot read the broken table and re-checks the ban afterwards.
 */
export async function tryEndRememberedDevices(
	db: Database,
	userId: string,
	reason: string,
	options?: EndDevicesOptions,
): Promise<{ error: unknown } | null> {
	try {
		await endRememberedDevices(db, userId, reason, options);
		return null;
	} catch (error) {
		enders.get(db)?.logger.warn("theauth: could not end remembered devices", {
			userId,
			reason,
			error: error instanceof Error ? error.message : String(error),
		});
		return { error };
	}
}

type RehashCarrier = (
	userId: string,
	passwordHash: string,
	write: () => Promise<unknown>,
) => Promise<void>;

const carriers = new WeakMap<object, RehashCarrier>();

export function registerRehashCarrier(db: Database, carrier: RehashCarrier): void {
	carriers.set(db, carrier);
}

/** A rehash stores the same password anew, so it must not look like a password change to devices. */
export async function rehashKeepingDevices(
	db: Database,
	userId: string,
	passwordHash: string,
	write: () => Promise<unknown>,
): Promise<void> {
	const carrier = carriers.get(db);
	if (carrier) await carrier(userId, passwordHash, write);
	else await write();
}
