/** Cross-tab mutual exclusion for the session refresh. */
import type { SessionStorageLike } from "./session-store.js";

/** The slice of `navigator.locks` the refresher needs. */
export interface LockManagerLike {
	request<T>(name: string, callback: () => Promise<T>): Promise<T>;
}

export interface LockOptions {
	locks: LockManagerLike | null;
	storage: SessionStorageLike | undefined;
	/** How long a lease lives if its tab dies, and how long a waiter waits. */
	leaseMs: number;
}

const POLL_MS = 25;
const pause = () => new Promise<void>((resolve) => setTimeout(resolve, POLL_MS));

export function defaultLocks(): LockManagerLike | null {
	const nav = (globalThis as { navigator?: { locks?: LockManagerLike } }).navigator;
	return nav?.locks ?? null;
}

function heldByOther(raw: string | null, owner: string): boolean {
	if (!raw) return false;
	const [holder, until] = raw.split("|");
	return holder !== owner && Number(until) > Date.now();
}

/**
 * `navigator.locks` is missing outside secure contexts. This lease is best effort (storage
 * has no compare and swap), which is enough because the server tolerates parallel refreshes.
 */
async function withLease<T>(name: string, run: () => Promise<T>, o: LockOptions): Promise<T> {
	const { storage } = o;
	if (!storage) return run();
	const owner = Math.random().toString(36).slice(2);
	const deadline = Date.now() + o.leaseMs;
	try {
		while (heldByOther(storage.getItem(name), owner) && Date.now() < deadline) await pause();
		storage.setItem(name, `${owner}|${Date.now() + o.leaseMs}`);
	} catch {
		// Blocked storage: refresh without a lease.
	}
	try {
		return await run();
	} finally {
		try {
			if (storage.getItem(name)?.startsWith(`${owner}|`)) storage.removeItem(name);
		} catch {
			// The lease expires on its own.
		}
	}
}

export async function withTabLock<T>(
	name: string,
	run: () => Promise<T>,
	options: LockOptions,
): Promise<T> {
	if (!options.locks) return withLease(name, run, options);
	let started = false;
	try {
		return await options.locks.request(name, () => {
			started = true;
			return run();
		});
	} catch (error) {
		// A sandboxed frame can refuse the lock. Never run the callback twice.
		if (started) throw error;
		return withLease(name, run, options);
	}
}
