/** Tells other tabs about sign in, sign out and rotation. Messages carry no token or user data. */
import type { SessionStorageLike } from "./session-store.js";

export type SyncEvent = "signed-in" | "signed-out" | "refreshed";

/** The slice of `BroadcastChannel` the sync needs. */
export interface SyncChannelLike {
	onmessage: ((event: { data: unknown }) => void) | null;
	postMessage(data: unknown): void;
	close(): void;
}

interface StorageEventLike {
	key: string | null;
	newValue: string | null;
}

/** The slice of `window` used when there is no `BroadcastChannel`. */
export interface StorageEventTargetLike {
	addEventListener(type: "storage", listener: (event: StorageEventLike) => void): void;
	removeEventListener(type: "storage", listener: (event: StorageEventLike) => void): void;
}

export interface SyncOptions {
	/** Pass `false` to keep tabs independent. */
	sync?: boolean;
	/** `null` forces the storage event fallback. Default `BroadcastChannel` in a browser. */
	createChannel?: ((name: string) => SyncChannelLike) | null;
	/** Receives `storage` events. Default `globalThis.window`. */
	window?: StorageEventTargetLike;
}

export interface TabSync {
	post(event: SyncEvent): void;
	/** Starts listening. Returns the function that stops. */
	listen(handler: (event: SyncEvent) => void): () => void;
}

function toEvent(value: unknown): SyncEvent | null {
	return value === "signed-in" || value === "signed-out" || value === "refreshed" ? value : null;
}

export function createTabSync(
	name: string,
	storage: SessionStorageLike | undefined,
	options: SyncOptions = {},
): TabSync {
	const g = globalThis as {
		window?: StorageEventTargetLike;
		BroadcastChannel?: new (name: string) => SyncChannelLike;
	};
	const win = options.window ?? g.window;
	const Channel = g.window ? g.BroadcastChannel : undefined;
	const create =
		options.createChannel === undefined
			? Channel && ((n: string) => new Channel(n))
			: options.createChannel;
	let channel: SyncChannelLike | null = null;

	if (options.sync === false) return { post() {}, listen: () => () => {} };

	return {
		post(event) {
			try {
				if (create) {
					// A channel never hears its own posts, so reuse the listening one.
					const out = channel ?? create(name);
					out.postMessage(event);
					if (out !== channel) out.close();
				} else if (win) {
					// The timestamp makes each write a change, or no storage event fires.
					storage?.setItem(name, `${event}|${Date.now()}|${Math.random()}`);
				}
			} catch {
				// Sync is a convenience: the server stays the source of truth.
			}
		},
		listen(handler) {
			if (create) {
				const opened = create(name);
				channel = opened;
				opened.onmessage = (message) => {
					const event = toEvent(message.data);
					if (event) handler(event);
				};
				return () => {
					opened.close();
					if (channel === opened) channel = null;
				};
			}
			if (!win) return () => {};
			const onStorage = (e: StorageEventLike) => {
				const event = e.key === name ? toEvent(e.newValue?.split("|")[0]) : null;
				if (event) handler(event);
			};
			win.addEventListener("storage", onStorage);
			return () => win.removeEventListener("storage", onStorage);
		},
	};
}
