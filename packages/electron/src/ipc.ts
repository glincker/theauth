import type { IpcMainEvent } from "./electron-api.js";
import { getElectronApi } from "./electron-api.js";
import type { SecureStorage } from "./storage.js";

const CHANNEL_GET = "theauth:storage:get";
const CHANNEL_SET = "theauth:storage:set";
const CHANNEL_REMOVE = "theauth:storage:remove";
const CHANNEL_CLEAR = "theauth:storage:clear";

export interface TheAuthIpcOptions {
	/** Extra remote origins allowed to use storage, such as `https://app.example.com`. */
	allowedOrigins?: string[];
}

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Only the top frame of an app page: a local file or app scheme, localhost, or a listed origin. */
function assertTrustedSender(event: IpcMainEvent, allowedOrigins: string[]): void {
	const frame = event.senderFrame;
	if (frame && !frame.parent && URL.canParse(frame.url)) {
		const url = new URL(frame.url);
		if (url.protocol === "http:" || url.protocol === "https:") {
			if (LOCAL_HOSTS.has(url.hostname) || allowedOrigins.includes(url.origin)) return;
		} else if (!["data:", "blob:", "about:"].includes(url.protocol)) {
			return;
		}
	}
	throw new Error("[TheAuth] Storage call from an untrusted frame");
}

interface StorageGetRequest {
	key: string;
}

interface StorageSetRequest {
	key: string;
	value: string;
}

interface StorageRemoveRequest {
	key: string;
}

interface StorageGetResponse {
	value: string | null;
}

/**
 * Registers IPC handlers in the main process so the renderer can reach storage without Node.js access.
 * Call once after createElectronStorage().
 */
export function setupTheAuthIpc(storage: SecureStorage, options: TheAuthIpcOptions = {}): void {
	const { ipcMain } = getElectronApi();
	const allowed = options.allowedOrigins ?? [];

	// Remove any previously registered handlers to allow re-initialization.
	ipcMain.removeHandler(CHANNEL_GET);
	ipcMain.removeHandler(CHANNEL_SET);
	ipcMain.removeHandler(CHANNEL_REMOVE);
	ipcMain.removeHandler(CHANNEL_CLEAR);

	ipcMain.handle(CHANNEL_GET, async (event, req: unknown): Promise<StorageGetResponse> => {
		assertTrustedSender(event, allowed);
		const { key } = req as StorageGetRequest;
		const value = await storage.get(key);
		return { value };
	});

	ipcMain.handle(CHANNEL_SET, async (event, req: unknown): Promise<void> => {
		assertTrustedSender(event, allowed);
		const { key, value } = req as StorageSetRequest;
		await storage.set(key, value);
	});

	ipcMain.handle(CHANNEL_REMOVE, async (event, req: unknown): Promise<void> => {
		assertTrustedSender(event, allowed);
		const { key } = req as StorageRemoveRequest;
		await storage.remove(key);
	});

	ipcMain.handle(CHANNEL_CLEAR, async (event): Promise<void> => {
		assertTrustedSender(event, allowed);
		await storage.clear();
	});
}

/**
 * Creates a SecureStorage that delegates all operations to the main process over IPC.
 * Requires contextIsolation to be enabled and the IPC channels to be exposed
 * via a preload script, or for contextIsolation to be disabled (not recommended).
 */
export function createIpcStorage(): SecureStorage {
	const { ipcRenderer } = getElectronApi();

	return {
		async get(key: string): Promise<string | null> {
			const req: StorageGetRequest = { key };
			const res = (await ipcRenderer.invoke(CHANNEL_GET, req)) as StorageGetResponse;
			return res.value;
		},

		async set(key: string, value: string): Promise<void> {
			const req: StorageSetRequest = { key, value };
			await ipcRenderer.invoke(CHANNEL_SET, req);
		},

		async remove(key: string): Promise<void> {
			const req: StorageRemoveRequest = { key };
			await ipcRenderer.invoke(CHANNEL_REMOVE, req);
		},

		async clear(): Promise<void> {
			await ipcRenderer.invoke(CHANNEL_CLEAR);
		},
	};
}

/**
 * The IPC channel names exposed for use in a preload script with contextBridge.
 * If you use contextIsolation (recommended), expose these channels explicitly:
 *
 * ```ts
 * import { contextBridge, ipcRenderer } from "electron";
 * import { THEAUTH_IPC_CHANNELS } from "@glinr/theauth-electron";
 *
 * contextBridge.exposeInMainWorld("theauthStorage", {
 *   invoke: (channel: string, ...args: unknown[]) => {
 *     if (!Object.values(THEAUTH_IPC_CHANNELS).includes(channel)) {
 *       throw new Error(`Blocked IPC channel: ${channel}`);
 *     }
 *     return ipcRenderer.invoke(channel, ...args);
 *   },
 * });
 * ```
 */
export const THEAUTH_IPC_CHANNELS = {
	GET: CHANNEL_GET,
	SET: CHANNEL_SET,
	REMOVE: CHANNEL_REMOVE,
	CLEAR: CHANNEL_CLEAR,
} as const;

// Kept for backward compatibility with the pre-rebrand "TheAuth" API. Will be
// removed in a future major version.
