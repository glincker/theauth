/** Lifetime checks of `auth.session.persistent`, shared by `theauth doctor` and `theauth doctor --security`. */

const DAY_MS = 86_400_000;
// The core defaults, used when the config leaves a lifetime unset.
const DEFAULT_IDLE_MS = 30 * DAY_MS;
const DEFAULT_ABSOLUTE_MS = 90 * DAY_MS;

export interface PersistentLifetimes {
	idleTimeoutMs?: number;
	absoluteLifetimeMs?: number;
}

export interface PersistentProblem {
	id: "persistent.lifetime_long" | "persistent.idle_missing";
	message: string;
	fix: string;
}

function days(ms: number): string {
	return `${Math.round((ms / DAY_MS) * 100) / 100} days`;
}

function ceiling(value: string | undefined, fallback: number): number {
	const n = value === undefined || value.trim() === "" ? Number.NaN : Number(value);
	return Number.isFinite(n) && n > 0 ? n : fallback;
}

/** Empty unless persistent sessions are configured. Ceilings can be moved through the environment. */
export function persistentProblems(
	persistent: PersistentLifetimes | undefined,
	env: Record<string, string | undefined>,
): PersistentProblem[] {
	if (!persistent) return [];
	const idle = persistent.idleTimeoutMs ?? DEFAULT_IDLE_MS;
	const absolute = persistent.absoluteLifetimeMs ?? DEFAULT_ABSOLUTE_MS;
	const maxIdle = ceiling(env.THEAUTH_DOCTOR_PERSISTENT_MAX_IDLE_MS, DEFAULT_IDLE_MS);
	const maxAbsolute = ceiling(env.THEAUTH_DOCTOR_PERSISTENT_MAX_ABSOLUTE_MS, DEFAULT_ABSOLUTE_MS);
	const out: PersistentProblem[] = [];
	const long: string[] = [];
	if (idle > maxIdle) long.push(`idleTimeoutMs is ${days(idle)}, over ${days(maxIdle)}`);
	if (absolute > maxAbsolute) {
		long.push(`absoluteLifetimeMs is ${days(absolute)}, over ${days(maxAbsolute)}`);
	}
	if (long.length > 0) {
		out.push({
			id: "persistent.lifetime_long",
			message: `Remembered devices live very long: ${long.join("; ")}`,
			fix: `Set auth.session.persistent.idleTimeoutMs to ${maxIdle} or less and absoluteLifetimeMs to ${maxAbsolute} or less.`,
		});
	}
	if (idle >= absolute) {
		out.push({
			id: "persistent.idle_missing",
			message: `Remembered devices have no effective idle limit: idleTimeoutMs (${days(idle)}) is not shorter than absoluteLifetimeMs (${days(absolute)})`,
			fix: "Set auth.session.persistent.idleTimeoutMs below absoluteLifetimeMs.",
		});
	}
	return out;
}
