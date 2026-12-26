/**
 * Client IP resolution that does not trust spoofable headers by default.
 * A Web `Request` carries no socket address, so the only place a client IP can come from is a header, and any header can be forged unless a proxy you control overwrites it. The default here is to trust nothing and return `null`; opt in with the shape of your deployment.
 */

export interface TrustedProxyConfig {
	/**
	 * Number of reverse proxies you operate in front of the app. With `x-forwarded-for: a, b, c` and `trustedProxyCount: 1` the client is `c` (the entry your nearest proxy appended), not `a` (client controlled). Default 0: forwarded headers are ignored.
	 */
	trustedProxyCount?: number;
	/**
	 * A single header your edge sets and overwrites, such as `cf-connecting-ip` (Cloudflare), `x-real-ip` (nginx) or `fly-client-ip`. Takes precedence over `trustedProxyCount`. Only set it when the app is reachable solely through that edge.
	 */
	trustedHeader?: string;
	/** IPv6 prefix length that shares one rate limit budget (default: 64). 128 counts every address. */
	ipv6Subnet?: number;
}

const SAFE_KEY = /^[\w:.-]{1,64}$/;

function clean(raw: string | null | undefined): string | null {
	if (!raw) return null;
	const value = raw.trim();
	return SAFE_KEY.test(value) ? value : null;
}

/** Resolve the client IP, or null when no trusted source is configured or valid. */
export function resolveClientIp(request: Request, config: TrustedProxyConfig = {}): string | null {
	if (config.trustedHeader) {
		return clean(request.headers.get(config.trustedHeader));
	}
	const count = config.trustedProxyCount ?? 0;
	if (count <= 0) return null;
	const forwarded = request.headers.get("x-forwarded-for");
	if (!forwarded) return null;
	const parts = forwarded
		.split(",")
		.map((p) => p.trim())
		.filter(Boolean);
	if (parts.length === 0) return null;
	// Count back from the right: the last entry was appended by our nearest proxy.
	const index = Math.max(parts.length - count, 0);
	return clean(parts[index]);
}

const DEFAULT_IPV6_SUBNET = 64;

/** The eight 16-bit groups of an IPv6 address, or null when it is not one. */
function ipv6Groups(ip: string): number[] | null {
	let text = ip.toLowerCase();
	const v4 = /(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
	if (v4) {
		const [a = 0, b = 0, c = 0, d = 0] = v4.slice(1).map(Number);
		if (Math.max(a, b, c, d) > 255) return null;
		const tail = `${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
		text = `${text.slice(0, v4.index)}${tail}`;
	}
	const halves = text.split("::");
	if (halves.length > 2) return null;
	const head = halves[0] ? halves[0].split(":") : [];
	const rest = halves[1] ? halves[1].split(":") : [];
	const gap = 8 - head.length - rest.length;
	if (halves.length === 2 ? gap < 1 : gap !== 0) return null;
	const parts = [...head, ...Array<string>(halves.length === 2 ? gap : 0).fill("0"), ...rest];
	if (!parts.every((p) => /^[0-9a-f]{1,4}$/.test(p))) return null;
	return parts.map((p) => Number.parseInt(p, 16));
}

/**
 * The bucket a client IP counts against. One subscriber holds a whole IPv6 /64, so IPv6 is keyed by
 * prefix, and IPv4-mapped addresses count as their IPv4 form. Keep the raw IP for audit records.
 */
export function rateLimitIpKey(ip: string, ipv6Subnet: number = DEFAULT_IPV6_SUBNET): string {
	if (!ip.includes(":")) return ip;
	const groups = ipv6Groups(ip);
	if (!groups) return ip;
	const [, , , , , mark, high = 0, low = 0] = groups;
	if (mark === 0xffff && groups.slice(0, 5).every((g) => g === 0)) {
		return `${high >> 8}.${high & 0xff}.${low >> 8}.${low & 0xff}`;
	}
	const bits = Number.isInteger(ipv6Subnet) && ipv6Subnet > 0 ? Math.min(ipv6Subnet, 128) : 64;
	const masked = groups.map((g, i) => {
		const keep = Math.min(Math.max(bits - i * 16, 0), 16);
		return (g & ((0xffff << (16 - keep)) & 0xffff)).toString(16);
	});
	return `${masked.join(":")}/${bits}`;
}
