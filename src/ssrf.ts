import dns from 'node:dns/promises';
import net from 'node:net';

export class SsrfBlockedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SsrfBlockedError';
  }
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  'instance-data',
]);

const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa'];

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function inIpv4Cidr(ipInt: number, baseIp: string, prefixLen: number): boolean {
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (ipv4ToInt(baseIp) & mask);
}

/**
 * Returns true if an IPv4 or IPv6 address is non-routable / private / loopback / link-local / metadata.
 */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');

  // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1 or ::ffff:169.254.169.254
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice('::ffff:'.length);
    if (net.isIPv4(mapped)) {
      return isPrivateOrReservedIp(mapped);
    }
    // Hex-encoded IPv4-mapped IPv6 (e.g., ::ffff:7f00:1)
    const hexParts = mapped.split(':');
    if (hexParts.length === 2) {
      const hi = Number.parseInt(hexParts[0], 16);
      const lo = Number.parseInt(hexParts[1], 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        const dotted = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isPrivateOrReservedIp(dotted);
      }
    }
    return true;
  }

  if (net.isIPv4(ip)) {
    const num = ipv4ToInt(ip);
    const blockedRanges: Array<[string, number]> = [
      ['0.0.0.0', 8],        // Current network / unspecified
      ['10.0.0.0', 8],       // RFC 1918 private
      ['100.64.0.0', 10],    // Carrier-grade NAT (RFC 6598 / Tailscale)
      ['127.0.0.0', 8],      // Loopback
      ['169.254.0.0', 16],   // Link-local & AWS/GCP/Azure cloud metadata
      ['172.16.0.0', 12],    // RFC 1918 private
      ['192.0.0.0', 24],     // IETF protocol assignments
      ['192.0.2.0', 24],     // TEST-NET-1
      ['192.168.0.0', 16],   // RFC 1918 private
      ['198.18.0.0', 15],    // Benchmarking
      ['198.51.100.0', 24],  // TEST-NET-2
      ['203.0.113.0', 24],   // TEST-NET-3
      ['224.0.0.0', 4],      // Multicast
      ['240.0.0.0', 4],      // Reserved / broadcast
    ];
    return blockedRanges.some(([base, prefix]) => inIpv4Cidr(num, base, prefix));
  }

  if (net.isIPv6(ip)) {
    if (ip === '::' || ip === '::1') return true;
    // Strip zone index if present (e.g. fe80::1%eth0)
    const clean = ip.split('%')[0];
    const firstHextet = Number.parseInt(clean.split(':')[0] || '0', 16);
    if (!Number.isFinite(firstHextet)) return true;

    // fc00::/7 Unique Local Addresses (ULA)
    if ((firstHextet & 0xfe00) === 0xfc00) return true;
    // fe80::/10 Link-Local
    if ((firstHextet & 0xffc0) === 0xfe80) return true;
    // ff00::/8 Multicast
    if ((firstHextet & 0xff00) === 0xff00) return true;
    // 2001:db8::/32 Documentation
    if (clean.startsWith('2001:db8:') || clean.startsWith('2001:0db8:')) return true;
    // 64:ff9b::/96 NAT64 well-known prefix
    if (clean.startsWith('64:ff9b:')) return true;

    return false;
  }

  // Unrecognized IP format: fail closed
  return true;
}

export function validateWebhookUrlSyntax(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new SsrfBlockedError('Invalid webhook URL format.');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new SsrfBlockedError(`Disallowed URL scheme "${parsed.protocol}". Only https:// and http:// are allowed.`);
  }

  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError('Webhook URLs must not contain embedded credentials.');
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!host) {
    throw new SsrfBlockedError('Webhook URL is missing a hostname.');
  }

  if (BLOCKED_HOSTNAMES.has(host) || BLOCKED_SUFFIXES.some((suffix) => host.endsWith(suffix))) {
    throw new SsrfBlockedError(`SSRF guard blocked internal/local hostname "${host}".`);
  }

  const strippedHost = host.replace(/^\[|\]$/g, '');
  if (net.isIP(strippedHost)) {
    if (isPrivateOrReservedIp(strippedHost)) {
      throw new SsrfBlockedError(`SSRF guard blocked private/reserved IP address "${strippedHost}".`);
    }
  }

  return parsed;
}

/**
 * Full pre-flight SSRF check: validates URL syntax AND resolves every DNS A/AAAA record,
 * blocking delivery if any resolved IP falls inside private, loopback, link-local, or cloud metadata ranges.
 */
export async function assertSafeWebhookDestination(rawUrl: string): Promise<{
  url: URL;
  resolvedIps: string[];
}> {
  const url = validateWebhookUrlSyntax(rawUrl);
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');

  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      throw new SsrfBlockedError(`SSRF guard blocked private IP "${host}".`);
    }
    return { url, resolvedIps: [host] };
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(host, { all: true, verbatim: true });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`DNS resolution failed for "${host}": ${msg}`);
  }

  if (records.length === 0) {
    throw new Error(`DNS returned no records for "${host}".`);
  }

  for (const record of records) {
    if (isPrivateOrReservedIp(record.address)) {
      throw new SsrfBlockedError(
        `SSRF guard blocked "${host}" because DNS resolved to private/reserved IP ${record.address}.`,
      );
    }
  }

  return { url, resolvedIps: records.map((r) => r.address) };
}
