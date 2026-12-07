const dns = require('dns').promises;
const net = require('net');
const ipaddr = require('ipaddr.js');

const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);
const BLOCKED_HOSTNAMES = new Set(['localhost', 'metadata.google.internal']);

// ipaddr.js's range() normalizes the address first (so "0:0:0:0:0:0:0:1",
// "::1", and "::0.0.0.1"-style embedded forms are all classified
// correctly) and knows the full IANA special-purpose registry, instead of
// us hand-maintaining a partial list of IPv4/IPv6 ranges.
const BLOCKED_RANGES = new Set([
  'unspecified',
  'loopback',
  'private', // covers 10/8, 172.16/12, 192.168/16, and IPv6 unique-local (fc00::/7)
  'linkLocal', // covers 169.254/16 (AWS/GCP/Azure metadata) and fe80::/10
  'uniqueLocal',
  'reserved',
  'carrierGradeNat', // 100.64.0.0/10
  'benchmarking', // 198.18.0.0/15
  'amt',
  '6to4',
  'teredo',
  'multicast',
  'broadcast'
]);

function isBlockedIp(ip) {
  let addr;
  try {
    addr = ipaddr.parse(ip);
  } catch {
    return true; // unparseable -> block
  }

  // Normalize IPv4-mapped IPv6 (::ffff:127.0.0.1 etc.) down to the IPv4 view
  // before classifying, so embedded-IPv4 tricks are caught too.
  if (addr.kind() === 'ipv6' && addr.isIPv4MappedAddress()) {
    addr = addr.toIPv4Address();
  }

  const range = addr.range(); // e.g. 'unicast', 'private', 'loopback', 'linkLocal', ...
  return BLOCKED_RANGES.has(range);
}

/**
 * Validates a user-supplied URL is safe for the backend to fetch itself.
 * Throws an Error with a user-safe message if the URL should be rejected.
 * Returns the resolved IP address(es) so callers can reuse them if desired.
 */
async function assertSafeToFetch(urlString) {
  let parsed;
  try {
    parsed = new URL(urlString);
  } catch {
    throw new Error('Invalid URL');
  }

  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    throw new Error('Only http/https URLs are supported');
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) throw new Error('Invalid URL');
  if (BLOCKED_HOSTNAMES.has(hostname)) {
    throw new Error('Refusing to evaluate a local/internal address');
  }

  // Literal IPv6 hosts appear in URLs wrapped in brackets, e.g. "[::1]".
  const bareHost = hostname.startsWith('[') && hostname.endsWith(']')
    ? hostname.slice(1, -1)
    : hostname;

  if (net.isIP(bareHost)) {
    if (isBlockedIp(bareHost)) {
      throw new Error('Refusing to evaluate a private/reserved IP address');
    }
    return [bareHost];
  }

  // Otherwise resolve DNS and check every returned address (defends against
  // DNS rebinding to a private IP as well as multi-A-record responses).
  let addresses;
  try {
    addresses = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new Error('Could not resolve hostname');
  }

  if (!addresses.length) throw new Error('Could not resolve hostname');

  const blocked = addresses.find((a) => isBlockedIp(a.address));
  if (blocked) {
    throw new Error('Refusing to evaluate a private/reserved IP address');
  }

  return addresses.map((a) => a.address);
}

module.exports = { assertSafeToFetch, isBlockedIp };
