const psl = require('psl');

/**
 * Returns the registrable domain (eTLD+1), e.g.
 *   "www.mail.example.co.uk" -> "example.co.uk"
 *   "example.com"            -> "example.com"
 * Uses the public suffix list (via `psl`) instead of a naive "last two
 * labels" split, which incorrectly treats multi-part TLDs like .co.uk,
 * .com.au, .co.in as the root domain and breaks brand-lookalike matching.
 */
function getRootDomain(urlString) {
  const hostname = getHostname(urlString);
  if (!hostname) return null;

  // IP-literal hosts have no "registrable domain" in the PSL sense.
  if (/^[0-9.]+$/.test(hostname) || hostname.includes(':')) return hostname;

  const parsed = psl.parse(hostname);
  return parsed.domain || hostname;
}

function getHostname(urlString) {
  try {
    return new URL(urlString).hostname.toLowerCase();
  } catch {
    return null;
  }
}

module.exports = { getRootDomain, getHostname };
