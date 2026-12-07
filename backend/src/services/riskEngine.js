const pool = require('../config/db');
const axios = require('axios');
const tls = require('tls');
const { getRootDomain, getHostname } = require('../utils/domainUtils');
const { similarityPercent } = require('../utils/levenshtein');
const { assertSafeToFetch } = require('../utils/ssrfGuard');
const { fetchWithSafeRedirects } = require('../utils/safeFetch');
const { redactUrlForLogging } = require('../utils/redact');

// ---------------------------------------------------------------------------
// Caches
// ---------------------------------------------------------------------------

const RDAP_CACHE_MAX_ENTRIES = 5000;
const rdapCache = new Map(); // insertion-ordered: key -> { expiresAt, createdAt }

function rdapCacheSet(key, value) {
  // Simple bounded cache: once we hit the cap, evict the oldest entry
  // (Map preserves insertion order) before adding the new one. Without this,
  // an attacker who feeds us a stream of unique domains could grow this map
  // without bound.
  if (rdapCache.size >= RDAP_CACHE_MAX_ENTRIES) {
    const oldestKey = rdapCache.keys().next().value;
    rdapCache.delete(oldestKey);
  }
  rdapCache.set(key, value);
}

let brandsCache = { rows: null, expiresAt: 0 };
const BRANDS_CACHE_TTL_MS = 5 * 60 * 1000; // 5 min

async function getTrustedBrands() {
  if (brandsCache.rows && brandsCache.expiresAt > Date.now()) return brandsCache.rows;
  const [rows] = await pool.query('SELECT * FROM TrustedBrands');
  brandsCache = { rows, expiresAt: Date.now() + BRANDS_CACHE_TTL_MS };
  return rows;
}

function daysBetween(date) {
  const ms = Date.now() - date.getTime();
  return Math.floor(ms / (1000 * 60 * 60 * 24));
}

// ---------------------------------------------------------------------------
// Each check below returns { score, reasons }, where `reasons` is an array
// of { reason, score } objects — NOT plain strings — so the actual
// contribution of each signal survives all the way to the ThreatReasons
// table instead of being logged as a flat 0 for everything.
// ---------------------------------------------------------------------------

async function getDomainCreatedAtRdap(rootDomain) {
  const cached = rdapCache.get(rootDomain);
  if (cached && cached.expiresAt > Date.now()) return cached.createdAt;

  const url = `https://rdap.org/domain/${encodeURIComponent(rootDomain)}`;
  const resp = await axios.get(url, { timeout: 5000, validateStatus: () => true });
  if (resp.status < 200 || resp.status >= 300) return null;

  const events = Array.isArray(resp.data?.events) ? resp.data.events : [];
  const createdEvent =
    events.find((e) => String(e?.eventAction || '').toLowerCase() === 'registration') ||
    events.find((e) => String(e?.eventAction || '').toLowerCase() === 'created') ||
    events.find((e) => String(e?.eventAction || '').toLowerCase() === 'registered');

  const createdAt = createdEvent?.eventDate ? new Date(createdEvent.eventDate) : null;
  if (!createdAt || Number.isNaN(createdAt.getTime())) return null;

  rdapCacheSet(rootDomain, { createdAt, expiresAt: Date.now() + 6 * 60 * 60 * 1000 }); // 6h
  return createdAt;
}

async function checkDomainAge(url) {
  const reasons = [];
  let score = 0;
  const rootDomain = getRootDomain(url);
  if (!rootDomain) return { score, reasons };

  try {
    const createdAt = await getDomainCreatedAtRdap(rootDomain);
    if (!createdAt) return { score, reasons };

    const ageDays = daysBetween(createdAt);
    if (ageDays < 14) {
      score += 15;
      reasons.push({ reason: `New domain (${ageDays} days old)`, score: 15 });
    } else if (ageDays < 90) {
      score += 10;
      reasons.push({ reason: `Recently created domain (${ageDays} days old)`, score: 10 });
    }
  } catch {
    // ignore rdap errors
  }

  return { score, reasons };
}

// Human-readable summaries for Node's TLS `authorizationError` codes. Using
// Node's own certificate verification (via `authorized`/`authorizationError`)
// instead of hand-rolling hostname/expiry matching ourselves — it's the same
// verification a browser performs and covers cases (broken chains, wrong key
// usage, name-constraint violations, etc.) a simple SAN-substring check can't.
const TLS_ERROR_REASONS = {
  CERT_HAS_EXPIRED: { score: 10, reason: 'TLS certificate has expired' },
  ERR_TLS_CERT_ALTNAME_INVALID: { score: 8, reason: 'TLS certificate hostname mismatch' },
  HOSTNAME_MISMATCH: { score: 8, reason: 'TLS certificate hostname mismatch' },
  DEPTH_ZERO_SELF_SIGNED_CERT: { score: 8, reason: 'TLS certificate is self-signed' },
  SELF_SIGNED_CERT_IN_CHAIN: { score: 8, reason: 'TLS certificate chain contains a self-signed certificate' },
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: { score: 7, reason: 'TLS certificate chain could not be verified' },
  CERT_NOT_YET_VALID: { score: 6, reason: 'TLS certificate is not yet valid' }
};

async function checkTlsCertificate(url) {
  const reasons = [];
  let score = 0;
  if (!url.startsWith('https://')) return { score, reasons };

  const hostname = getHostname(url);
  if (!hostname) return { score, reasons };

  await new Promise((resolve) => {
    const socket = tls.connect({
      host: hostname,
      port: 443,
      servername: hostname,
      timeout: 4000,
      // Deliberately accept the connection even if verification fails, so we
      // can inspect *why* it failed via socket.authorized/authorizationError
      // below. (Previously this used the default rejectUnauthorized: true,
      // which meant Node aborted the handshake on an expired/mismatched cert
      // before our analysis code ever ran — so the checks we thought we had
      // rarely actually fired.)
      rejectUnauthorized: false
    });

    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      resolve();
    };

    socket.on('secureConnect', () => {
      try {
        if (!socket.authorized) {
          const code = socket.authorizationError; // e.g. 'CERT_HAS_EXPIRED'
          const known = TLS_ERROR_REASONS[code];
          if (known) {
            score += known.score;
            reasons.push({ reason: known.reason, score: known.score });
          } else if (code) {
            score += 5;
            reasons.push({ reason: `TLS certificate not trusted (${code})`, score: 5 });
          }
        }
      } catch {
        // ignore
      } finally {
        finish();
      }
    });

    // With rejectUnauthorized: false, a socket-level 'error' here means a
    // genuine connectivity problem (DNS/connection refused/timeout), not a
    // certificate problem — those are now handled above via authorizationError.
    socket.on('error', finish);
    socket.on('timeout', finish);
  });

  return { score, reasons };
}

async function checkBrandAuthenticity(url) {
  const reasons = [];
  let score = 0;
  const hostname = getHostname(url);
  const rootDomain = getRootDomain(url);
  if (!hostname || !rootDomain) return { score, reasons };

  const hostLabels = hostname.split('.');
  const rootLabel = rootDomain.split('.')[0]; // e.g. "paypa1" from "paypa1.com"

  const brands = await getTrustedBrands();

  for (const brand of brands) {
    const brandName = brand.brand_name.toLowerCase();
    const officialDomain = brand.official_domain.toLowerCase();
    const officialLabels = officialDomain.split('.');
    const officialFirstLabel = officialLabels[0];

    // Legitimate: the visited site's registrable domain IS the brand's
    // domain (covers subdomains too, e.g. login.paypal.com -> paypal.com,
    // since getRootDomain already resolves to the eTLD+1 via psl).
    if (rootDomain === officialDomain) continue;

    // Case 1 — the brand's full domain is embedded as a subdomain SEGMENT
    // rather than being the actual registrable domain, e.g.
    // "paypal.com.verify-account.xyz" (rootDomain = verify-account.xyz).
    let embedded = false;
    for (let i = 0; i <= hostLabels.length - officialLabels.length; i++) {
      const slice = hostLabels.slice(i, i + officialLabels.length).join('.');
      if (slice === officialDomain) {
        embedded = true;
        break;
      }
    }
    if (embedded) {
      score += 15;
      reasons.push({
        reason: `"${officialDomain}" appears embedded in the hostname, but isn't the real domain`,
        score: 15
      });
      continue;
    }

    // Case 2 — lookalike/typosquat: compare the REGISTRABLE LABEL only
    // (e.g. "paypa1" vs "paypal"), not raw substring containment, which
    // previously false-positived on unrelated domains that merely contain a
    // brand name as part of a longer word (e.g. "applebees.com").
    const sim = similarityPercent(rootLabel, officialFirstLabel);
    if (sim >= 75 && rootLabel !== officialFirstLabel) {
      score += 12;
      reasons.push({
        reason: `Domain "${rootDomain}" looks similar to ${brandName} (${officialDomain})`,
        score: 12
      });
      continue;
    }

    // Case 3 — brand name used as its own subdomain label (or hyphenated
    // with one), e.g. "paypal-secure.attacker.com". Matches whole labels /
    // hyphen-joined labels only, not substrings.
    const brandLabelHit = hostLabels.some((label) => {
      if (label === rootLabel) return false;
      return label === brandName || label.startsWith(`${brandName}-`) || label.endsWith(`-${brandName}`);
    });
    if (brandLabelHit) {
      score += 8;
      reasons.push({ reason: `"${brandName}" used in a subdomain of an unrelated domain`, score: 8 });
    }
  }

  return { score, reasons };
}

async function checkRedirects(url) {
  const reasons = [];
  let score = 0;

  const result = await fetchWithSafeRedirects(url);

  if (result.error && result.error.startsWith('Blocked redirect target')) {
    // A redirect tried to send us to a private/internal address — this is
    // itself a strong, direct signal, not just "couldn't check redirects".
    score += 25;
    reasons.push({ reason: 'Redirects to a private/internal network address', score: 25 });
  } else if (result.error) {
    reasons.push({ reason: 'Error while checking redirects', score: 0 });
  }

  if (result.redirectCount > 2) {
    score += 6;
    reasons.push({ reason: `Redirect chain length: ${result.redirectCount}`, score: 6 });
  }

  return { score, reasons };
}

async function checkVirusTotal(url) {
  const reasons = [];
  let score = 0;
  const apiKey = process.env.VIRUSTOTAL_API_KEY;
  const source = { enabled: !!apiKey, available: false, matched: false };
  if (!apiKey) return { score, reasons, source };

  try {
    // VirusTotal v3 expects a URL-safe base64 (no padding) id for the /urls endpoint.
    const urlId = Buffer.from(url).toString('base64url').replace(/=+$/, '');
    const resp = await axios.get(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
      headers: { 'x-apikey': apiKey },
      timeout: 5000,
      validateStatus: () => true
    });

    if (resp.status === 200) {
      source.available = true;
      const stats = resp.data?.data?.attributes?.last_analysis_stats;
      const malicious = Number(stats?.malicious || 0);
      const suspicious = Number(stats?.suspicious || 0);

      // Graduated bands instead of a flat "any nonzero count = same score" —
      // 1/90 engines flagging a URL is much weaker evidence than 40/90.
      if (malicious >= 10) {
        score = 25;
        reasons.push({ reason: `VirusTotal: ${malicious} engines flagged this URL as malicious`, score: 25 });
        source.matched = true;
      } else if (malicious >= 3) {
        score = 15;
        reasons.push({ reason: `VirusTotal: ${malicious} engines flagged this URL as malicious`, score: 15 });
        source.matched = true;
      } else if (malicious >= 1) {
        score = 8;
        reasons.push({ reason: `VirusTotal: ${malicious} engine(s) flagged this URL as malicious`, score: 8 });
        source.matched = true;
      } else if (suspicious > 0) {
        score = 5;
        reasons.push({ reason: `VirusTotal: ${suspicious} engine(s) flagged this URL as suspicious`, score: 5 });
        source.matched = true;
      }
    } else if (resp.status === 401 || resp.status === 403) {
      reasons.push({ reason: 'VirusTotal check skipped: API key invalid or unauthorized', score: 0 });
    } else if (resp.status === 429) {
      reasons.push({ reason: 'VirusTotal check skipped: API quota exceeded', score: 0 });
    } else if (resp.status !== 404) {
      // 404 just means VT hasn't scanned this URL before — not itself a signal.
      reasons.push({ reason: `VirusTotal check skipped: unexpected response (${resp.status})`, score: 0 });
    } else {
      source.available = true;
    }
  } catch {
    // Network/API error: fail open (don't penalize the URL for our own connectivity issues).
    reasons.push({ reason: 'VirusTotal check skipped: request failed', score: 0 });
  }

  return { score, reasons, source };
}

async function checkGoogleSafeBrowsing(url) {
  const reasons = [];
  let score = 0;
  let highConfidence = false;
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_KEY;
  const source = { enabled: !!apiKey, available: false, matched: false };
  if (!apiKey) return { score, reasons, source, highConfidence };

  try {
    const resp = await axios.post(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        client: { clientId: 'brandshield', clientVersion: '1.0.0' },
        threatInfo: {
          threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: [{ url }]
        }
      },
      { timeout: 5000, validateStatus: () => true }
    );

    if (resp.status === 200) {
      source.available = true;
      const matches = Array.isArray(resp.data?.matches) ? resp.data.matches : [];
      if (matches.length > 0) {
        const types = [...new Set(matches.map((m) => m.threatType))].join(', ');
        // Google Safe Browsing is qualitatively different from our own
        // heuristics (hyphen counts, TLD lists, etc.) — it's a direct,
        // high-confidence "this exact URL is a known threat" signal, so we
        // both give it a large score contribution AND flag it separately so
        // evaluateUrl() can force a "dangerous" classification regardless
        // of what the heuristic total happens to be.
        score = 30;
        highConfidence = true;
        source.matched = true;
        reasons.push({ reason: `Google Safe Browsing flagged this URL (${types})`, score: 30 });
      }
    } else if (resp.status === 400 || resp.status === 403) {
      reasons.push({ reason: 'Google Safe Browsing check skipped: API key invalid or unauthorized', score: 0 });
    } else if (resp.status === 429) {
      reasons.push({ reason: 'Google Safe Browsing check skipped: API quota exceeded', score: 0 });
    } else {
      reasons.push({ reason: `Google Safe Browsing check skipped: unexpected response (${resp.status})`, score: 0 });
    }
  } catch {
    reasons.push({ reason: 'Google Safe Browsing check skipped: request failed', score: 0 });
  }

  return { score, reasons, source, highConfidence };
}

async function checkThreatAPIs(url) {
  const [vt, gsb] = await Promise.all([checkVirusTotal(url), checkGoogleSafeBrowsing(url)]);

  return {
    score: vt.score + gsb.score,
    reasons: [...vt.reasons, ...gsb.reasons],
    highConfidence: gsb.highConfidence,
    sources: {
      virusTotal: vt.source,
      googleSafeBrowsing: gsb.source
    }
  };
}

function checkStaticSignals(url) {
  const reasons = [];
  let score = 0;

  let hostname = null;
  try {
    hostname = new URL(url).hostname;
  } catch {
    return { score, reasons };
  }

  if (!url.startsWith('https://')) {
    score += 5;
    reasons.push({ reason: 'No HTTPS detected', score: 5 });
  }

  const suspiciousWords = ['login-secure', 'verification', 'update-account', 'confirm', 'free-gift'];
  const lowerUrl = url.toLowerCase();
  if (suspiciousWords.some((w) => lowerUrl.includes(w))) {
    score += 6;
    reasons.push({ reason: 'Suspicious keywords in URL', score: 6 });
  }

  const suspiciousTlds = new Set([
    'xyz', 'top', 'click', 'live', 'loan', 'work', 'support', 'monster',
    'gq', 'tk', 'site', 'fun', 'online', 'vip', 'bet'
  ]);

  const hostLower = hostname.toLowerCase();
  const hostParts = hostLower.split('.').filter(Boolean);
  const tld = hostParts.length ? hostParts[hostParts.length - 1] : '';

  const isIpHost = /^[0-9.]+$/.test(hostLower) || /^\[[0-9a-f:]+\]$/i.test(hostLower);
  if (isIpHost) {
    score += 12;
    reasons.push({ reason: 'Hostname is an IP address (common in phishing)', score: 12 });
  }

  if (hostLower.startsWith('xn--') || hostLower.includes('.xn--')) {
    score += 10;
    reasons.push({ reason: 'Punycode domain detected (possible lookalike)', score: 10 });
  }

  if (suspiciousTlds.has(tld)) {
    score += 8;
    reasons.push({ reason: `Suspicious TLD detected (.${tld})`, score: 8 });
  }

  const hyphenCount = (hostLower.match(/-/g) || []).length;
  if (hyphenCount >= 3) {
    score += 4;
    reasons.push({ reason: 'Many hyphens in hostname', score: 4 });
  }

  const digitCount = (hostLower.match(/[0-9]/g) || []).length;
  if (digitCount >= 5) {
    score += 4;
    reasons.push({ reason: 'Many digits in hostname', score: 4 });
  } else if (/[0-9]{3,}/.test(hostLower)) {
    score += 3;
    reasons.push({ reason: 'Suspicious digit pattern in hostname', score: 3 });
  }

  if (hostLower.length >= 35) {
    score += 4;
    reasons.push({ reason: 'Very long hostname', score: 4 });
  }

  if (hostParts.length >= 4) {
    score += 4;
    reasons.push({ reason: 'Deep subdomain chain', score: 4 });
  }

  const redirectIntermediaries = new Set([
    'bit.ly', 't.co', 'tinyurl.com', 'rb.gy', 'cutt.ly', 'goo.gl', 'lnkd.in', 'fb.me'
  ]);
  const root2 = hostParts.slice(-2).join('.');
  if (redirectIntermediaries.has(hostLower) || redirectIntermediaries.has(root2)) {
    score += 10;
    reasons.push({ reason: 'Known redirect/shortener domain', score: 10 });
  }

  const adParams = ['gclid=', 'fbclid=', 'utm_source=', 'utm_medium=', 'utm_campaign=', 'ref=', 'aff=', 'affiliate='];
  if (adParams.some((p) => lowerUrl.includes(p))) {
    score += 2;
    reasons.push({ reason: 'Ad/affiliate tracking parameters', score: 2 });
  }

  return { score, reasons };
}

// Client-side context signals reported by the extension (redirect detected
// by webNavigation, no referrer, popup-spam behavior). These are weaker
// signals than the server-side checks above since they're easy to trigger
// through entirely innocent browsing (typed URLs, bookmarks, new tabs,
// cross-origin referrer stripping, etc.), so they're weighted accordingly —
// "no referrer" in particular is no longer scored at all, just reported as
// context, since it produces too many false positives to justify a penalty.
function checkContextSignals(context) {
  const reasons = [];
  let score = 0;
  if (!context) return { score, reasons };

  if (context.redirected) {
    score += 4;
    reasons.push({ reason: 'Browser navigation shows a redirect', score: 4 });
  }
  if (context.popupSpam) {
    score += 8;
    reasons.push({ reason: 'Popup/new-tab spam behavior detected', score: 8 });
  }
  // context.externalLikely (no document.referrer) is intentionally NOT
  // scored — typed URLs, bookmarks, new tabs, and normal HTTPS->HTTPS
  // referrer policies all produce this with no relation to risk.

  return { score, reasons };
}

// ---------------------------------------------------------------------------
// Score -> status/percent. Aligned to the same 0-100 "safety %" scale the
// extension's popup thresholds use (Notify/Pause/Form-warn), rather than
// classifying status off the raw point total on its own scale — previously
// a URL could be labelled "dangerous" while still showing ~78% safety,
// which is confusing when the UI's own pause threshold defaults to 80%.
// ---------------------------------------------------------------------------

const MAX_SCORE = 70; // tune as more signals are added

function scoreToPercent(totalScore) {
  const pct = Math.round((Math.max(0, totalScore) / MAX_SCORE) * 100);
  return Math.max(0, Math.min(100, pct));
}

function classifyByRiskPercent(riskPercent) {
  if (riskPercent <= 20) return 'safe'; // safety >= 80%
  if (riskPercent <= 50) return 'suspicious'; // safety 50-79%
  return 'dangerous'; // safety < 50%
}

async function logResult({ userId, url, totalScore, status, reasons, sources }) {
  const [res] = await pool.query(
    'INSERT INTO URLLogs (user_id, url, risk_score, status) VALUES (?, ?, ?, ?)',
    [userId || null, redactUrlForLogging(url), totalScore, status]
  );
  const urlId = res.insertId;

  const allReasons = [...reasons];
  if (sources) {
    for (const [name, s] of Object.entries(sources)) {
      if (s?.enabled && !s.available) {
        allReasons.push({ reason: `${name}: configured but unavailable this check`, score: 0 });
      }
    }
  }

  for (const r of allReasons) {
    await pool.query('INSERT INTO ThreatReasons (url_id, reason, score_added) VALUES (?, ?, ?)', [
      urlId,
      r.reason,
      r.score || 0
    ]);
  }
  return urlId;
}

async function evaluateUrl(url, userId = null, context = {}) {
  // Defense in depth: the route already validates this, but any future
  // caller of evaluateUrl() gets the same SSRF protection before we make
  // any outbound HTTP/TLS request on the caller's behalf.
  await assertSafeToFetch(url);

  // Independent checks run concurrently instead of one-after-another — none
  // of these depend on each other's results, and sequentially awaiting all
  // six (each with multi-second timeouts) made every page load noticeably
  // slow, especially before the duplicate-evaluation bug (see background.js)
  // was fixed and every page was doing this 2-3x over.
  const [brandRes, redirRes, apiRes, ageRes, tlsRes, staticRes] = await Promise.all([
    checkBrandAuthenticity(url),
    checkRedirects(url),
    checkThreatAPIs(url),
    checkDomainAge(url),
    checkTlsCertificate(url),
    Promise.resolve(checkStaticSignals(url))
  ]);
  const contextRes = checkContextSignals(context);

  const allResults = [brandRes, contextRes, redirRes, apiRes, ageRes, tlsRes, staticRes];
  let totalScore = 0;
  let reasons = [];
  for (const r of allResults) {
    totalScore += r.score;
    reasons = reasons.concat(r.reasons);
  }

  let riskPercent = scoreToPercent(totalScore);
  let status = classifyByRiskPercent(riskPercent);

  // A confirmed match from a threat-intel source (Google Safe Browsing) is
  // direct evidence this exact URL is malicious — stronger than any
  // combination of our own heuristics, so it forces "dangerous" and 100%
  // risk regardless of what the point total alone would say.
  if (apiRes.highConfidence) {
    status = 'dangerous';
    riskPercent = 100;
  }

  const safetyPercent = Math.max(0, Math.min(100, 100 - riskPercent));
  const urlId = await logResult({ userId, url, totalScore, status, reasons, sources: apiRes.sources });

  return {
    urlId,
    totalScore,
    riskPercent,
    safetyPercent,
    status,
    reasons: reasons.map((r) => r.reason), // API response keeps the simple string shape extensions expect
    sources: apiRes.sources
  };
}

module.exports = { evaluateUrl };
