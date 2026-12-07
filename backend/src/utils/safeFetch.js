const axios = require('axios');
const { assertSafeToFetch } = require('./ssrfGuard');

const MAX_HOPS = 5;
const MAX_BODY_BYTES = 1024 * 1024; // 1MB — we only need headers, not page content

/**
 * Fetches a URL WITHOUT letting the HTTP client auto-follow redirects.
 * Each redirect target is re-validated through assertSafeToFetch() before
 * being requested, closing the gap where:
 *   https://looks-fine.example.com  (passes the initial SSRF check)
 *        -> 302 Location: http://127.0.0.1:8080/admin
 *   (axios's built-in maxRedirects just follows this automatically)
 * would otherwise reach an internal address.
 *
 * Returns { finalUrl, finalStatus, redirectCount, hops, error }.
 * Never throws for "the site failed to load" style errors — for those,
 * `error` is set and the caller can treat it as its own signal.
 */
async function fetchWithSafeRedirects(startUrl, { timeout = 6000 } = {}) {
  let currentUrl = startUrl;
  let redirectCount = 0;
  const hops = [currentUrl];

  for (let hop = 0; hop <= MAX_HOPS; hop++) {
    // Re-validate on every hop, not just the first — this is the whole point.
    try {
      await assertSafeToFetch(currentUrl);
    } catch (err) {
      return {
        finalUrl: currentUrl,
        finalStatus: null,
        redirectCount,
        hops,
        error: `Blocked redirect target: ${err.message}`
      };
    }

    let response;
    try {
      response = await axios.get(currentUrl, {
        maxRedirects: 0, // we handle redirects ourselves so each hop gets SSRF-checked
        validateStatus: () => true,
        timeout,
        responseType: 'stream',
        maxContentLength: MAX_BODY_BYTES,
        maxBodyLength: MAX_BODY_BYTES
      });
    } catch (err) {
      return { finalUrl: currentUrl, finalStatus: null, redirectCount, hops, error: err.message };
    }

    // We only need headers/status for scoring — drop the body immediately
    // rather than buffering an arbitrary remote response.
    response.data?.destroy?.();

    const isRedirect = response.status >= 300 && response.status < 400;
    const location = response.headers?.location;

    if (!isRedirect || !location) {
      return { finalUrl: currentUrl, finalStatus: response.status, redirectCount, hops, error: null };
    }

    let nextUrl;
    try {
      nextUrl = new URL(location, currentUrl).toString();
    } catch {
      return {
        finalUrl: currentUrl,
        finalStatus: response.status,
        redirectCount,
        hops,
        error: 'Redirect Location header was not a valid URL'
      };
    }

    redirectCount += 1;
    currentUrl = nextUrl;
    hops.push(currentUrl);
  }

  return {
    finalUrl: currentUrl,
    finalStatus: null,
    redirectCount,
    hops,
    error: `Exceeded ${MAX_HOPS} redirects`
  };
}

module.exports = { fetchWithSafeRedirects, MAX_HOPS };
