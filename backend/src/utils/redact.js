// Query params whose VALUES should never land in the database — they can
// carry password-reset tokens, session ids, auth codes, etc. We keep the
// param name (useful for scoring/analysis) but redact the value.
const SENSITIVE_PARAM_PATTERN = /token|session|passwd|password|secret|auth|apikey|api_key|key|code|otp|pwd/i;

/**
 * Returns a copy of the URL safe to persist: sensitive query parameter
 * VALUES are replaced with [REDACTED]. Falls back to the raw string if the
 * URL can't be parsed (validation should already have caught that earlier).
 */
function redactUrlForLogging(urlString) {
  let parsed;
  try {
    parsed = new URL(urlString);
  } catch {
    return urlString;
  }

  let changed = false;
  for (const key of [...parsed.searchParams.keys()]) {
    if (SENSITIVE_PARAM_PATTERN.test(key)) {
      parsed.searchParams.set(key, '[REDACTED]');
      changed = true;
    }
  }

  return changed ? parsed.toString() : urlString;
}

module.exports = { redactUrlForLogging };
