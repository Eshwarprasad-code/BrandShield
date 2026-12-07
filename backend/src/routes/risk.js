const express = require('express');
const rateLimit = require('express-rate-limit');
const router = express.Router();
const { evaluateUrl } = require('../services/riskEngine');
const { assertSafeToFetch } = require('../utils/ssrfGuard');
const { requireApiToken } = require('../middleware/auth');

// Every request here triggers outbound HTTP/TLS/DNS work on the server's
// behalf, so it needs its own (tighter) limiter on top of the global one.
const evaluateLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many evaluation requests, please slow down.' }
});

function isPlausibleUrl(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 2048;
}

router.post('/evaluate', requireApiToken, evaluateLimiter, async (req, res) => {
  const { url, userId, context } = req.body || {};

  if (!isPlausibleUrl(url)) {
    return res.status(400).json({ error: 'url is required and must be a non-empty string (max 2048 chars)' });
  }

  if (userId !== undefined && userId !== null && typeof userId !== 'string') {
    return res.status(400).json({ error: 'userId must be a string if provided' });
  }

  if (context !== undefined && (typeof context !== 'object' || Array.isArray(context))) {
    return res.status(400).json({ error: 'context must be an object if provided' });
  }

  try {
    // Reject bad/unsafe URLs (bad scheme, private/loopback/link-local IP,
    // cloud metadata addresses, etc.) with a clean 400 before doing any work.
    await assertSafeToFetch(url);
  } catch (err) {
    return res.status(400).json({ error: err?.message || 'Unsafe or invalid URL' });
  }

  try {
    const result = await evaluateUrl(url, userId, context);
    res.json(result);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err?.message || 'Internal error' });
  }
});

module.exports = router;
