/**
 * Simple shared-secret bearer auth. CORS restricts which *origins* a
 * browser will let call this API, but that's not authentication — a
 * native app, a script, or curl running on the same machine ignores CORS
 * entirely. Combined with binding the server to 127.0.0.1 (see server.js),
 * this token is what actually limits who can invoke /api/risk/evaluate.
 *
 * If BRANDSHIELD_API_TOKEN isn't set, auth is skipped (fail-open) so the
 * project still runs out of the box for local dev/demo use — but a console
 * warning is printed so this doesn't go unnoticed in anything beyond that.
 */
function requireApiToken(req, res, next) {
  const expected = process.env.BRANDSHIELD_API_TOKEN;
  if (!expected) return next();

  const header = req.headers.authorization || '';
  const [scheme, token] = header.split(' ');

  if (scheme !== 'Bearer' || token !== expected) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  return next();
}

module.exports = { requireApiToken };
