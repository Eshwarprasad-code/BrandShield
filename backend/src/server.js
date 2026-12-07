require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const morgan = require('morgan');

const riskRouter = require('./routes/risk');
const pool = require('./config/db');
const app = express();

app.disable('x-powered-by');
app.use(helmet());
app.use(morgan('tiny'));

// This API is called from a browser extension background service worker,
// not a web page, so requests carry an `Origin` of `chrome-extension://<id>`
// (or none, for some contexts) rather than an http(s) origin. We allow any
// chrome-extension:// origin plus "no origin" (native/background requests);
// this is still far tighter than the previous open cors() default, which
// reflected any origin including arbitrary websites.
const corsOptions = {
  origin(origin, callback) {
    if (!origin || origin.startsWith('chrome-extension://') || origin.startsWith('moz-extension://')) {
      return callback(null, true);
    }
    return callback(new Error('Not allowed by CORS'));
  }
};
app.use(cors(corsOptions));

app.use(express.json({ limit: '100kb' }));

// General API rate limit; the /risk/evaluate route additionally applies its
// own tighter limiter since it does outbound network work per request.
app.use(
  rateLimit({
    windowMs: 60 * 1000,
    limit: 120,
    standardHeaders: true,
    legacyHeaders: false
  })
);

app.get('/api/health', (req, res) => {
  res.json({ ok: true });
});

app.get('/api/health/db', async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT 1 AS ok');
    res.json({ ok: true, db: rows?.[0]?.ok === 1 });
  } catch (err) {
    res.status(500).json({ ok: false, error: err?.message || 'DB error' });
  }
});

app.use('/api/risk', riskRouter);

// Centralized error handler (e.g. CORS rejections, unexpected sync throws).
app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
  console.error(err);
  res.status(err.status || 500).json({ error: err.message || 'Internal error' });
});

const PORT = process.env.PORT || 4000;

if (!process.env.BRANDSHIELD_API_TOKEN) {
  console.warn(
    '⚠ BRANDSHIELD_API_TOKEN is not set — /api/risk/evaluate is unauthenticated. ' +
      'Set it in .env (see .env.example) and configure the same value in extension/background.js.'
  );
}

// Bind explicitly to loopback: this API is meant to be reached only by the
// extension running on the same machine. Without an explicit host, Express
// listens on all interfaces, so on some networks/firewalls another device
// could reach this port. CORS does not provide this protection — it only
// restricts which origins a *browser* will allow, not other local clients.
app.listen(PORT, '127.0.0.1', () => console.log(`Backend running on http://127.0.0.1:${PORT}`));
