const API_BASE = 'http://127.0.0.1:4001/api';

// Must match BRANDSHIELD_API_TOKEN in backend/.env exactly. CORS alone
// doesn't authenticate the caller (see backend/src/middleware/auth.js) —
// this shared secret is what actually does. Generate one with:
//   node -e "console.log(require('crypto').randomBytes(24).toString('hex'))"
// and paste it in both places. Leave both blank to run without auth (fine
// for local single-user dev/demo use, not recommended beyond that).
const API_TOKEN = '';

const DEFAULTS = {
  notifyThreshold: 70,
  pauseThreshold: 80,
  formWarnThreshold: 60
};

// Per-tab evaluation cache. A single page load previously triggered THREE
// separate evaluations (chrome.tabs.onUpdated, chrome.webNavigation.onCommitted,
// and content.js's own EVALUATE_ACTIVE_TAB message on script load) — each one
// doing a redirect check, TLS handshake, RDAP lookup, VirusTotal call, Google
// Safe Browsing call, AND a database write. That's up to 3x the external API
// calls/DB rows per page view for no benefit. Now: whichever trigger fires
// first for a given (tabId, url) actually calls the backend; the others reuse
// the cached result for a short window.
const tabCache = new Map(); // tabId -> { url, payload, timestamp }
const CACHE_TTL_MS = 20000;

// "Proceed anyway" from the warning page temporarily suppresses re-warning
// for that host on that tab for 10 minutes.
const allowedHosts = new Map(); // `${tabId}|${hostname}` -> expiresAt
const ALLOW_DURATION_MS = 10 * 60 * 1000;

chrome.tabs.onRemoved.addListener((tabId) => {
  tabCache.delete(tabId);
  for (const key of allowedHosts.keys()) {
    if (key.startsWith(`${tabId}|`)) allowedHosts.delete(key);
  }
});

function isAllowed(tabId, urlString) {
  let hostname;
  try {
    hostname = new URL(urlString).hostname;
  } catch {
    return false;
  }
  const key = `${tabId}|${hostname}`;
  const expiresAt = allowedHosts.get(key);
  if (!expiresAt) return false;
  if (expiresAt < Date.now()) {
    allowedHosts.delete(key);
    return false;
  }
  return true;
}

function allowHost(tabId, urlString) {
  let hostname;
  try {
    hostname = new URL(urlString).hostname;
  } catch {
    return;
  }
  allowedHosts.set(`${tabId}|${hostname}`, Date.now() + ALLOW_DURATION_MS);
}

async function getSettings() {
  const s = await chrome.storage.sync.get(DEFAULTS);
  return {
    notifyThreshold: Number(s.notifyThreshold),
    pauseThreshold: Number(s.pauseThreshold),
    formWarnThreshold: Number(s.formWarnThreshold)
  };
}

function navLooksRedirected(transitionQualifiers) {
  return Array.isArray(transitionQualifiers)
    ? transitionQualifiers.includes('server_redirect') || transitionQualifiers.includes('client_redirect')
    : false;
}

function notify(title, message) {
  try {
    chrome.notifications.create({
      type: 'basic',
      iconUrl: chrome.runtime.getURL('icon.svg'),
      title,
      message
    });
  } catch {
    // ignore
  }
}

function sendToTab(tabId, message) {
  chrome.tabs.sendMessage(tabId, message, () => {
    // Avoid "Receiving end does not exist" noise on restricted pages.
    // chrome.runtime.lastError is expected sometimes, we ignore it.
    void chrome.runtime.lastError;
  });
}

function authHeaders() {
  return API_TOKEN ? { Authorization: `Bearer ${API_TOKEN}` } : {};
}

async function callEvaluateApi(url, context) {
  const resp = await fetch(`${API_BASE}/risk/evaluate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...authHeaders() },
    body: JSON.stringify({ url, context })
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data?.error || `API error (${resp.status})`);
  return data;
}

async function evaluateUrl(tabId, url, context = {}, { force = false } = {}) {
  const cached = tabCache.get(tabId);
  const userAllowed = isAllowed(tabId, url);

  if (!force && cached && cached.url === url && Date.now() - cached.timestamp < CACHE_TTL_MS) {
    // Reuse the already-computed result instead of hitting the backend
    // (and its VirusTotal/Safe Browsing/RDAP/TLS calls) again for the same
    // navigation. Still forward to the tab so a late-loading content script
    // gets its RISK_RESULT.
    sendToTab(tabId, { type: 'RISK_RESULT', payload: { ...cached.payload, context, userAllowed } });
    maybeHardWarn(tabId, url, cached.payload, userAllowed);
    return;
  }

  try {
    const data = await callEvaluateApi(url, context);

    const payload = {
      url,
      risk_score: data.totalScore,
      risk_percent: data.riskPercent,
      safety_percent: data.safetyPercent,
      status: data.status,
      reasons: data.reasons,
      context
    };

    tabCache.set(tabId, { url, payload, timestamp: Date.now() });
    sendToTab(tabId, { type: 'RISK_RESULT', payload: { ...payload, userAllowed } });
    maybeHardWarn(tabId, url, payload, userAllowed);

    // Device notification. Honors the user's "Notify at" slider from the
    // popup (settings.notifyThreshold) instead of a hardcoded value.
    const settings = await getSettings();
    const safety = typeof payload.safety_percent === 'number' ? payload.safety_percent : 100;
    const risk = typeof payload.risk_percent === 'number' ? payload.risk_percent : 0;

    if (!userAllowed && safety < settings.notifyThreshold) {
      const level = safety < settings.notifyThreshold / 2 ? 'DANGER' : 'CAUTION';
      notify('BrandShield', `${level} • Safety ${safety}% (Risk ${risk}%) • ${url}`);
    }
  } catch (e) {
    sendToTab(tabId, {
      type: 'RISK_RESULT',
      payload: {
        url,
        risk_score: null,
        risk_percent: null,
        safety_percent: null,
        status: 'offline',
        reasons: [e?.message || 'Backend not reachable'],
        context,
        userAllowed
      }
    });
  }
}

// A DOM overlay injected by content.js can be dismissed by the very page
// it's warning about (`document.getElementById('brandshield-overlay')?.remove()`),
// so it isn't a real security boundary — it's just a fast local hint. For a
// confirmed "dangerous" verdict, redirect the tab to an extension-controlled
// warning page instead, which lives outside the visited page's DOM/JS entirely.
function maybeHardWarn(tabId, url, payload, userAllowed) {
  if (userAllowed) return;
  if (payload.status !== 'dangerous') return;

  const warningUrl = chrome.runtime.getURL(
    `warning.html?url=${encodeURIComponent(url)}&safety=${encodeURIComponent(payload.safety_percent ?? '')}&reasons=${encodeURIComponent(
      JSON.stringify((payload.reasons || []).slice(0, 6))
    )}`
  );
  chrome.tabs.update(tabId, { url: warningUrl }).catch(() => {
    // ignore (tab may have already navigated away/closed)
  });
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete') return;
  if (!tab?.url || !tab.url.startsWith('http')) return;

  evaluateUrl(tabId, tab.url, { redirected: false, source: 'tabs.onUpdated' });
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  if (!details.url || !details.url.startsWith('http')) return;

  const redirected = navLooksRedirected(details.transitionQualifiers);
  evaluateUrl(details.tabId, details.url, {
    redirected,
    transitionType: details.transitionType,
    transitionQualifiers: details.transitionQualifiers,
    source: 'webNavigation.onCommitted'
  });
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.type === 'EVALUATE_ACTIVE_TAB') {
    const tabId = sender?.tab?.id;
    const url = sender?.tab?.url;
    if (typeof tabId === 'number' && typeof url === 'string') {
      // Deliberately NOT forced by default — if webNavigation.onCommitted
      // already ran for this exact (tabId, url), this reuses that cached
      // result instead of triggering a second full evaluation. EXCEPT when
      // new context genuinely changes the risk picture for the same URL
      // (e.g. popup-spam detected after the page already loaded) — that
      // needs a real re-evaluation, not the stale cached one.
      const context = { redirected: false, source: msg?.source || 'content', ...(msg?.context || {}) };
      const force = !!context.popupSpam;
      evaluateUrl(tabId, url, context, { force });
      sendResponse({ ok: true });
      return true;
    }
  }

  if (msg?.type === 'INSTALL_POPUP_MONITOR' && sender?.tab?.id) {
    const tabId = sender.tab.id;
    // Runs in the page's own MAIN world (not the content script's isolated
    // world), overriding window.open so we can detect popup-spam. Uses
    // chrome.scripting with world:'MAIN' instead of a content-script-
    // injected inline <script> tag, since Chrome's extension CSP now
    // blocks that (see content.js for the full explanation). This
    // injected function has no access to chrome.* APIs (MAIN world), so it
    // relays back through window.postMessage, which content.js listens for.
    chrome.scripting
      .executeScript({
        target: { tabId, allFrames: false },
        world: 'MAIN',
        func: () => {
          try {
            if (window.__brandshieldPopupMonitorInstalled) return;
            window.__brandshieldPopupMonitorInstalled = true;
            let count = 0;
            const origOpen = window.open;
            window.open = function (...args) {
              count += 1;
              window.postMessage({ __brandshield: true, type: 'POPUP', count }, '*');
              return origOpen.apply(this, args);
            };
          } catch {
            // ignore
          }
        }
      })
      .catch(() => {
        // Fails on restricted pages (chrome://, the Chrome Web Store,
        // etc.) — nothing to monitor there anyway.
      });
    sendResponse({ ok: true });
    return true;
  }

  if (msg?.type === 'GO_BACK' && sender?.tab?.id) {
    const tabId = sender.tab.id;
    chrome.tabs.goBack(tabId, () => {
      const err = chrome.runtime.lastError;
      if (err) {
        chrome.tabs.remove(tabId, () => {
          void chrome.runtime.lastError;
        });
      }
    });
    sendResponse({ ok: true });
    return true;
  }

  // Sent by the extension-controlled warning page's "Proceed anyway" button.
  if (msg?.type === 'ALLOW_AND_CONTINUE' && typeof msg.url === 'string' && sender?.tab?.id) {
    const tabId = sender.tab.id;
    allowHost(tabId, msg.url);
    tabCache.delete(tabId); // force a fresh evaluation on the real navigation
    chrome.tabs.update(tabId, { url: msg.url }).catch(() => {});
    sendResponse({ ok: true });
    return true;
  }

  // Used by search results: evaluate a URL without tab messaging.
  if (msg?.type === 'EVALUATE_URL' && typeof msg.url === 'string') {
    (async () => {
      try {
        const data = await callEvaluateApi(msg.url, msg.context || {});
        sendResponse({ ok: true, data });
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || 'evaluate failed' });
      }
    })();
    return true;
  }

  if (msg?.type === 'IS_ALLOWED' && typeof msg.url === 'string' && sender?.tab?.id) {
    sendResponse({ ok: true, allowed: isAllowed(sender.tab.id, msg.url) });
    return true;
  }

  if (msg?.type === 'BACKGROUND_ACTIVITY' && sender?.tab?.id) {
    const what = String(msg.activity || 'activity');
    const count = Number(msg.count || 0);
    const url = sender?.tab?.url || '';
    notify('BrandShield', `Suspicious background activity (${what}${count ? ` x${count}` : ''}) • ${url}`);
    sendResponse({ ok: true });
    return true;
  }

  return false;
});

chrome.commands.onCommand.addListener((command) => {
  if (command === 'brandshield_safe_back') {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tab = tabs[0];
      if (!tab || typeof tab.id !== 'number') return;
      const tabId = tab.id;
      chrome.tabs.goBack(tabId, () => {
        const err = chrome.runtime.lastError;
        if (err) {
          chrome.tabs.remove(tabId, () => {
            void chrome.runtime.lastError;
          });
        }
      });
    });
  }
});
