function removeIfExists(id) {
  const el = document.getElementById(id);
  if (el) el.remove();
}

let lastResult = null;
let settings = { notifyThreshold: 70, pauseThreshold: 80, formWarnThreshold: 60 };
let warnedOnFocus = false;
let dismissedForThisLoad = false; // avoid re-nagging after the user already dismissed once
let bypassNextSubmit = false; // set right before programmatically resubmitting a form

function scoreToPercentLocal(score) {
  // Kept in sync with MAX_SCORE in backend/src/services/riskEngine.js.
  // This is only a fallback for the (rare) case where the backend response
  // doesn't include a precomputed risk_percent/safety_percent.
  const MAX_SCORE = 70;
  const pct = Math.round((Math.max(0, score) / MAX_SCORE) * 100);
  return Math.max(0, Math.min(100, pct));
}

async function loadSettings() {
  try {
    const s = await chrome.storage.sync.get({
      notifyThreshold: 70,
      pauseThreshold: 80,
      formWarnThreshold: 60
    });
    settings = {
      notifyThreshold: Number(s.notifyThreshold),
      pauseThreshold: Number(s.pauseThreshold),
      formWarnThreshold: Number(s.formWarnThreshold)
    };
  } catch {
    // ignore
  }
}

function createFloatingMeter(status, score) {
  removeIfExists('brandshield-meter');

  const badge = document.createElement('div');
  badge.id = 'brandshield-meter';
  badge.style.position = 'fixed';
  badge.style.bottom = '16px';
  badge.style.right = '16px';
  badge.style.padding = '6px 12px';
  badge.style.borderRadius = '999px';
  badge.style.fontSize = '12px';
  badge.style.fontFamily = 'system-ui, sans-serif';
  badge.style.boxShadow = '0 4px 12px rgba(0,0,0,0.2)';
  badge.style.zIndex = 2147483647;
  badge.style.display = 'flex';
  badge.style.alignItems = 'center';
  badge.style.gap = '6px';
  badge.style.backgroundColor = '#f9fafb';

  // score here represents SAFETY % (0–100)
  const color =
    status === 'offline'
      ? '#64748b'
      : typeof score === 'number' && score >= 80
        ? '#10b981'
        : typeof score === 'number' && score >= 40
          ? '#f59e0b'
          : '#ef4444';

  const dot = document.createElement('span');
  dot.style.width = '8px';
  dot.style.height = '8px';
  dot.style.borderRadius = '50%';
  dot.style.backgroundColor = color;

  const text = document.createElement('span');
  let label;
  if (status === 'offline') {
    label = 'OFFLINE';
  } else if (typeof score === 'number') {
    const level = score >= 80 ? 'SAFE' : score >= 40 ? 'RISK' : 'DANGER';
    label = `${level} (${score}% safety)`;
  } else {
    label = 'CHECKING';
  }
  text.textContent = `BrandShield: ${label}`;
  text.style.color = '#111827';

  badge.appendChild(dot);
  badge.appendChild(text);
  document.body.appendChild(badge);
}

// NOTE ON SECURITY MODEL: this overlay is a DOM element on the page the
// user is visiting, so a malicious page's own script can dismiss it
// (`document.getElementById('brandshield-overlay')?.remove()`) — it's a
// fast, convenient local warning, not a real security boundary. Confirmed
// "dangerous" verdicts get a hard redirect to the extension-controlled
// warning.html page instead (see background.js's maybeHardWarn), which
// lives outside the visited page's DOM/JS entirely. This overlay remains
// for the softer "pause at my configured threshold" / form-focus cases.
function createOverlay({ score, status, redirected, transitionType, reasons, onConfirm, onCancel, confirmLabel, cancelLabel }) {
  removeIfExists('brandshield-overlay');

  const overlay = document.createElement('div');
  overlay.id = 'brandshield-overlay';
  overlay.style.position = 'fixed';
  overlay.style.top = 0;
  overlay.style.left = 0;
  overlay.style.width = '100%';
  overlay.style.height = '100%';
  overlay.style.backgroundColor = 'rgba(0,0,0,0.5)';
  overlay.style.backdropFilter = 'blur(4px)';
  overlay.style.display = 'flex';
  overlay.style.alignItems = 'center';
  overlay.style.justifyContent = 'center';
  overlay.style.zIndex = 2147483647;
  overlay.style.fontFamily = 'system-ui, sans-serif';

  const box = document.createElement('div');
  box.style.background = '#111827';
  box.style.color = '#f9fafb';
  box.style.padding = '18px 20px';
  box.style.borderRadius = '16px';
  box.style.maxWidth = '440px';
  box.style.width = 'calc(100% - 28px)';
  box.style.boxShadow = '0 18px 50px rgba(0,0,0,0.6)';
  box.style.transform = 'translateY(12px)';
  box.style.opacity = '0';
  box.style.transition = 'opacity 160ms ease-out, transform 200ms ease-out';

  const title = document.createElement('div');
  title.textContent = 'BrandShield Protection';
  title.style.fontSize = '18px';
  title.style.fontWeight = '700';
  title.style.marginBottom = '8px';

  const subtitle = document.createElement('div');
  const safety = typeof score === 'number' ? score : 0;
  let line;
  if (safety >= 80) {
    line = `This website looks safe (${safety}% safety).`;
  } else if (safety >= 40) {
    line = `Some risk signals found (${safety}% safety).`;
  } else {
    line = `High risk detected (${safety}% safety).`;
  }
  if (redirected) {
    line += ' Opened via redirect.';
  }
  subtitle.textContent = line;
  subtitle.style.color = '#d1d5db';
  subtitle.style.fontSize = '13px';
  subtitle.style.marginBottom = '10px';

  const q = document.createElement('div');
  let question;
  if (redirected) {
    question = 'This page was opened through a redirect. Do you want to continue?';
  } else if (transitionType === 'typed') {
    question = 'You typed this website address. Do you recognise and trust it?';
  } else {
    question = 'Do you want to open and continue on this website?';
  }
  q.textContent = question;
  q.style.fontSize = '13px';
  q.style.marginBottom = '10px';

  const box_children = [title, subtitle, q];

  if (Array.isArray(reasons) && reasons.length) {
    const list = document.createElement('ul');
    list.style.margin = '0 0 12px';
    list.style.paddingLeft = '18px';
    list.style.fontSize = '12px';
    list.style.color = '#9ca3af';
    for (const r of reasons.slice(0, 4)) {
      const li = document.createElement('li');
      li.textContent = r;
      list.appendChild(li);
    }
    box_children.push(list);
  }

  const row = document.createElement('div');
  row.style.display = 'flex';
  row.style.gap = '8px';
  row.style.flexWrap = 'wrap';

  const primary = document.createElement('button');
  const secondary = document.createElement('button');

  function styleBtn(btn, kind) {
    btn.style.flex = '1';
    btn.style.minWidth = '140px';
    btn.style.padding = '8px 10px';
    btn.style.borderRadius = '10px';
    btn.style.border = '1px solid #374151';
    btn.style.cursor = 'pointer';
    btn.style.color = '#e5e7eb';
    if (kind === 'primary') {
      btn.style.background = '#0b3b2e';
    } else {
      btn.style.background = '#1f2937';
    }
  }

  if (confirmLabel) {
    primary.textContent = confirmLabel;
  } else if (redirected) {
    primary.textContent = 'Continue to site';
  } else if (transitionType === 'typed') {
    primary.textContent = 'Yes, continue';
  } else {
    primary.textContent = 'Open website';
  }

  if (cancelLabel) {
    secondary.textContent = cancelLabel;
  } else if (redirected) {
    secondary.textContent = 'Go back';
  } else if (transitionType === 'typed') {
    secondary.textContent = 'No, go back';
  } else {
    secondary.textContent = 'Stay here';
  }

  styleBtn(primary, 'primary');
  styleBtn(secondary, 'secondary');

  primary.onclick = () => {
    overlay.remove();
    dismissedForThisLoad = true;
    if (typeof onConfirm === 'function') onConfirm();
  };

  secondary.onclick = () => {
    overlay.remove();
    if (typeof onCancel === 'function') {
      onCancel();
    } else {
      // Default cancel behavior for the general page-load warning: leave
      // this (already-loaded) page.
      chrome.runtime.sendMessage({ type: 'GO_BACK' });
    }
  };

  row.appendChild(primary);
  row.appendChild(secondary);

  for (const child of box_children) box.appendChild(child);
  box.appendChild(row);
  overlay.appendChild(box);
  document.body.appendChild(overlay);

  // play enter animation
  requestAnimationFrame(() => {
    box.style.opacity = '1';
    box.style.transform = 'translateY(0)';
  });
}

chrome.runtime.onMessage.addListener((message) => {
  if (message?.type !== 'RISK_RESULT') return;
  const { status, risk_score, risk_percent, safety_percent, context, reasons, userAllowed } = message.payload || {};
  if (!status) return;

  const riskPct =
    typeof risk_percent === 'number'
      ? risk_percent
      : typeof risk_score === 'number'
        ? scoreToPercentLocal(risk_score)
        : 0;
  const safetyPct = typeof safety_percent === 'number' ? safety_percent : Math.max(0, 100 - riskPct);

  lastResult = { status, safetyPct, riskPct, context: context || {}, reasons: reasons || [] };
  createFloatingMeter(status, safetyPct);

  // The user already clicked "proceed anyway" on the extension-controlled
  // warning page for this host — don't immediately re-nag them on the page
  // they just chose to visit.
  if (userAllowed) return;
  if (dismissedForThisLoad) return;

  const redirected = !!(context && context.redirected);
  // Honors the user's threshold from the popup (settings.pauseThreshold)
  // instead of a hardcoded 80 the overlay previously always used, no matter
  // what the user configured there. Any non-perfect-safety redirect still
  // gets a soft "continue?" prompt, since a redirect is itself a signal.
  // Note: confirmed "dangerous" verdicts are also hard-redirected to
  // warning.html by background.js — this overlay may appear briefly before
  // that redirect completes, or instead of it for "suspicious" verdicts.
  const pauseAt = settings.pauseThreshold;
  const shouldPause = safetyPct < pauseAt || (redirected && safetyPct < 100) || status === 'dangerous';

  if (shouldPause) {
    createOverlay({
      score: safetyPct,
      status,
      redirected,
      transitionType: context?.transitionType,
      reasons: lastResult.reasons
    });
  }
});

// Credential-entry protection: if user submits a password form, pause if risk is not safe.
document.addEventListener(
  'submit',
  (e) => {
    try {
      if (bypassNextSubmit) {
        // This is our own programmatic resubmit after the user confirmed
        // "continue" on the warning overlay — let it through untouched.
        bypassNextSubmit = false;
        return;
      }

      const form = e.target;
      if (!(form instanceof HTMLFormElement)) return;

      const hasPassword = !!form.querySelector('input[type="password"]');
      if (!hasPassword) return;

      // If we don't have a result yet, ask background to evaluate now.
      if (!lastResult) {
        e.preventDefault();
        chrome.runtime.sendMessage({ type: 'EVALUATE_ACTIVE_TAB', source: 'password_form_submit' });
        createFloatingMeter('checking', null);
        return;
      }

      // While filling sensitive data: honor the user's form-warn threshold.
      if (lastResult.safetyPct < settings.formWarnThreshold) {
        e.preventDefault();
        const submitter = e.submitter || null;
        createOverlay({
          score: lastResult.safetyPct,
          status: lastResult.status,
          redirected: !!lastResult?.context?.redirected,
          transitionType: lastResult?.context?.transitionType,
          reasons: lastResult.reasons,
          confirmLabel: 'Submit anyway',
          cancelLabel: 'Cancel',
          onConfirm: () => {
            // Resubmit programmatically instead of leaving the user to
            // click Login/Submit a second time themselves. requestSubmit()
            // preserves which button was clicked (name/value pairs some
            // servers depend on) where the original click() would not.
            bypassNextSubmit = true;
            try {
              if (typeof form.requestSubmit === 'function') {
                form.requestSubmit(submitter || undefined);
              } else {
                form.submit();
              }
            } catch {
              bypassNextSubmit = false;
            }
          },
          onCancel: () => {
            // Just stay on the page — don't navigate away, the user is
            // mid-way through filling out a form.
          }
        });
      }
    } catch {
      // ignore
    }
  },
  true
);

// Warn while user is filling data (focus on inputs), based on threshold.
document.addEventListener(
  'focusin',
  (e) => {
    try {
      if (warnedOnFocus) return;
      const el = e.target;
      const isField =
        el instanceof HTMLInputElement ||
        el instanceof HTMLTextAreaElement ||
        el instanceof HTMLSelectElement;
      if (!isField) return;

      if (lastResult && lastResult.safetyPct < settings.formWarnThreshold) {
        warnedOnFocus = true;
        createOverlay({
          score: lastResult.safetyPct,
          status: lastResult.status,
          redirected: !!lastResult?.context?.redirected,
          transitionType: lastResult?.context?.transitionType,
          reasons: lastResult.reasons,
          onCancel: () => {
            // Just stay on the page.
          }
        });
      }
    } catch {
      // ignore
    }
  },
  true
);

// Search results protection: on Google/Bing search pages, check link before opening.
function isSearchPage() {
  const h = location.hostname;
  const p = location.pathname;
  return ((h.includes('google.') && p === '/search') || (h === 'www.bing.com' && p === '/search'));
}

if (isSearchPage()) {
  document.addEventListener(
    'click',
    (e) => {
      const a = e.target?.closest?.('a');
      if (!a) return;
      const href = a.getAttribute('href') || '';
      if (!href.startsWith('http')) return;

      e.preventDefault();

      // If the user already chose to proceed to this host recently (10-min
      // allow window, tracked in background.js), skip straight through
      // instead of warning again.
      chrome.runtime.sendMessage({ type: 'IS_ALLOWED', url: href }, (allowedResp) => {
        void chrome.runtime.lastError;
        if (allowedResp?.allowed) {
          window.location.href = href;
          return;
        }
        checkAndMaybeNavigate(href);
      });
    },
    true
  );
}

function checkAndMaybeNavigate(href) {
  createFloatingMeter('checking', null);

  chrome.runtime.sendMessage(
    { type: 'EVALUATE_URL', url: href, context: { redirected: false, source: 'search_click' } },
    (resp) => {
      void chrome.runtime.lastError;
      const data = resp?.data;
      const risk = typeof data?.riskPercent === 'number' ? data.riskPercent : 0;
      const safety =
        typeof data?.safetyPercent === 'number' ? data.safetyPercent : Math.max(0, 100 - risk);
      const status = data?.status || 'offline';

      if (status !== 'safe' && safety < settings.pauseThreshold) {
        createOverlay({
          score: safety,
          status,
          redirected: false,
          transitionType: 'link',
          reasons: data?.reasons || [],
          confirmLabel: 'Continue to site',
          cancelLabel: 'Stay on search results',
          onConfirm: () => {
            // Actually navigate now (this was the missing half of the
            // original implementation — clicking "continue" previously did
            // nothing at all, since e.preventDefault() had already blocked
            // the click and nothing re-triggered the navigation).
            chrome.runtime.sendMessage({ type: 'ALLOW_AND_CONTINUE', url: href });
          },
          onCancel: () => {
            // Just remove the overlay; the click was already prevented, so
            // staying on the search results page is already the current
            // state — no GO_BACK needed (that would navigate the search
            // page itself backward, which is wrong here).
          }
        });
        return;
      }

      // Looks fine — navigate directly.
      window.location.href = href;
    }
  );
}

// When content script loads, ask background to evaluate (avoids "no receiver" timing issues).
try {
  loadSettings();
  chrome.runtime.sendMessage({
    type: 'EVALUATE_ACTIVE_TAB',
    source: 'content_loaded',
    context: {
      referrer: document.referrer || '',
      externalLikely: !document.referrer
    }
  });
} catch {
  // ignore
}

// Detect popup/new-tab spam (often ad-traps). We don't block, we just flag and can pause.
//
// This used to inject an inline <script> tag with textContent to override
// window.open in the page's main world. Recent Chrome versions enforce the
// EXTENSION's own CSP (script-src 'self' 'wasm-unsafe-eval'...) against
// content-script-injected inline scripts, so that injection has been
// silently blocked on every page — this feature never actually ran. Fixed
// by using the supported MV3 mechanism instead: ask the background service
// worker to run the override via chrome.scripting.executeScript with
// world: 'MAIN', which isn't subject to that inline-script CSP restriction.
// The MAIN-world code still can't call extension APIs directly, so it
// keeps relaying through window.postMessage exactly as before; only the
// injection mechanism changed.
(() => {
  chrome.runtime.sendMessage({ type: 'INSTALL_POPUP_MONITOR' }, () => {
    void chrome.runtime.lastError;
  });

  let popupCount = 0;
  window.addEventListener('message', (ev) => {
    const d = ev?.data;
    if (!d || d.__brandshield !== true) return;
    if (d.type === 'POPUP') {
      popupCount = Number(d.count || 0);
      if (popupCount >= 2) {
        chrome.runtime.sendMessage({ type: 'BACKGROUND_ACTIVITY', activity: 'popups', count: popupCount });
        // re-evaluate with popupSpam context to increase risk
        chrome.runtime.sendMessage({
          type: 'EVALUATE_ACTIVE_TAB',
          source: 'popup_spam',
          context: { popupSpam: true }
        });
      }
    }
  });
})();
