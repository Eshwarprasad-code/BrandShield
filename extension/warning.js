const params = new URLSearchParams(location.search);
const targetUrl = params.get('url') || '';
const safety = params.get('safety');
let reasons = [];
try {
  reasons = JSON.parse(params.get('reasons') || '[]');
} catch {
  reasons = [];
}

document.getElementById('url').textContent = targetUrl;

const safetyLine = document.getElementById('safetyLine');
safetyLine.textContent =
  safety !== null && safety !== '' ? `Safety score: ${safety}%` : 'Safety score unavailable';

const reasonsEl = document.getElementById('reasons');
if (reasons.length) {
  for (const r of reasons) {
    const li = document.createElement('li');
    li.textContent = r;
    reasonsEl.appendChild(li);
  }
} else {
  reasonsEl.style.display = 'none';
}

document.getElementById('safeBtn').addEventListener('click', () => {
  // Prefer going back in history (to wherever the user came from); if
  // there's nowhere to go, fall back to a safe default page.
  if (history.length > 1) {
    history.back();
  } else {
    location.href = 'https://www.google.com';
  }
});

document.getElementById('proceedBtn').addEventListener('click', () => {
  if (!targetUrl) return;
  chrome.runtime.sendMessage({ type: 'ALLOW_AND_CONTINUE', url: targetUrl });
});
