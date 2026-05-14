// ── CONSTANTS ─────────────────────────────────────────────────────
const API_URL      = 'http://localhost:5000/scan';
const STORAGE_KEY  = 'autoScanEnabled';

// ── DOM REFS ──────────────────────────────────────────────────────
const urlDisplay  = document.getElementById('url-display');
const autoToggle  = document.getElementById('auto-toggle');
const modeBadge   = document.getElementById('mode-badge');
const autoBadge   = document.getElementById('auto-badge');
const scanBtn     = document.getElementById('scan-btn');
const statusText  = document.getElementById('status-text');
const resultCard  = document.getElementById('result-card');
const resultIcon  = document.getElementById('result-icon');
const resultTitle = document.getElementById('result-title');
const riskBadge   = document.getElementById('risk-badge');
const meterFill   = document.getElementById('meter-fill');
const modelLabel  = document.getElementById('model-label');

// ── HELPERS ───────────────────────────────────────────────────────
function setStatus(msg, cls = '') {
  statusText.textContent = msg;
  statusText.className   = cls;
}

function showResult(data) {
  resultCard.style.display = 'block';

  if (data.scanning) {
    resultCard.className = 'info';
    resultIcon.textContent  = '🔍';
    resultTitle.textContent = 'Scanning…';
    riskBadge.textContent   = '—';
    meterFill.style.width   = '0%';
    return;
  }

  const score = data.risk_score ?? 0;

  if (data.is_phishing) {
    resultCard.className    = 'danger';
    resultIcon.textContent  = '⚠️';
    resultTitle.textContent = 'PHISHING DETECTED!';
  } else if (data.is_suspicious) {
    resultCard.className    = 'warning';
    resultIcon.textContent  = '🟡';
    resultTitle.textContent = 'Suspicious Site';
  } else {
    resultCard.className    = 'safe';
    resultIcon.textContent  = '✅';
    // Show whitelisted label when risk_score === 0 and confidence tag exists
    resultTitle.textContent = (data.confidence && score === 0)
      ? 'Trusted / Whitelisted'
      : 'Safe';
  }

  riskBadge.textContent  = `Risk: ${score}%`;
  // Show which model was used
  if (data.model_used) {
    modelLabel.textContent = `Model: ${data.model_used}`;
  } else if (data.confidence) {
    modelLabel.textContent = 'Whitelisted — ML skipped';
  } else {
    modelLabel.textContent = '';
  }
  // Animate meter after a tiny delay so transition fires
  setTimeout(() => { meterFill.style.width = `${score}%`; }, 30);
}

function hideResult() {
  resultCard.style.display = 'none';
  meterFill.style.width    = '0%';
}

// ── SCAN FUNCTION ─────────────────────────────────────────────────
async function scanUrl(url) {
  setStatus('🔍 Scanning…', 'scanning');
  showResult({ scanning: true });
  scanBtn.disabled = true;

  try {
    const controller = new AbortController();
    const timeoutId  = setTimeout(() => controller.abort(), 10000); // 10s timeout

    const resp = await fetch(API_URL, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ url }),
      signal:  controller.signal
    });
    clearTimeout(timeoutId);
    const result = await resp.json();

    if (result.error) {
      setStatus(`❌ Error: ${result.error}`);
      hideResult();
    } else {
      setStatus('');
      showResult(result);
    }
  } catch (err) {
    setStatus('❌ Cannot reach backend — is app.py running?');
    hideResult();
    console.error('Scan error:', err);
  } finally {
    scanBtn.disabled = false;
  }
}

// ── AUTO-SCAN TOGGLE ──────────────────────────────────────────────
function applyAutoMode(enabled) {
  if (enabled) {
    modeBadge.textContent  = 'ON';
    modeBadge.className    = 'mode-badge auto';
    autoBadge.classList.add('visible');
    scanBtn.classList.add('hidden');
    setStatus('');
  } else {
    modeBadge.textContent  = 'OFF';
    modeBadge.className    = 'mode-badge manual';
    autoBadge.classList.remove('visible');
    scanBtn.classList.remove('hidden');
    setStatus('');
    hideResult();
  }
  // Persist to chrome.storage so background.js can read it
  chrome.storage.local.set({ [STORAGE_KEY]: enabled });
}

autoToggle.addEventListener('change', () => {
  const enabled = autoToggle.checked;
  applyAutoMode(enabled);

  if (enabled) {
    // Immediately scan current tab when auto mode is switched ON
    chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
      if (tab?.url) scanUrl(tab.url);
    });
  }
});

// ── MANUAL SCAN BUTTON ────────────────────────────────────────────
scanBtn.addEventListener('click', () => {
  chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
    if (tab?.url) scanUrl(tab.url);
  });
});

// ── INIT: restore state & display URL ─────────────────────────────
chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
  if (!tab) return;

  // Clear any stale status/result from previous popup session
  setStatus('');
  hideResult();

  // Show URL (truncated nicely)
  const url = tab.url ?? '';
  urlDisplay.textContent = url || 'Unknown page';

  // Quick health-check ping so user knows backend status before clicking
  fetch('http://localhost:5000/health', { method: 'GET' })
    .then(r => r.json())
    .then(data => {
      if (!data || data.status !== 'ok') {
        setStatus('⚠️ Backend not ready');
      }
      // else: backend is fine, stay silent
    })
    .catch(() => {
      setStatus('❌ Cannot reach backend — is app.py running?');
    });

  // Restore toggle state
  chrome.storage.local.get([STORAGE_KEY], (res) => {
    const autoEnabled = !!res[STORAGE_KEY];
    autoToggle.checked = autoEnabled;
    applyAutoMode(autoEnabled);

    if (autoEnabled) {
      // Auto-mode ON → scan immediately on popup open
      scanUrl(url);
    }
  });
});

// ── LISTEN FOR AUTO-SCAN RESULTS pushed by background.js ──────────
chrome.runtime.onMessage.addListener((msg) => {
  if (msg.type === 'SCAN_RESULT') {
    setStatus('');
    showResult(msg.data);
  }
});
