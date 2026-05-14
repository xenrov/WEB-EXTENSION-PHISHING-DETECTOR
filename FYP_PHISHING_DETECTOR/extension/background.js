// background.js — Service Worker for Auto-Scan
const API_URL     = 'http://localhost:5000/scan';
const STORAGE_KEY = 'autoScanEnabled';

// ── Listen for tab navigation (URL changes) ────────────────────────
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  // Only act when the page has fully loaded and has a real URL
  if (changeInfo.status !== 'complete') return;
  if (!tab.url) return;
  if (
    tab.url.startsWith('chrome://') ||
    tab.url.startsWith('chrome-extension://') ||
    tab.url.startsWith('edge://') ||
    tab.url.startsWith('about:')
  ) return;

  // Check if auto-scan is enabled
  const storage = await chrome.storage.local.get(STORAGE_KEY);
  if (!storage[STORAGE_KEY]) return;

  console.log(`[AutoScan] Scanning: ${tab.url}`);

  // Small delay so content.js listener is fully registered before we send
  await new Promise(r => setTimeout(r, 500));

  try {
    const resp = await fetch(API_URL, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ url: tab.url })
    });
    const result = await resp.json();

    // ── Update extension badge ─────────────────────────────────────
    if (result.is_phishing) {
      chrome.action.setBadgeText({ text: '!', tabId });
      chrome.action.setBadgeBackgroundColor({ color: '#ef4444', tabId });
    } else if (result.is_suspicious) {
      chrome.action.setBadgeText({ text: '?', tabId });
      chrome.action.setBadgeBackgroundColor({ color: '#f59e0b', tabId });
    } else {
      chrome.action.setBadgeText({ text: '✓', tabId });
      chrome.action.setBadgeBackgroundColor({ color: '#10b981', tabId });
    }

    // ── Send result to content.js (already injected by manifest) ──
    // content.js is auto-injected via manifest content_scripts — no executeScript needed
    try {
      await chrome.tabs.sendMessage(tabId, { type: 'SCAN_RESULT', data: result });
    } catch (e) {
      console.warn('[AutoScan] Could not reach content script:', e.message);
    }

    // ── Also push to popup if it happens to be open ────────────────
    try {
      chrome.runtime.sendMessage({ type: 'SCAN_RESULT', data: result });
    } catch (_) { /* popup is closed — fine */ }

  } catch (err) {
    console.error('[AutoScan] Backend unreachable:', err);
    chrome.action.setBadgeText({ text: '—', tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#64748b', tabId });
  }
});

// ── Clear badge when auto-scan is turned off ───────────────────────
chrome.storage.onChanged.addListener((changes) => {
  if (changes[STORAGE_KEY]?.newValue === false) {
    chrome.tabs.query({}, (tabs) => {
      tabs.forEach(t => chrome.action.setBadgeText({ text: '', tabId: t.id }));
    });
  }
});
