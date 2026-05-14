// content.js — Injected into every page when Auto-Scan is ON
// Receives scan results from background.js and shows a floating banner.

(function () {
  const BANNER_ID = 'antiphish-banner';

  // Remove any existing banner before showing a new one
  function removeBanner() {
    const old = document.getElementById(BANNER_ID);
    if (old) old.remove();
  }

  function showBanner(result) {
    removeBanner();

    // ── Decide look based on result ──────────────────────────────
    let bg, border, icon, title, subtitle, autoDismiss;

    if (result.is_phishing) {
      bg          = 'linear-gradient(135deg,#7f1d1d,#991b1b)';
      border      = '#ef4444';
      icon        = '⚠️';
      title       = 'PHISHING DETECTED';
      subtitle    = `Risk Score: ${result.risk_score}% — Do NOT enter any information!`;
      autoDismiss = 0; // stays until manually closed
    } else if (result.is_suspicious) {
      bg          = 'linear-gradient(135deg,#78350f,#92400e)';
      border      = '#f59e0b';
      icon        = '🟡';
      title       = 'Suspicious Site';
      subtitle    = `Risk Score: ${result.risk_score}% — Proceed with caution.`;
      autoDismiss = 6000;
    } else {
      bg          = 'linear-gradient(135deg,#064e3b,#065f46)';
      border      = '#10b981';
      icon        = '✅';
      title       = result.confidence ? 'Trusted Site' : 'Safe';
      subtitle    = result.confidence
        ? result.confidence
        : `Risk Score: ${result.risk_score}%`;
      autoDismiss = 3000;
    }

    // ── Build banner DOM ─────────────────────────────────────────
    const banner = document.createElement('div');
    banner.id = BANNER_ID;
    banner.innerHTML = `
      <div style="display:flex;align-items:center;gap:12px;flex:1;min-width:0;">
        <span style="font-size:22px;flex-shrink:0;">${icon}</span>
        <div style="min-width:0;">
          <div style="font-size:13px;font-weight:700;letter-spacing:0.4px;color:#fff;">
            🛡️ ANTI-PHISH &nbsp;·&nbsp; ${title}
          </div>
          <div style="font-size:11.5px;color:rgba(255,255,255,0.75);margin-top:2px;
                      white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">
            ${subtitle}
          </div>
        </div>
      </div>
      <button id="antiphish-close"
        style="background:rgba(255,255,255,0.15);border:none;color:#fff;
               border-radius:6px;padding:4px 10px;font-size:12px;font-weight:600;
               cursor:pointer;flex-shrink:0;font-family:inherit;transition:background 0.2s;">
        ✕
      </button>
    `;

    Object.assign(banner.style, {
      position:        'fixed',
      top:             '0',
      left:            '0',
      right:           '0',
      zIndex:          '2147483647',
      display:         'flex',
      alignItems:      'center',
      justifyContent:  'space-between',
      gap:             '12px',
      padding:         '11px 18px',
      background:      bg,
      borderBottom:    `2px solid ${border}`,
      fontFamily:      "'Inter','Segoe UI',sans-serif",
      boxShadow:       `0 4px 24px rgba(0,0,0,0.5), 0 0 0 1px ${border}33`,
      transform:       'translateY(-100%)',
      transition:      'transform 0.35s cubic-bezier(0.4,0,0.2,1)',
    });

    document.body.prepend(banner);

    // Slide in
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        banner.style.transform = 'translateY(0)';
      });
    });

    // Close button
    document.getElementById('antiphish-close').addEventListener('click', () => {
      slideOut(banner);
    });

    // Auto-dismiss
    if (autoDismiss > 0) {
      setTimeout(() => slideOut(banner), autoDismiss);
    }
  }

  function slideOut(banner) {
    banner.style.transform = 'translateY(-100%)';
    setTimeout(() => banner.remove(), 380);
  }

  // ── Listen for messages from background.js ───────────────────────
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.type === 'SCAN_RESULT') {
      showBanner(msg.data);
    }
  });
})();
