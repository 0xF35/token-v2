/**
 * Closed-Shadow-DOM inline password-field button + password type picker.
 * Automatically attaches to visible password inputs on load / SPA updates and follows focus.
 * Lets users pick 20-char Password, Alphanumeric, 4-Digit PIN, or 6-Digit PIN directly on the page.
 * Pure DOM node APIs inside closed Shadow DOM; stores zero secrets.
 */
(() => {
  if (window.__tokenV2InlineLoaded) return;
  window.__tokenV2InlineLoaded = true;

  let activeInput = null;
  let hostEl = null;
  let btnEl = null;
  let menuEl = null;
  let menuOpen = false;
  let scanScheduled = false;
  let resizeObs = null;

  function isVisibleField(el) {
    if (!(el instanceof HTMLInputElement)) return false;
    if (!el.isConnected || el.disabled || el.readOnly) return false;
    if (typeof el.checkVisibility === 'function') {
      if (!el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) {
        return false;
      }
    }
    for (let cur = el; cur && cur.nodeType === 1; cur = cur.parentElement) {
      if (cur.hasAttribute('hidden')) return false;
      const cs = getComputedStyle(cur);
      if (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse' || parseFloat(cs.opacity || '1') <= 0.05) {
        return false;
      }
    }
    const r = el.getBoundingClientRect();
    return (
      r.width >= 40 &&
      r.height >= 18 &&
      r.right > 0 &&
      r.bottom > 0 &&
      r.left < window.innerWidth &&
      r.top < window.innerHeight
    );
  }

  function isTargetField(el) {
    if (!isVisibleField(el)) return false;
    if (el.type === 'password') return true;
    return el.autocomplete === 'one-time-code' || (el.maxLength === 1 && (el.inputMode === 'numeric' || el.type === 'tel'));
  }

  function createSvgMark() {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 32 32');
    svg.setAttribute('width', '22');
    svg.setAttribute('height', '22');
    svg.setAttribute('aria-hidden', 'true');
    const tk = document.createElementNS(ns, 'path');
    tk.setAttribute('fill', '#ECEAE4');
    tk.setAttribute('d', 'M4 12 H17 V15 L23 12 H28 L22 16 H17 V20 H14 V15 H12 V20 H9 V15 H4 Z');
    const accent = document.createElementNS(ns, 'path');
    accent.setAttribute('fill', '#C8A96E');
    accent.setAttribute('d', 'M18 16.5 H22.5 L28 20 H23 Z');
    svg.appendChild(tk);
    svg.appendChild(accent);
    return svg;
  }

  function closeMenu() {
    menuOpen = false;
    if (menuEl) {
      menuEl.classList.add('hidden');
      menuEl.textContent = '';
    }
  }

  function ensureOverlay() {
    if (hostEl) return;
    hostEl = document.createElement('div');
    hostEl.setAttribute('data-token-v2-overlay', 'true');
    const shadow = hostEl.attachShadow({ mode: 'closed' });

    const style = document.createElement('style');
    style.textContent = `
      :host { all: initial; position: fixed; z-index: 2147483647; pointer-events: none; font-family: system-ui, -apple-system, sans-serif; }
      .wrap { position: relative; pointer-events: none; }
      .trigger {
        pointer-events: auto;
        display: flex;
        align-items: center;
        justify-content: center;
        width: 26px;
        height: 26px;
        border-radius: 4px;
        border: 1px solid #272B34;
        background: #0A0B0D;
        color: #ECEAE4;
        cursor: pointer;
        box-shadow: none;
        padding: 0;
        transition: border-color 0.15s ease, background-color 0.15s ease;
      }
      .trigger:hover { border-color: #C8A96E; background: #111318; }
      .menu {
        pointer-events: auto;
        position: absolute;
        right: 0;
        top: 32px;
        width: 224px;
        background: #111318;
        color: #ECEAE4;
        border: 1px solid #272B34;
        border-radius: 6px;
        padding: 8px;
        box-shadow: 0 16px 38px rgba(0, 0, 0, 0.78);
        display: flex;
        flex-direction: column;
        gap: 4px;
      }
      .menu.hidden { display: none; }
      .head {
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding: 4px 8px 6px;
        border-bottom: 1px solid #1E2229;
        font-size: 11px;
        color: #888E99;
      }
      .head strong { color: #C8A96E; font-family: ui-monospace, Menlo, monospace; font-size: 11px; }
      .opt {
        display: flex;
        justify-content: space-between;
        align-items: center;
        width: 100%;
        text-align: left;
        background: #07080A;
        color: #ECEAE4;
        border: 1px solid #1E2229;
        border-radius: 4px;
        padding: 8px 10px;
        font-size: 12.5px;
        font-weight: 500;
        cursor: pointer;
      }
      .opt span { font-size: 11px; color: #888E99; }
      .opt:hover { border-color: #C8A96E; background: #151820; }
      .opt.primary { background: #C8A96E; border-color: #C8A96E; color: #0A0B0D; font-weight: 600; }
      .opt.primary span { color: rgba(10, 11, 13, 0.72); }
      .msg { padding: 8px; font-size: 12px; color: #888E99; line-height: 1.4; }
    `;

    const wrap = document.createElement('div');
    wrap.className = 'wrap';

    btnEl = document.createElement('button');
    btnEl.className = 'trigger';
    btnEl.type = 'button';
    btnEl.title = 'Get password from Token v2';
    btnEl.appendChild(createSvgMark());

    menuEl = document.createElement('div');
    menuEl.className = 'menu hidden';

    btnEl.addEventListener('mousedown', (e) => {
      e.preventDefault();
      e.stopPropagation();
    });
    btnEl.addEventListener('click', async (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (menuOpen) {
        closeMenu();
        return;
      }
      await openTypeMenu();
    });

    menuEl.addEventListener('mousedown', (e) => {
      e.preventDefault();
      e.stopPropagation();
    });

    wrap.appendChild(btnEl);
    wrap.appendChild(menuEl);
    shadow.appendChild(style);
    shadow.appendChild(wrap);
  }

  async function openTypeMenu() {
    if (!menuEl || !activeInput) return;
    const status = await chrome.runtime.sendMessage({ target: 'background', action: 'getInlineStatus' }).catch(() => null);
    menuEl.textContent = '';

    const head = document.createElement('div');
    head.className = 'head';
    const labelSpan = document.createElement('span');
    labelSpan.textContent = 'Token v2';
    const hostStrong = document.createElement('strong');
    hostStrong.textContent = status?.rootDomain || window.location.hostname.toLowerCase();
    head.appendChild(labelSpan);
    head.appendChild(hostStrong);
    menuEl.appendChild(head);

    if (!status?.unlocked) {
      const msg = document.createElement('div');
      msg.className = 'msg';
      msg.textContent = 'Vault is locked. Unlock to derive & fill your password.';
      const unlockBtn = document.createElement('button');
      unlockBtn.type = 'button';
      unlockBtn.className = 'opt primary';
      unlockBtn.textContent = 'Unlock Vault';
      unlockBtn.addEventListener('click', () => {
        closeMenu();
        chrome.runtime.sendMessage({ target: 'background', action: 'openUnlockPopup' }).catch(() => {});
      });
      menuEl.appendChild(msg);
      menuEl.appendChild(unlockBtn);
      menuEl.classList.remove('hidden');
      menuOpen = true;
      return;
    }

    const options = [
      { title: 'Password', meta: '20 chars', mode: 'full', length: 20, primary: true },
      { title: 'Alphanumeric', meta: '20 chars', mode: 'alnum', length: 20, primary: false },
      { title: '4-Digit PIN', meta: 'PIN', mode: 'pin', length: 4, primary: false },
      { title: '6-Digit PIN', meta: 'PIN', mode: 'pin', length: 6, primary: false }
    ];

    for (const item of options) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = item.primary ? 'opt primary' : 'opt';
      const titleNode = document.createTextNode(item.title);
      const metaEl = document.createElement('span');
      metaEl.textContent = item.meta;
      btn.appendChild(titleNode);
      btn.appendChild(metaEl);
      btn.addEventListener('click', async () => {
        const target = activeInput;
        closeMenu();
        if (target && target.isConnected) target.focus();
        await chrome.runtime.sendMessage({
          target: 'background',
          action: 'fillFromInlineBadge',
          payload: { mode: item.mode, length: item.length }
        }).catch(() => {});
      });
      menuEl.appendChild(btn);
    }

    menuEl.classList.remove('hidden');
    menuOpen = true;
  }

  function positionOverlay() {
    if (!activeInput || !isTargetField(activeInput)) {
      hideOverlay();
      return;
    }
    const r = activeInput.getBoundingClientRect();
    hostEl.style.left = `${Math.round(r.right - 34)}px`;
    hostEl.style.top = `${Math.round(r.top + (r.height - 26) / 2)}px`;
  }

  function showForInput(input) {
    if (!isTargetField(input)) {
      if (activeInput === input) hideOverlay();
      return;
    }
    ensureOverlay();
    if (activeInput !== input) {
      closeMenu();
      resizeObs?.disconnect();
      if (typeof ResizeObserver === 'function') {
        resizeObs = resizeObs || new ResizeObserver(() => positionOverlay());
        resizeObs.observe(input);
      }
    }
    activeInput = input;
    if (!hostEl.isConnected) document.documentElement.appendChild(hostEl);
    positionOverlay();
  }

  function hideOverlay() {
    closeMenu();
    resizeObs?.disconnect();
    activeInput = null;
    if (hostEl && hostEl.isConnected) hostEl.remove();
  }

  function scanVisiblePasswordField() {
    scanScheduled = false;
    if (document.activeElement && isTargetField(document.activeElement)) {
      showForInput(document.activeElement);
      return;
    }
    if (activeInput && isTargetField(activeInput)) {
      positionOverlay();
      return;
    }
    const pwInputs = document.querySelectorAll('input[type="password"]');
    for (const el of pwInputs) {
      if (isTargetField(el)) {
        showForInput(el);
        return;
      }
    }
    hideOverlay();
  }

  function queueScan() {
    if (scanScheduled) return;
    scanScheduled = true;
    requestAnimationFrame(scanVisiblePasswordField);
  }

  document.addEventListener(
    'focusin',
    (e) => {
      if (isTargetField(e.target)) showForInput(e.target);
    },
    true
  );

  document.addEventListener(
    'mouseover',
    (e) => {
      if (isTargetField(e.target) && !menuOpen) showForInput(e.target);
    },
    true
  );

  document.addEventListener(
    'mousedown',
    (e) => {
      if (menuOpen && e.target !== hostEl) closeMenu();
    },
    true
  );

  const obs = new MutationObserver(() => queueScan());
  if (document.documentElement) {
    obs.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['type', 'style', 'class', 'hidden', 'disabled', 'readonly', 'aria-hidden', 'open']
    });
  }

  document.addEventListener('transitionend', queueScan, { passive: true, capture: true });
  document.addEventListener('animationend', queueScan, { passive: true, capture: true });
  window.addEventListener('scroll', positionOverlay, { passive: true, capture: true });
  window.addEventListener('resize', positionOverlay, { passive: true });
  scanVisiblePasswordField();
})();
