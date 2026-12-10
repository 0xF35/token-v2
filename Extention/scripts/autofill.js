/**
 * Hardened in-page autofill routine executed via extension scripting.
 * Self-contained (zero imports) because Chrome serializes the function body.
 */
export function injectDerivedSecret({ secret, mode, expectedHost, allowInsecureHttp = false, fillConfirm = true }) {
  function normalizeHost(rawUrl) {
    try {
      return new URL(rawUrl).hostname.toLowerCase();
    } catch {
      return '';
    }
  }

  function isAllowedHost(actual, expected) {
    if (!actual || !expected) return false;
    return actual === expected || actual.endsWith(`.${expected}`);
  }

  const proto = window.location.protocol;
  const host = normalizeHost(window.location.href);
  if (!isAllowedHost(host, expectedHost)) {
    return { ok: false, code: 'ORIGIN_MISMATCH', message: 'Tab host changed before fill' };
  }
  const isLocal = host === 'localhost' || host === '127.0.0.1';
  if (proto !== 'https:' && !isLocal && !allowInsecureHttp) {
    return { ok: false, code: 'INSECURE_HTTP', message: 'Page uses unencrypted HTTP' };
  }

  function isVisible(el) {
    if (!el || !el.isConnected || el.disabled || el.readOnly) return false;
    if (typeof el.checkVisibility === 'function' && !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) {
      return false;
    }
    for (let cur = el; cur && cur.nodeType === 1; cur = cur.parentElement) {
      if (cur.hasAttribute('hidden')) return false;
      const cs = getComputedStyle(cur);
      if (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse' || parseFloat(cs.opacity || '1') <= 0.05) {
        return false;
      }
    }
    const r = el.getBoundingClientRect();
    return r.width >= 8 && r.height >= 8 && r.right > 0 && r.bottom > 0;
  }

  function collectInputs(root) {
    const out = [];
    const stack = [root];
    while (stack.length) {
      const node = stack.pop();
      if (!node) continue;
      if (node.querySelectorAll) {
        for (const el of node.querySelectorAll('input')) out.push(el);
        for (const el of node.querySelectorAll('*')) {
          if (el.shadowRoot) stack.push(el.shadowRoot);
        }
      }
    }
    return out;
  }

  function setNativeValue(input, value) {
    const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    if (descriptor && typeof descriptor.set === 'function') {
      descriptor.set.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }

  const allInputs = collectInputs(document).filter(isVisible);
  const active = document.activeElement instanceof HTMLInputElement && isVisible(document.activeElement)
    ? document.activeElement
    : null;

  if (mode === 'pin') {
    const otpGroup = allInputs.filter((el) => el.maxLength === 1 && (el.inputMode === 'numeric' || el.type === 'tel' || el.type === 'number' || el.type === 'text' || el.type === 'password'));
    if (otpGroup.length >= secret.length && otpGroup.length <= 8) {
      for (let i = 0; i < secret.length; i++) {
        setNativeValue(otpGroup[i], secret[i]);
      }
      otpGroup[secret.length - 1].focus();
      return { ok: true, count: secret.length, kind: 'split-pin' };
    }
    const target =
      (active && (active.type === 'password' || active.inputMode === 'numeric' || active.autocomplete === 'one-time-code' || active.type === 'tel' || active.type === 'text') ? active : null) ||
      allInputs.find((el) => el.autocomplete === 'one-time-code' || el.type === 'password' || el.inputMode === 'numeric');
    if (!target) {
      return { ok: false, code: 'NO_FIELD', message: 'No visible PIN or OTP field found' };
    }
    target.focus();
    setNativeValue(target, secret);
    return { ok: true, count: 1, kind: 'pin' };
  }

  const pwFields = allInputs.filter((el) => el.type === 'password');
  if (pwFields.length === 0) {
    return { ok: false, code: 'NO_FIELD', message: 'No visible password field on this page' };
  }

  let filled = 0;
  if (active && active.type === 'password') {
    active.focus();
    setNativeValue(active, secret);
    filled = 1;
    if (fillConfirm) {
      const idx = pwFields.indexOf(active);
      const next = pwFields[idx + 1];
      if (next && !next.value && /new-password|confirm|repeat|retype|verify/i.test(`${next.autocomplete} ${next.name} ${next.id} ${next.placeholder}`)) {
        setNativeValue(next, secret);
        filled = 2;
      }
    }
  } else {
    pwFields[0].focus();
    setNativeValue(pwFields[0], secret);
    filled = 1;
    if (fillConfirm && pwFields.length >= 2 && pwFields.length <= 3) {
      const second = pwFields[1];
      const looksLikeSignupConfirm =
        !second.value &&
        (/new-password/i.test(pwFields[0].autocomplete) ||
          /confirm|repeat|retype|verify|again|new-password/i.test(`${second.autocomplete} ${second.name} ${second.id} ${second.placeholder}`));
      if (looksLikeSignupConfirm) {
        setNativeValue(second, secret);
        filled = 2;
      }
    }
  }

  return { ok: true, count: filled, kind: 'password' };
}
