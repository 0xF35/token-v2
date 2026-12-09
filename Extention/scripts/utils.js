/**
 * Ultra-lightweight shared utilities for Extension UI and Background Service Worker.
 * Avoids parsing heavy Argon2id / ML-KEM-1024 modules just to open popup.html or wake background.js.
 */
const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'ltd.uk', 'plc.uk',
  'co.in', 'net.in', 'org.in', 'ac.in', 'gov.in', 'edu.in',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'com.br', 'com.mx', 'com.sg', 'co.nz', 'co.za', 'co.kr', 'com.tr', 'com.cn', 'com.tw', 'com.hk'
]);

export function normalizePlatformInput(raw) {
  const trimmed = String(raw ?? '').normalize('NFC').replace(/\s+/g, '').toLowerCase();
  if (!trimmed) return '';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) || trimmed.includes('/') || trimmed.includes('?') || trimmed.includes('#')) {
    try {
      const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
      const u = new URL(withScheme);
      if (u.hostname) return u.hostname.toLowerCase();
    } catch {
      // Fallback to raw trimmed string
    }
  }
  return trimmed;
}

export function extractRootDomain(rawInput) {
  const host = normalizePlatformInput(rawInput);
  if (!host) return '';
  if (host === 'localhost' || /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':')) {
    return host;
  }
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

export function evaluateInputStrength(text) {
  const s = String(text ?? '');
  if (!s) return { score: 0, label: 'Empty', bits: 0 };
  let pool = 0;
  if (/[a-z]/.test(s)) pool += 26;
  if (/[A-Z]/.test(s)) pool += 26;
  if (/[0-9]/.test(s)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(s)) pool += 32;
  const uniqueChars = new Set(s).size;
  const effectiveLen = Math.min(s.length, uniqueChars * 1.5);
  const bits = Math.round(effectiveLen * Math.log2(Math.max(pool, 1)));

  let score = 1;
  let label = 'Weak';
  if (bits >= 95 && s.length >= 14) {
    score = 4;
    label = 'Quantum-Ready';
  } else if (bits >= 70 && s.length >= 10) {
    score = 3;
    label = 'Strong';
  } else if (bits >= 45 && s.length >= 8) {
    score = 2;
    label = 'Moderate';
  }
  return { score, label, bits };
}

export function bytesToBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function secureWipe(...arrays) {
  const rng = globalThis.crypto;
  for (const arr of arrays) {
    if (!arr || typeof arr.length !== 'number') continue;
    if (rng && typeof rng.getRandomValues === 'function' && arr.byteLength > 0) {
      const view = arr instanceof Uint8Array
        ? arr
        : new Uint8Array(arr.buffer, arr.byteOffset || 0, arr.byteLength);
      for (let off = 0; off < view.length; off += 65536) {
        rng.getRandomValues(view.subarray(off, Math.min(view.length, off + 65536)));
      }
    }
    if (typeof arr.fill === 'function') {
      arr.fill(0);
    }
  }
}
