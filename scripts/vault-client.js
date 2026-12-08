/**
 * Token v2 Client Bridge & Zero-Database Storage Manager
 * Runs heavy KDF / ML-KEM-1024 operations inside an isolated Web Worker when available
 * so K_root stays out of the UI thread; falls back cleanly to a non-extractable
 * RAM-sealed session box on main thread if Web Workers fail or are restricted.
 */
import { kmac256, secureWipe } from './crypto/keccak.js';
import {
  deriveIdentityToken,
  protectToken,
  unlockVault,
  derivePassword,
  aesGcmEncrypt,
  aesGcmDecrypt,
  computeTokenSigil,
  createSessionKeyBox,
  base64UrlToBytes,
  VAULT_VERSION
} from './crypto/vault.js';

const STORAGE_KEY = 'token_v2_vault';
const encoder = new TextEncoder();
const localSessionBox = createSessionKeyBox();
const WORKER_PROTOCOL = 2;
const WORKER_SCRIPT_URL = './crypto/worker.js?v=15';
const SESSION_SEED_ACTIONS = new Set(['deriveIdentity', 'unlockVault', 'unlockPasskeySession']);
const STATEFUL_SESSION_ACTIONS = new Set(['protectSession', 'derivePassword', 'wrapPasskeySession']);

class CryptoBridge {
  constructor() {
    this.worker = null;
    this.pending = new Map();
    this.nextId = 1;
    this.workerFailed = false;
    this.workerReady = false;
    this.workerHasSession = false;
    this.readyTimer = null;
  }

  fallbackToMainThread() {
    if (this.readyTimer) {
      clearTimeout(this.readyTimer);
      this.readyTimer = null;
    }
    const lostSession = this.workerHasSession;
    this.workerFailed = true;
    this.workerReady = false;
    this.workerHasSession = false;
    try {
      this.worker?.terminate();
    } catch {
      // ignore termination errors
    }
    this.worker = null;
    for (const [, job] of this.pending) {
      if (job.ackTimer) clearTimeout(job.ackTimer);
      if (lostSession && STATEFUL_SESSION_ACTIONS.has(job.action) && !localSessionBox.isUnlocked()) {
        const err = new Error('Background crypto worker restarted; please unlock or derive identity again');
        err.code = 'NO_SESSION';
        job.reject(err);
      } else {
        job.fallback().then(job.resolve, job.reject);
      }
    }
    this.pending.clear();
  }

  initWorker() {
    if (this.worker || this.workerFailed) return;
    if (typeof Worker === 'undefined' || location.protocol === 'file:') {
      this.workerFailed = true;
      return;
    }
    try {
      this.worker = new Worker(new URL(WORKER_SCRIPT_URL, import.meta.url), { type: 'module' });
      this.readyTimer = setTimeout(() => {
        if (!this.workerReady) {
          this.fallbackToMainThread();
        }
      }, 4000);
      this.worker.onmessage = (e) => {
        const data = e.data;
        if (!data) return;
        if (data.type === 'ready') {
          if (data.protocol !== WORKER_PROTOCOL) {
            this.fallbackToMainThread();
            return;
          }
          this.workerReady = true;
          if (this.readyTimer) {
            clearTimeout(this.readyTimer);
            this.readyTimer = null;
          }
          return;
        }
        const { id, type, percent, stage, result, error } = data;
        const job = this.pending.get(id);
        if (!job) return;
        if (job.ackTimer) {
          clearTimeout(job.ackTimer);
          job.ackTimer = null;
        }
        if (type === 'progress') {
          this.workerReady = true;
          job.onProgress?.(percent, stage);
        } else if (type === 'result') {
          this.pending.delete(id);
          if (SESSION_SEED_ACTIONS.has(job.action) && result?.unlocked) {
            this.workerHasSession = true;
          } else if (job.action === 'lockSession') {
            this.workerHasSession = false;
          }
          job.resolve(result);
        } else if (type === 'error') {
          this.pending.delete(id);
          if (
            error?.code === 'INVALID_CRC' ||
            error?.code === 'NO_SESSION' ||
            this.workerHasSession ||
            STATEFUL_SESSION_ACTIONS.has(job.action)
          ) {
            const err = new Error(error?.message || 'Cryptographic error');
            err.code = error?.code || null;
            job.reject(err);
          } else {
            this.fallbackToMainThread();
            job.fallback().then(job.resolve, job.reject);
          }
        }
      };
      this.worker.onerror = () => this.fallbackToMainThread();
      this.worker.onmessageerror = () => this.fallbackToMainThread();
    } catch {
      this.fallbackToMainThread();
    }
  }

  run(action, payload, onProgress, fallbackFn) {
    this.initWorker();
    if (!this.worker || this.workerFailed) {
      return fallbackFn();
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const ackTimer = this.workerReady
        ? null
        : setTimeout(() => {
            if (!this.workerReady && this.pending.has(id)) {
              this.fallbackToMainThread();
            }
          }, 4000);
      this.pending.set(id, { action, resolve, reject, onProgress, fallback: fallbackFn, ackTimer });
      try {
        this.worker.postMessage({ id, action, payload });
      } catch {
        if (ackTimer) clearTimeout(ackTimer);
        this.pending.delete(id);
        fallbackFn().then(resolve, reject);
      }
    });
  }
}

const bridge = new CryptoBridge();

export function deriveIdentity(firstName, lastName, secret, onProgress) {
  return bridge.run(
    'deriveIdentity',
    { firstName, lastName, secret },
    onProgress,
    async () => {
      const derived = await deriveIdentityToken(firstName, lastName, secret, onProgress);
      await localSessionBox.seal(derived.tokenBytes);
      return { sigil: derived.sigil, elapsedMs: derived.elapsedMs, unlocked: true };
    }
  );
}

export function protectIdentityToken(masterPassword, onProgress) {
  return bridge.run(
    'protectSession',
    { masterPassword },
    onProgress,
    () => localSessionBox.withUnwrapped((tokenBytes) => protectToken(tokenBytes, masterPassword, onProgress))
  );
}

export function unlockStoredVault(vault, masterPassword, onProgress) {
  return bridge.run(
    'unlockVault',
    { vault, masterPassword },
    onProgress,
    async () => {
      const res = await unlockVault(vault, masterPassword, onProgress);
      await localSessionBox.seal(res.tokenBytes);
      return { sigil: res.sigil, elapsedMs: res.elapsedMs, unlocked: true };
    }
  );
}

export function deriveSitePassword(options) {
  return bridge.run(
    'derivePassword',
    { options },
    null,
    () => localSessionBox.withUnwrapped((tokenBytes) => derivePassword(tokenBytes, options))
  );
}

export async function wrapPasskeyWithSession(credIdB64, prfBytes, prfSalt) {
  const prfArr = new Uint8Array(prfBytes);
  const saltArr = new Uint8Array(prfSalt);
  try {
    return await bridge.run(
      'wrapPasskeySession',
      { credIdB64, prfBytes: Array.from(prfArr), prfSalt: Array.from(saltArr) },
      null,
      async () => {
        const wrapKey = kmac256(prfArr, saltArr, 32, 'TOKENV2-WEBAUTHN-PRF');
        const aad = encoder.encode(`TOKENV2-PASSKEY|${credIdB64}`);
        try {
          return await localSessionBox.withUnwrapped((tokenBytes) => aesGcmEncrypt(wrapKey, tokenBytes, aad));
        } finally {
          secureWipe(wrapKey);
        }
      }
    );
  } finally {
    secureWipe(prfArr, saltArr);
  }
}

export async function unlockPasskeyIntoSession(envelope, prfBytes) {
  const prfArr = new Uint8Array(prfBytes);
  try {
    return await bridge.run(
      'unlockPasskeySession',
      { envelope, prfBytes: Array.from(prfArr) },
      null,
      async () => {
        const prfSalt = base64UrlToBytes(envelope.prfSalt);
        const wrapKey = kmac256(prfArr, prfSalt, 32, 'TOKENV2-WEBAUTHN-PRF');
        const iv = base64UrlToBytes(envelope.iv);
        const ct = base64UrlToBytes(envelope.wrappedRoot);
        const aad = encoder.encode(`TOKENV2-PASSKEY|${envelope.credentialId}`);
        try {
          const tokenBytes = await aesGcmDecrypt(wrapKey, iv, ct, aad);
          const sigil = computeTokenSigil(tokenBytes);
          await localSessionBox.seal(tokenBytes);
          return { sigil, unlocked: true };
        } finally {
          secureWipe(prfSalt, wrapKey, iv, ct);
        }
      }
    );
  } finally {
    secureWipe(prfArr);
  }
}

export function lockSessionKeys() {
  localSessionBox.wipe();
  bridge.workerHasSession = false;
  if (bridge.worker && !bridge.workerFailed) {
    return bridge.run('lockSession', {}, null, async () => true).catch(() => true);
  }
  return Promise.resolve(true);
}

// --- Zero-Database LocalStorage Persistence ---

const REQUIRED_VAULT_FIELDS = [
  'version',
  'salt',
  'crcChunk',
  'ek',
  'ctKem',
  'ivDk',
  'wrappedDk',
  'ivRoot',
  'wrappedRoot'
];

export function validateVaultObject(obj) {
  if (!obj || typeof obj !== 'object') return false;
  if (obj.version !== VAULT_VERSION) return false;
  return REQUIRED_VAULT_FIELDS.every((k) => obj[k] !== undefined && obj[k] !== null && obj[k] !== '');
}

export function loadVault() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return validateVaultObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export function saveVault(vault) {
  if (!validateVaultObject(vault)) {
    throw new Error('Refusing to persist invalid vault object');
  }
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(vault));
  } catch {
    throw new Error('Browser storage is blocked; allow site storage to save vault locally');
  }
}

export const MAX_UNLOCK_ATTEMPTS = 3;
const UNLOCK_ATTEMPTS_KEY = 'token_v2_unlock_attempts';

export function getUnlockAttempts() {
  try {
    const raw = localStorage.getItem(UNLOCK_ATTEMPTS_KEY);
    const parsed = Number.parseInt(raw || '0', 10);
    if (!Number.isFinite(parsed) || parsed < 0) return 0;
    return parsed;
  } catch {
    return 0;
  }
}

export function incrementUnlockAttempts() {
  const next = getUnlockAttempts() + 1;
  try {
    localStorage.setItem(UNLOCK_ATTEMPTS_KEY, String(next));
  } catch {
    // Ignore storage errors when recording attempts
  }
  return {
    attempts: next,
    remaining: Math.max(0, MAX_UNLOCK_ATTEMPTS - next)
  };
}

export function resetUnlockAttempts() {
  try {
    localStorage.removeItem(UNLOCK_ATTEMPTS_KEY);
  } catch {
    // Ignore storage errors when clearing attempts
  }
}

export function clearVault() {
  try {
    localStorage.removeItem(STORAGE_KEY);
    localStorage.removeItem(UNLOCK_ATTEMPTS_KEY);
  } catch {
    // Ignore storage errors when clearing
  }
}

export function hasLegacyV1Token() {
  try {
    return Boolean(localStorage.getItem('token') && localStorage.getItem('password'));
  } catch {
    return false;
  }
}
