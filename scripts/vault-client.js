/**
 * Token v2 Client Bridge & Zero-Database Storage Manager
 * Runs heavy KDF / ML-KEM-1024 operations inside a Web Worker when available,
 * with automatic fallback to main-thread async execution.
 */
import {
  deriveIdentityToken,
  protectToken,
  unlockVault,
  derivePassword,
  VAULT_VERSION
} from './crypto/vault.js';
import { mlkem1024KeyGen, mlkem1024Encaps, mlkem1024Decaps } from './crypto/mlkem1024.js';

const STORAGE_KEY = 'token_v2_vault';

class CryptoBridge {
  constructor() {
    this.worker = null;
    this.pending = new Map();
    this.nextId = 1;
    this.workerFailed = false;
    this.workerReady = false;
    this.readyTimer = null;
  }

  fallbackToMainThread() {
    if (this.readyTimer) {
      clearTimeout(this.readyTimer);
      this.readyTimer = null;
    }
    this.workerFailed = true;
    this.workerReady = false;
    try {
      this.worker?.terminate();
    } catch {
      // ignore termination errors
    }
    this.worker = null;
    for (const [, job] of this.pending) {
      if (job.ackTimer) clearTimeout(job.ackTimer);
      job.fallback().then(job.resolve, job.reject);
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
      this.worker = new Worker(new URL('./crypto/worker.js', import.meta.url), { type: 'module' });
      this.readyTimer = setTimeout(() => {
        if (!this.workerReady) {
          this.fallbackToMainThread();
        }
      }, 1500);
      this.worker.onmessage = (e) => {
        const data = e.data;
        if (!data) return;
        if (data.type === 'ready') {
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
        this.workerReady = true;
        if (this.readyTimer) {
          clearTimeout(this.readyTimer);
          this.readyTimer = null;
        }
        if (job.ackTimer) {
          clearTimeout(job.ackTimer);
          job.ackTimer = null;
        }
        if (type === 'progress') {
          job.onProgress?.(percent, stage);
        } else if (type === 'result') {
          this.pending.delete(id);
          job.resolve(result);
        } else if (type === 'error') {
          this.pending.delete(id);
          if (error?.code === 'INVALID_CRC') {
            const err = new Error(error?.message || 'Cryptographic error');
            err.code = error.code;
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
      const ackTimer = setTimeout(() => {
        if (this.pending.has(id)) {
          this.fallbackToMainThread();
        }
      }, 2000);
      this.pending.set(id, { resolve, reject, onProgress, fallback: fallbackFn, ackTimer });
      try {
        this.worker.postMessage({ id, action, payload });
      } catch {
        clearTimeout(ackTimer);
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
    () => deriveIdentityToken(firstName, lastName, secret, onProgress)
  );
}

export function protectIdentityToken(tokenBytes, masterPassword, onProgress) {
  return bridge.run(
    'protectToken',
    { tokenBytes: Array.from(tokenBytes), masterPassword },
    onProgress,
    () => protectToken(tokenBytes, masterPassword, onProgress)
  );
}

export function unlockStoredVault(vault, masterPassword, onProgress) {
  return bridge.run(
    'unlockVault',
    { vault, masterPassword },
    onProgress,
    () => unlockVault(vault, masterPassword, onProgress)
  );
}

export function deriveSitePassword(tokenBytes, options) {
  return derivePassword(tokenBytes, options);
}

export function benchmarkPostQuantum() {
  return bridge.run('benchmarkPQ', {}, null, async () => {
    const t0 = performance.now();
    const { ek, dk } = mlkem1024KeyGen();
    const tKeyGen = performance.now();
    const { ct, ss } = mlkem1024Encaps(ek);
    const tEncaps = performance.now();
    const ss2 = mlkem1024Decaps(dk, ct);
    const tDecaps = performance.now();
    const verified = ss.every((v, i) => v === ss2[i]);
    dk.fill(0);
    ss.fill(0);
    ss2.fill(0);
    return {
      keyGenMs: Math.round((tKeyGen - t0) * 10) / 10,
      encapsMs: Math.round((tEncaps - tKeyGen) * 10) / 10,
      decapsMs: Math.round((tDecaps - tEncaps) * 10) / 10,
      totalMs: Math.round((tDecaps - t0) * 10) / 10,
      verified
    };
  });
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

export function clearVault() {
  try {
    localStorage.removeItem(STORAGE_KEY);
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
