/**
 * Token v2 Zero-Database Post-Quantum Cryptographic Engine
 *
 * Architecture:
 * 1. Deterministic Identity Root Token (512-bit):
 *    Canonical length-prefixed framing -> WebCrypto PBKDF2-HMAC-SHA512 (150k rounds)
 *    -> RFC 9106 Argon2id (64 MiB, t=2, p=1) -> KMAC-256 final mixing.
 * 2. Zero-Database Key-Hash CRC Gatekeeper:
 *    Stores ONLY an 8-hex-char (32-bit) CRC chunk of an independent domain-separated
 *    SHA3-512 hash of the Master Key. Leaks 0 bits of any encryption or KEM key.
 * 3. Post-Quantum Hybrid Encryption (NIST FIPS 203 ML-KEM-1024 + AES-256-GCM + KMAC256):
 *    Per-vault ML-KEM-1024 keypair; `dk` wrapped with AES-256-GCM(K_kek);
 *    Root Token wrapped with AES-256-GCM(KMAC256(ss_kem, K_sym)).
 * 4. Stateless Unbiased Password & PIN Derivation:
 *    Smart URL hostname normalization -> KMAC256(K_root, params) -> SHAKE-256 XOF
 *    with rejection sampling and unbiased Fisher-Yates shuffling (zero modulo bias).
 */

import { sha3_256, sha3_512, kmac256, KeccakSponge, bytesToHex, secureWipe } from './keccak.js';
import { argon2id } from './argon2id.js';
import {
  pbkdf2Sha512Fallback,
  aes256GcmEncryptFallback,
  aes256GcmDecryptFallback
} from './fallback-webcrypto.js';
import {
  mlkem1024KeyGen,
  mlkem1024Encaps,
  mlkem1024Decaps,
  MLKEM1024_EK_BYTES,
  MLKEM1024_CT_BYTES
} from './mlkem1024.js';

const encoder = new TextEncoder();

export const VAULT_VERSION = 2;
export const IDENTITY_PBKDF2_ITERS = 150000;
export const MASTER_PBKDF2_ITERS = 210000;
export const ARGON2_MEMORY_KIB = 65536; // 64 MiB (OWASP-hardened offline KDF)
export const ARGON2_PASSES = 2;

const FULL_LOWER = 'abcdefghijklmnopqrstuvwxyz';
const FULL_UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const FULL_DIGITS = '0123456789';
const FULL_SYMBOLS = '!@#$%^&*-_=+?';

export const PASSWORD_CHARSETS = {
  full: FULL_LOWER + FULL_UPPER + FULL_DIGITS + FULL_SYMBOLS,
  alnum: FULL_LOWER + FULL_UPPER + FULL_DIGITS,
  pin: FULL_DIGITS
};

export function concatBytes(...arrays) {
  let len = 0;
  for (const a of arrays) len += a.length;
  const out = new Uint8Array(len);
  let pos = 0;
  for (const a of arrays) {
    out.set(a, pos);
    pos += a.length;
  }
  return out;
}

export function bytesToBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(str) {
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  const bin = atob(b64 + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function constantTimeStringEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function getSubtle() {
  return globalThis.crypto?.subtle || null;
}

function yieldFrame() {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

function getRandomBytes(len) {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/**
 * Normalizes a pasted URL or domain/app name into a canonical lowercase identifier.
 * e.g. "https://GitHub.com/login?next=1" -> "github.com"
 */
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

/**
 * Canonical length-prefixed UTF-8 NFC framing for identity inputs.
 * Eliminates concatenation ambiguity (e.g. "al"+"ice" vs "a"+"lice").
 */
export function canonicalSeedFrame(firstName, lastName, secret) {
  const f = String(firstName ?? '').normalize('NFC').replace(/\s+/g, '').toLowerCase();
  const l = String(lastName ?? '').normalize('NFC').replace(/\s+/g, '').toLowerCase();
  const s = String(secret ?? '').normalize('NFC').trim();

  if (!f) throw new Error('First name cannot be empty');
  if (!l) throw new Error('Last name cannot be empty');
  if (!s) throw new Error('Secret cannot be empty');

  const fb = encoder.encode(f);
  const lb = encoder.encode(l);
  const sb = encoder.encode(s);

  return encoder.encode(
    `TOKENV2:SEED|${fb.length}:${f}|${lb.length}:${l}|${sb.length}:${s}`
  );
}

/**
 * Hardware-accelerated PBKDF2-HMAC-SHA512 via WebCrypto, with pure-JS fallback
 * for mobile browsers or insecure-origin contexts lacking SubtleCrypto.
 */
async function pbkdf2Sha512(passwordBytes, saltBytes, iterations, outBytes = 64, onChunk = null) {
  const subtle = getSubtle();
  if (subtle) {
    try {
      const baseKey = await subtle.importKey('raw', passwordBytes, 'PBKDF2', false, ['deriveBits']);
      const bits = await subtle.deriveBits(
        { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-512' },
        baseKey,
        outBytes * 8
      );
      return new Uint8Array(bits);
    } catch {
      // Fall through to pure-JS PBKDF2-HMAC-SHA512
    }
  }
  await yieldFrame();
  return pbkdf2Sha512Fallback(passwordBytes, saltBytes, iterations, outBytes, onChunk);
}

/**
 * Generates a deterministic visual fingerprint + 5x5 symmetric dot sigil from K_root.
 * Uses one-way SHA3-256 with domain separation; leaks zero bits of K_root.
 */
export function computeTokenSigil(tokenBytes) {
  const digest = sha3_256(concatBytes(encoder.encode('TOKENV2-SIGIL'), tokenBytes));
  const id = bytesToHex(digest.subarray(0, 4)).toUpperCase();
  const hue = ((digest[19] << 8) | digest[20]) % 360;
  const sat = 68 + (digest[21] % 18);
  const light = 54 + (digest[22] % 10);
  const color = `hsl(${hue}, ${sat}%, ${light}%)`;

  const glyphs = ['.', ':', '+', '*', '#'];
  const grid = Array.from({ length: 5 }, () => Array(5).fill(false));
  const rows = [];
  let activeCount = 0;

  for (let y = 0; y < 5; y++) {
    const left = [];
    for (let x = 0; x < 3; x++) {
      const b = digest[4 + y * 3 + x];
      const on = (b & 1) === 1;
      grid[y][x] = on;
      grid[y][4 - x] = on;
      if (on) activeCount += x === 2 ? 1 : 2;
      left.push(on ? glyphs[(b >>> 1) % glyphs.length] : ' ');
    }
    rows.push(left[0] + left[1] + left[2] + left[1] + left[0]);
  }

  if (activeCount < 7) {
    for (let y = 0; y < 5 && activeCount < 9; y++) {
      if (!grid[y][2]) {
        grid[y][2] = true;
        const arr = rows[y].split('');
        arr[2] = '#';
        rows[y] = arr.join('');
        activeCount++;
      }
    }
  }

  secureWipe(digest);
  return { id, color, grid, asciiRows: rows };
}

/**
 * Derives the deterministic 512-bit Root Identity Token from (firstName, lastName, secret).
 * Combines hardware PBKDF2-HMAC-SHA512 + 8 MiB RFC 9106 Argon2id.
 */
export async function deriveIdentityToken(firstName, lastName, secret, onProgress) {
  const t0 = performance.now();
  onProgress?.(5, 'Normalizing canonical identity frame');
  const frame = canonicalSeedFrame(firstName, lastName, secret);
  const idSalt = sha3_512(concatBytes(encoder.encode('TOKENV2-ID-SALT|'), frame));

  onProgress?.(25, 'PBKDF2-HMAC-SHA512 (150k rounds)');
  const pbkdf = await pbkdf2Sha512(frame, idSalt, IDENTITY_PBKDF2_ITERS, 64, (frac) => {
    onProgress?.(25 + frac * 25, 'PBKDF2-HMAC-SHA512 (150k rounds)');
  });

  onProgress?.(55, 'RFC 9106 Argon2id (64 MiB memory-hard)');
  await yieldFrame();
  const argonOut = argon2id(pbkdf, idSalt.subarray(0, 16), {
    t: ARGON2_PASSES,
    m: ARGON2_MEMORY_KIB,
    p: 1,
    outLen: 64
  });

  const tokenBytes = kmac256(argonOut, pbkdf, 64, 'TOKENV2-IDENTITY-ROOT');
  const sigil = computeTokenSigil(tokenBytes);

  secureWipe(frame, idSalt, pbkdf, argonOut);

  const elapsedMs = Math.round((performance.now() - t0) * 10) / 10;
  onProgress?.(100, '512-bit Root Token ready');
  return { tokenBytes, sigil, elapsedMs };
}

export async function aesGcmEncrypt(keyBytes, plaintext, aadBytes) {
  const iv = getRandomBytes(12);
  const subtle = getSubtle();
  if (subtle) {
    try {
      const key = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
      const ct = await subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: aadBytes, tagLength: 128 },
        key,
        plaintext
      );
      return { iv, ct: new Uint8Array(ct) };
    } catch {
      // Fall through to pure-JS AES-256-GCM
    }
  }
  return { iv, ct: aes256GcmEncryptFallback(keyBytes, iv, plaintext, aadBytes) };
}

export async function aesGcmDecrypt(keyBytes, iv, ctBytes, aadBytes) {
  const subtle = getSubtle();
  if (subtle) {
    try {
      const key = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
      const pt = await subtle.decrypt(
        { name: 'AES-GCM', iv, additionalData: aadBytes, tagLength: 128 },
        key,
        ctBytes
      );
      return new Uint8Array(pt);
    } catch (err) {
      // OperationError means authentication tag mismatch; rethrow unless subtle itself failed to run
      if (err?.name === 'OperationError') throw err;
    }
  }
  return aes256GcmDecryptFallback(keyBytes, iv, ctBytes, aadBytes);
}

async function deriveMasterKeySchedule(masterPassword, salt, iterations, memKiB, passes, onProgress) {
  const mpNormalized = String(masterPassword ?? '').normalize('NFC');
  if (!mpNormalized) throw new Error('Master password cannot be empty');
  const mpBytes = encoder.encode(mpNormalized);

  onProgress?.(20, `PBKDF2-HMAC-SHA512 (${iterations.toLocaleString()} rounds)`);
  const pbkdf = await pbkdf2Sha512(mpBytes, salt, iterations, 64, (frac) => {
    onProgress?.(20 + frac * 25, `PBKDF2-HMAC-SHA512 (${iterations.toLocaleString()} rounds)`);
  });

  onProgress?.(50, `RFC 9106 Argon2id (${Math.round(memKiB / 1024)} MiB)`);
  await yieldFrame();
  const argonOut = argon2id(pbkdf, salt.subarray(0, 16), {
    t: passes,
    m: memKiB,
    p: 1,
    outLen: 64
  });

  const kMaster = kmac256(argonOut, pbkdf, 64, 'TOKENV2-MASTER-KEY');

  // Independent SHA3-512 hash strictly for the 32-bit CRC gatekeeper chunk.
  const crcDigest = sha3_512(concatBytes(encoder.encode('TOKENV2-CRC-GATEKEEPER|'), kMaster, salt));
  const crcChunk = bytesToHex(crcDigest).slice(0, 8);

  const kKek = kmac256(kMaster, salt, 32, 'TOKENV2-KEK');
  const kSym = kmac256(kMaster, salt, 32, 'TOKENV2-SYM');

  secureWipe(mpBytes, pbkdf, argonOut, kMaster, crcDigest);

  return { crcChunk, kKek, kSym };
}

/**
 * Protects a 512-bit Root Token for zero-database localStorage persistence.
 */
export async function protectToken(tokenBytes, masterPassword, onProgress) {
  if (!(tokenBytes instanceof Uint8Array) || tokenBytes.length !== 64) {
    throw new Error('Root token must be 64 bytes');
  }
  const t0 = performance.now();
  const salt = getRandomBytes(32);

  const { crcChunk, kKek, kSym } = await deriveMasterKeySchedule(
    masterPassword,
    salt,
    MASTER_PBKDF2_ITERS,
    ARGON2_MEMORY_KIB,
    ARGON2_PASSES,
    onProgress
  );

  onProgress?.(80, 'Generating ML-KEM-1024 lattice keypair');
  const { ek, dk } = mlkem1024KeyGen();
  const { ct: ctKem, ss: ssKem } = mlkem1024Encaps(ek);

  onProgress?.(90, 'Wrapping keys with AES-256-GCM + KMAC256');
  const dkAad = encoder.encode(`TOKENV2-DK|${crcChunk}|${bytesToBase64Url(salt)}`);
  const { iv: ivDk, ct: wrappedDk } = await aesGcmEncrypt(kKek, dk, dkAad);

  const kVault = kmac256(ssKem, kSym, 32, 'TOKENV2-VAULT-AEAD');
  const ekHashHex = bytesToHex(sha3_256(ek));
  const rootAad = encoder.encode(`TOKENV2-ROOT|${crcChunk}|${ekHashHex}`);
  const { iv: ivRoot, ct: wrappedRoot } = await aesGcmEncrypt(kVault, tokenBytes, rootAad);

  secureWipe(kKek, kSym, dk, ssKem, kVault);

  const vault = {
    version: VAULT_VERSION,
    alg: 'ML-KEM-1024+AES-256-GCM+KMAC256+Argon2id+PBKDF2-SHA512',
    kdfIterations: MASTER_PBKDF2_ITERS,
    argon2MemoryKiB: ARGON2_MEMORY_KIB,
    argon2Passes: ARGON2_PASSES,
    salt: bytesToBase64Url(salt),
    crcChunk,
    ek: bytesToBase64Url(ek),
    ctKem: bytesToBase64Url(ctKem),
    ivDk: bytesToBase64Url(ivDk),
    wrappedDk: bytesToBase64Url(wrappedDk),
    ivRoot: bytesToBase64Url(ivRoot),
    wrappedRoot: bytesToBase64Url(wrappedRoot),
    createdAt: new Date().toISOString()
  };

  onProgress?.(100, 'Post-quantum vault sealed');
  return {
    vault,
    elapsedMs: Math.round((performance.now() - t0) * 10) / 10
  };
}

/**
 * Unlocks a zero-database Token v2 vault using Master Password.
 */
export async function unlockVault(vault, masterPassword, onProgress) {
  if (!vault || vault.version !== VAULT_VERSION) {
    throw new Error('Unsupported or corrupted vault format');
  }
  const t0 = performance.now();
  const salt = base64UrlToBytes(vault.salt);
  const iters = Number(vault.kdfIterations) || MASTER_PBKDF2_ITERS;
  const memKiB = Number(vault.argon2MemoryKiB) || ARGON2_MEMORY_KIB;
  const passes = Number(vault.argon2Passes) || ARGON2_PASSES;

  const { crcChunk, kKek, kSym } = await deriveMasterKeySchedule(
    masterPassword,
    salt,
    iters,
    memKiB,
    passes,
    onProgress
  );

  if (!constantTimeStringEqual(crcChunk, vault.crcChunk)) {
    secureWipe(kKek, kSym);
    const err = new Error('Incorrect Master Password (CRC gatekeeper mismatch)');
    err.code = 'INVALID_CRC';
    throw err;
  }

  onProgress?.(82, 'Unwrapping ML-KEM-1024 decapsulation key');
  const ek = base64UrlToBytes(vault.ek);
  const ctKem = base64UrlToBytes(vault.ctKem);
  const ivDk = base64UrlToBytes(vault.ivDk);
  const wrappedDk = base64UrlToBytes(vault.wrappedDk);
  const ivRoot = base64UrlToBytes(vault.ivRoot);
  const wrappedRoot = base64UrlToBytes(vault.wrappedRoot);

  if (ek.length !== MLKEM1024_EK_BYTES || ctKem.length !== MLKEM1024_CT_BYTES) {
    secureWipe(kKek, kSym);
    throw new Error('Corrupted ML-KEM-1024 envelope parameters');
  }

  let dk;
  let ssKem;
  let kVault;
  try {
    const dkAad = encoder.encode(`TOKENV2-DK|${crcChunk}|${vault.salt}`);
    dk = await aesGcmDecrypt(kKek, ivDk, wrappedDk, dkAad);

    onProgress?.(92, 'Decapsulating ML-KEM-1024 shared secret');
    ssKem = mlkem1024Decaps(dk, ctKem);
    kVault = kmac256(ssKem, kSym, 32, 'TOKENV2-VAULT-AEAD');

    const ekHashHex = bytesToHex(sha3_256(ek));
    const rootAad = encoder.encode(`TOKENV2-ROOT|${crcChunk}|${ekHashHex}`);
    const tokenBytes = await aesGcmDecrypt(kVault, ivRoot, wrappedRoot, rootAad);
    const sigil = computeTokenSigil(tokenBytes);

    onProgress?.(100, 'Vault unlocked');
    return {
      tokenBytes,
      sigil,
      elapsedMs: Math.round((performance.now() - t0) * 10) / 10
    };
  } finally {
    secureWipe(kKek, kSym, dk, ssKem, kVault);
  }
}

function nextUnbiasedInt(sponge, maxExclusive) {
  if (maxExclusive <= 1) return 0;
  if (maxExclusive <= 256) {
    const limit = 256 - (256 % maxExclusive);
    while (true) {
      const b = sponge.squeeze(1)[0];
      if (b < limit) return b % maxExclusive;
    }
  }
  const limit = 65536 - (65536 % maxExclusive);
  while (true) {
    const buf = sponge.squeeze(2);
    const val = buf[0] | (buf[1] << 8);
    if (val < limit) return val % maxExclusive;
  }
}

function shuffleUnbiased(arr, sponge) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = nextUnbiasedInt(sponge, i + 1);
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return arr;
}

/**
 * Stateless, deterministic, unbiased password derivation using KMAC256 + SHAKE-256 XOF.
 */
export function derivePassword(tokenBytes, options = {}) {
  if (!(tokenBytes instanceof Uint8Array) || tokenBytes.length !== 64) {
    throw new Error('Unlocked 512-bit Root Token is required');
  }
  const platform = normalizePlatformInput(options.platform);
  if (!platform) throw new Error('Platform name cannot be empty');

  const account = String(options.account ?? '').normalize('NFC').trim();
  const version = Math.max(1, Math.floor(Number(options.version) || 1));
  const mode = options.mode === 'alnum' || options.mode === 'pin' ? options.mode : 'full';
  const length = mode === 'pin'
    ? Math.min(12, Math.max(4, Math.floor(Number(options.length) || 4)))
    : 20;

  const paramString = `p=${platform.length}:${platform}|a=${account.length}:${account}|v=${version}|m=${mode}|l=${length}`;
  const seed = kmac256(tokenBytes, encoder.encode(paramString), 64, 'TOKENV2-SITE-PW');

  const sponge = new KeccakSponge(136, 0x1f);
  sponge.absorb(seed);

  const charset = PASSWORD_CHARSETS[mode];
  const chars = [];

  if (mode === 'full') {
    chars.push(FULL_LOWER[nextUnbiasedInt(sponge, FULL_LOWER.length)]);
    chars.push(FULL_UPPER[nextUnbiasedInt(sponge, FULL_UPPER.length)]);
    chars.push(FULL_DIGITS[nextUnbiasedInt(sponge, FULL_DIGITS.length)]);
    chars.push(FULL_SYMBOLS[nextUnbiasedInt(sponge, FULL_SYMBOLS.length)]);
  } else if (mode === 'alnum') {
    chars.push(FULL_LOWER[nextUnbiasedInt(sponge, FULL_LOWER.length)]);
    chars.push(FULL_UPPER[nextUnbiasedInt(sponge, FULL_UPPER.length)]);
    chars.push(FULL_DIGITS[nextUnbiasedInt(sponge, FULL_DIGITS.length)]);
  }

  while (chars.length < length) {
    chars.push(charset[nextUnbiasedInt(sponge, charset.length)]);
  }
  shuffleUnbiased(chars, sponge);
  const password = chars.join('');

  secureWipe(seed);
  sponge.wipe();

  const entropyBits = estimateEntropyBits(mode, length);
  return {
    password,
    normalizedPlatform: platform,
    entropyBits
  };
}

export function estimateEntropyBits(mode, length) {
  const charset = PASSWORD_CHARSETS[mode] || PASSWORD_CHARSETS.full;
  return Math.round(length * Math.log2(charset.length));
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

/**
 * Ephemeral in-memory key isolator.
 * Seals the 512-bit Root Token using a non-extractable WebCrypto AES-256-GCM key
 * when SubtleCrypto is available, or an ephemeral CSPRNG one-time pad otherwise,
 * and random-overwrites + zeros every unwrapped buffer immediately after use.
 */
export function createSessionKeyBox() {
  let box = null;
  const aad = encoder.encode('TOKENV2-SESSION-RAM-V1');

  function wipeBox() {
    if (!box) return;
    if (box.mode === 'subtle') {
      secureWipe(box.iv, box.ct);
    } else {
      secureWipe(box.pad, box.masked);
    }
    box = null;
  }

  return {
    isUnlocked() {
      return box !== null;
    },

    async seal(tokenBytes) {
      if (!(tokenBytes instanceof Uint8Array) || tokenBytes.length !== 64) {
        throw new Error('Root token must be 64 bytes');
      }
      wipeBox();
      const copy = new Uint8Array(tokenBytes);
      secureWipe(tokenBytes);

      const subtle = getSubtle();
      if (subtle && typeof subtle.generateKey === 'function') {
        try {
          const key = await subtle.generateKey(
            { name: 'AES-GCM', length: 256 },
            false, // non-extractable session key kept in browser native keystore
            ['encrypt', 'decrypt']
          );
          const iv = getRandomBytes(12);
          const ctBuf = await subtle.encrypt(
            { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
            key,
            copy
          );
          secureWipe(copy);
          box = { mode: 'subtle', key, iv, ct: new Uint8Array(ctBuf) };
          return;
        } catch {
          // Fall back to CSPRNG one-time pad
        }
      }

      const pad = getRandomBytes(64);
      const masked = new Uint8Array(64);
      for (let i = 0; i < 64; i++) masked[i] = copy[i] ^ pad[i];
      secureWipe(copy);
      box = { mode: 'otp', pad, masked };
    },

    async withUnwrapped(fn) {
      if (!box) {
        const err = new Error('Unlocked 512-bit Root Token is required');
        err.code = 'NO_SESSION';
        throw err;
      }
      let plain;
      if (box.mode === 'subtle') {
        const ptBuf = await getSubtle().decrypt(
          { name: 'AES-GCM', iv: box.iv, additionalData: aad, tagLength: 128 },
          box.key,
          box.ct
        );
        plain = new Uint8Array(ptBuf);
      } else {
        plain = new Uint8Array(64);
        for (let i = 0; i < 64; i++) plain[i] = box.masked[i] ^ box.pad[i];
      }
      try {
        return await fn(plain);
      } finally {
        secureWipe(plain);
      }
    },

    wipe() {
      wipeBox();
    }
  };
}

