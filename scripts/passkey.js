/**
 * Optional local WebAuthn PRF (Biometric / Passkey) Quick-Unlock for Token v2.
 * Wraps the 512-bit Root Token locally using the authenticator's PRF output + KMAC256 + AES-256-GCM.
 * Zero server communication; falls back gracefully if PRF is unsupported by the authenticator.
 */

import { kmac256 } from './crypto/keccak.js';
import {
  aesGcmEncrypt,
  aesGcmDecrypt,
  bytesToBase64Url,
  base64UrlToBytes,
  computeTokenSigil
} from './crypto/vault.js';

const PASSKEY_STORAGE_KEY = 'token_v2_passkey';
const encoder = new TextEncoder();

export function isPasskeySupported() {
  return Boolean(
    window.isSecureContext &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    navigator.credentials &&
    typeof navigator.credentials.create === 'function' &&
    typeof navigator.credentials.get === 'function'
  );
}

export function loadPasskeyEnvelope() {
  try {
    const raw = localStorage.getItem(PASSKEY_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed?.credentialId || !parsed?.prfSalt || !parsed?.iv || !parsed?.wrappedRoot) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function clearPasskeyEnvelope() {
  try {
    localStorage.removeItem(PASSKEY_STORAGE_KEY);
  } catch {
    // Ignore storage access errors in restricted mobile WebViews
  }
}

export async function registerPasskeyUnlock(tokenBytes, sigil) {
  if (!isPasskeySupported()) {
    throw new Error('Passkeys require HTTPS and a compatible browser');
  }

  const challenge = new Uint8Array(32);
  const userId = new Uint8Array(16);
  const prfSalt = new Uint8Array(32);
  crypto.getRandomValues(challenge);
  crypto.getRandomValues(userId);
  crypto.getRandomValues(prfSalt);

  const rpId = location.hostname || 'localhost';
  const cred = await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: 'Token v2', id: rpId },
      user: {
        id: userId,
        name: `token-${sigil.id.toLowerCase()}`,
        displayName: `Token v2 (${sigil.id})`
      },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },   // ES256
        { type: 'public-key', alg: -257 }  // RS256
      ],
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'required'
      },
      timeout: 60000,
      extensions: {
        prf: { eval: { first: prfSalt } }
      }
    }
  });

  if (!cred) throw new Error('Passkey creation canceled');

  const ext = cred.getClientExtensionResults?.() || {};
  let prfBytes = ext.prf?.results?.first ? new Uint8Array(ext.prf.results.first) : null;

  // Some authenticators return PRF support only on credentials.get(), not create()
  if (!prfBytes) {
    const getChallenge = new Uint8Array(32);
    crypto.getRandomValues(getChallenge);
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: getChallenge,
        rpId,
        allowCredentials: [{ type: 'public-key', id: cred.rawId }],
        userVerification: 'required',
        timeout: 60000,
        extensions: {
          prf: { eval: { first: prfSalt } }
        }
      }
    });
    const getExt = assertion?.getClientExtensionResults?.() || {};
    if (getExt.prf?.results?.first) {
      prfBytes = new Uint8Array(getExt.prf.results.first);
    }
  }

  if (!prfBytes || prfBytes.length < 16) {
    throw new Error('This authenticator does not support the WebAuthn PRF extension');
  }

  const credIdB64 = bytesToBase64Url(new Uint8Array(cred.rawId));
  const wrapKey = kmac256(prfBytes, prfSalt, 32, 'TOKENV2-WEBAUTHN-PRF');
  const aad = encoder.encode(`TOKENV2-PASSKEY|${credIdB64}`);
  const { iv, ct } = await aesGcmEncrypt(wrapKey, tokenBytes, aad);

  prfBytes.fill(0);
  wrapKey.fill(0);

  const envelope = {
    version: 1,
    credentialId: credIdB64,
    prfSalt: bytesToBase64Url(prfSalt),
    iv: bytesToBase64Url(iv),
    wrappedRoot: bytesToBase64Url(ct)
  };
  localStorage.setItem(PASSKEY_STORAGE_KEY, JSON.stringify(envelope));
  return envelope;
}

export async function unlockWithPasskey() {
  const envelope = loadPasskeyEnvelope();
  if (!envelope) throw new Error('No local passkey configured');
  if (!isPasskeySupported()) throw new Error('Passkeys unavailable in this context');

  const challenge = new Uint8Array(32);
  crypto.getRandomValues(challenge);
  const credId = base64UrlToBytes(envelope.credentialId);
  const prfSalt = base64UrlToBytes(envelope.prfSalt);

  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge,
      rpId: location.hostname || 'localhost',
      allowCredentials: [{ type: 'public-key', id: credId }],
      userVerification: 'required',
      timeout: 60000,
      extensions: {
        prf: { eval: { first: prfSalt } }
      }
    }
  });

  const ext = assertion?.getClientExtensionResults?.() || {};
  const first = ext.prf?.results?.first;
  if (!first) {
    throw new Error('Passkey PRF secret unavailable');
  }

  const prfBytes = new Uint8Array(first);
  const wrapKey = kmac256(prfBytes, prfSalt, 32, 'TOKENV2-WEBAUTHN-PRF');
  const iv = base64UrlToBytes(envelope.iv);
  const ct = base64UrlToBytes(envelope.wrappedRoot);
  const aad = encoder.encode(`TOKENV2-PASSKEY|${envelope.credentialId}`);

  try {
    const tokenBytes = await aesGcmDecrypt(wrapKey, iv, ct, aad);
    const sigil = computeTokenSigil(tokenBytes);
    return { tokenBytes, sigil };
  } finally {
    prfBytes.fill(0);
    wrapKey.fill(0);
  }
}
