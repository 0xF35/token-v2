/**
 * Optional local WebAuthn PRF (Biometric / Passkey) Quick-Unlock for Token v2.
 * Wraps the 512-bit Root Token inside the isolated session boundary using the
 * authenticator's PRF output + KMAC256 + AES-256-GCM.
 */

import { secureWipe } from './crypto/keccak.js';
import { bytesToBase64Url } from './crypto/vault.js';
import { wrapPasskeyWithSession, unlockPasskeyIntoSession } from './vault-client.js';

const PASSKEY_STORAGE_KEY = 'token_v2_passkey';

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

export async function registerPasskeyUnlock(sigil) {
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
    secureWipe(getChallenge);
  }

  if (!prfBytes || prfBytes.length < 16) {
    secureWipe(challenge, userId, prfSalt);
    throw new Error('This authenticator does not support the WebAuthn PRF extension');
  }

  const credIdB64 = bytesToBase64Url(new Uint8Array(cred.rawId));
  const { iv, ct } = await wrapPasskeyWithSession(credIdB64, prfBytes, prfSalt);

  const envelope = {
    version: 1,
    credentialId: credIdB64,
    prfSalt: bytesToBase64Url(prfSalt),
    iv: bytesToBase64Url(iv),
    wrappedRoot: bytesToBase64Url(ct)
  };
  secureWipe(challenge, userId, prfBytes, prfSalt);
  localStorage.setItem(PASSKEY_STORAGE_KEY, JSON.stringify(envelope));
  return envelope;
}

export async function unlockWithPasskey() {
  const envelope = loadPasskeyEnvelope();
  if (!envelope) throw new Error('No local passkey configured');
  if (!isPasskeySupported()) throw new Error('Passkeys unavailable in this context');

  const challenge = new Uint8Array(32);
  crypto.getRandomValues(challenge);
  const b64 = envelope.credentialId.replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  const bin = atob(b64 + pad);
  const credId = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) credId[i] = bin.charCodeAt(i);

  const prfB64 = envelope.prfSalt.replace(/-/g, '+').replace(/_/g, '/');
  const prfPad = prfB64.length % 4 === 0 ? '' : '='.repeat(4 - (prfB64.length % 4));
  const prfBin = atob(prfB64 + prfPad);
  const prfSalt = new Uint8Array(prfBin.length);
  for (let i = 0; i < prfBin.length; i++) prfSalt[i] = prfBin.charCodeAt(i);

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
    secureWipe(challenge, credId, prfSalt);
    throw new Error('Passkey PRF secret unavailable');
  }

  const prfBytes = new Uint8Array(first);
  try {
    return await unlockPasskeyIntoSession(envelope, prfBytes);
  } finally {
    secureWipe(challenge, credId, prfSalt, prfBytes);
  }
}
