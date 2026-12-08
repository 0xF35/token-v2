/**
 * Isolated Web Worker for Token v2 Post-Quantum Cryptography & Sealed Session Key Custody.
 * Keeps K_root sealed inside Worker-only ephemeral memory so UI/DOM scripts never hold raw key bytes.
 */
import { kmac256, secureWipe } from './keccak.js';
import {
  deriveIdentityToken,
  protectToken,
  unlockVault,
  derivePassword,
  aesGcmEncrypt,
  aesGcmDecrypt,
  computeTokenSigil,
  createSessionKeyBox,
  base64UrlToBytes
} from './vault.js';
import { mlkem1024KeyGen, mlkem1024Encaps, mlkem1024Decaps } from './mlkem1024.js';

const encoder = new TextEncoder();
const sessionBox = createSessionKeyBox();

self.postMessage({ type: 'ready', protocol: 2 });

self.onmessage = async (event) => {
  const { id, action, payload } = event.data;
  const onProgress = (percent, stage) => {
    self.postMessage({ id, type: 'progress', percent, stage });
  };

  try {
    let result;
    if (action === 'ping') {
      result = { ok: true, protocol: 2 };
    } else if (action === 'deriveIdentity') {
      const { firstName, lastName, secret } = payload;
      const derived = await deriveIdentityToken(firstName, lastName, secret, onProgress);
      await sessionBox.seal(derived.tokenBytes);
      result = { sigil: derived.sigil, elapsedMs: derived.elapsedMs, unlocked: true };
    } else if (action === 'protectSession') {
      const { masterPassword } = payload;
      result = await sessionBox.withUnwrapped((tokenBytes) =>
        protectToken(tokenBytes, masterPassword, onProgress)
      );
    } else if (action === 'unlockVault') {
      const { vault, masterPassword } = payload;
      const unlocked = await unlockVault(vault, masterPassword, onProgress);
      await sessionBox.seal(unlocked.tokenBytes);
      result = { sigil: unlocked.sigil, elapsedMs: unlocked.elapsedMs, unlocked: true };
    } else if (action === 'derivePassword') {
      const { options } = payload;
      result = await sessionBox.withUnwrapped((tokenBytes) => derivePassword(tokenBytes, options));
    } else if (action === 'wrapPasskeySession') {
      const { credIdB64, prfBytes, prfSalt } = payload;
      const prfArr = new Uint8Array(prfBytes);
      const saltArr = new Uint8Array(prfSalt);
      const wrapKey = kmac256(prfArr, saltArr, 32, 'TOKENV2-WEBAUTHN-PRF');
      const aad = encoder.encode(`TOKENV2-PASSKEY|${credIdB64}`);
      try {
        result = await sessionBox.withUnwrapped((tokenBytes) => aesGcmEncrypt(wrapKey, tokenBytes, aad));
      } finally {
        secureWipe(prfArr, saltArr, wrapKey);
      }
    } else if (action === 'unlockPasskeySession') {
      const { envelope, prfBytes } = payload;
      const prfArr = new Uint8Array(prfBytes);
      const prfSalt = base64UrlToBytes(envelope.prfSalt);
      const wrapKey = kmac256(prfArr, prfSalt, 32, 'TOKENV2-WEBAUTHN-PRF');
      const iv = base64UrlToBytes(envelope.iv);
      const ct = base64UrlToBytes(envelope.wrappedRoot);
      const aad = encoder.encode(`TOKENV2-PASSKEY|${envelope.credentialId}`);
      try {
        const tokenBytes = await aesGcmDecrypt(wrapKey, iv, ct, aad);
        const sigil = computeTokenSigil(tokenBytes);
        await sessionBox.seal(tokenBytes);
        result = { sigil, unlocked: true };
      } finally {
        secureWipe(prfArr, prfSalt, wrapKey, iv, ct);
      }
    } else if (action === 'lockSession') {
      sessionBox.wipe();
      result = true;
    } else if (action === 'benchmarkPQ') {
      onProgress(10, 'Running ML-KEM-1024 self-test');
      const t0 = performance.now();
      const { ek, dk } = mlkem1024KeyGen();
      const tKeyGen = performance.now();
      const { ct, ss } = mlkem1024Encaps(ek);
      const tEncaps = performance.now();
      const ss2 = mlkem1024Decaps(dk, ct);
      const tDecaps = performance.now();
      const match = ss.every((v, i) => v === ss2[i]);
      secureWipe(dk, ss, ss2);
      result = {
        keyGenMs: Math.round((tKeyGen - t0) * 10) / 10,
        encapsMs: Math.round((tEncaps - tKeyGen) * 10) / 10,
        decapsMs: Math.round((tDecaps - tEncaps) * 10) / 10,
        totalMs: Math.round((tDecaps - t0) * 10) / 10,
        verified: match
      };
    } else {
      throw new Error(`Unknown worker action: ${action}`);
    }
    self.postMessage({ id, type: 'result', result });
  } catch (err) {
    self.postMessage({
      id,
      type: 'error',
      error: { message: err?.message || 'Cryptographic operation failed', code: err?.code || null }
    });
  }
};
