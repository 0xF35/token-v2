/**
 * Web Worker for non-blocking Token v2 Post-Quantum Cryptography.
 */
import {
  deriveIdentityToken,
  protectToken,
  unlockVault,
  derivePassword
} from './vault.js';
import { mlkem1024KeyGen, mlkem1024Encaps, mlkem1024Decaps } from './mlkem1024.js';

self.postMessage({ type: 'ready' });

self.onmessage = async (event) => {
  const { id, action, payload } = event.data;
  const onProgress = (percent, stage) => {
    self.postMessage({ id, type: 'progress', percent, stage });
  };

  try {
    let result;
    if (action === 'ping') {
      result = true;
    } else if (action === 'deriveIdentity') {
      const { firstName, lastName, secret } = payload;
      result = await deriveIdentityToken(firstName, lastName, secret, onProgress);
    } else if (action === 'protectToken') {
      const { tokenBytes, masterPassword } = payload;
      result = await protectToken(new Uint8Array(tokenBytes), masterPassword, onProgress);
    } else if (action === 'unlockVault') {
      const { vault, masterPassword } = payload;
      result = await unlockVault(vault, masterPassword, onProgress);
    } else if (action === 'derivePassword') {
      const { tokenBytes, options } = payload;
      result = derivePassword(new Uint8Array(tokenBytes), options);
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
      dk.fill(0);
      ss.fill(0);
      ss2.fill(0);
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
