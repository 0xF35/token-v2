/**
 * NIST FIPS 203 ML-KEM-1024 (Post-Quantum Module-Lattice Key Encapsulation Mechanism)
 * Security Category 5 (256-bit post-quantum security).
 * Pure ES module implementation using FIPS 202 primitives (SHA3-256, SHA3-512, SHAKE128, SHAKE256).
 */

import { sha3_256, sha3_512, shake256, KeccakSponge, secureWipe } from './keccak.js';

const Q = 3329;
const N = 256;
const K = 4;
const DU = 11;
const DV = 5;
const INV_128 = 3303; // 128^-1 mod 3329

export const MLKEM1024_EK_BYTES = 384 * K + 32; // 1568
export const MLKEM1024_DK_BYTES = 768 * K + 96; // 3168
export const MLKEM1024_CT_BYTES = 32 * (DU * K + DV); // 1568
export const MLKEM1024_SS_BYTES = 32;

function bitRev7(x) {
  let r = 0;
  for (let i = 0; i < 7; i++) {
    r = (r << 1) | ((x >>> i) & 1);
  }
  return r;
}

function powMod(base, exp, mod) {
  let res = 1;
  let b = base % mod;
  let e = exp;
  while (e > 0) {
    if (e & 1) res = (res * b) % mod;
    b = (b * b) % mod;
    e >>>= 1;
  }
  return res;
}

const ZETAS = new Int32Array(128);
const GAMMAS = new Int32Array(128);
for (let i = 0; i < 128; i++) {
  const br = bitRev7(i);
  ZETAS[i] = powMod(17, br, Q);
  GAMMAS[i] = powMod(17, 2 * br + 1, Q);
}

function modQ(x) {
  const r = x % Q;
  return r < 0 ? r + Q : r;
}

function ntt(poly) {
  const f = new Int32Array(poly);
  let i = 1;
  for (let len = 128; len >= 2; len >>>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS[i++];
      for (let j = start; j < start + len; j++) {
        const t = (zeta * f[j + len]) % Q;
        let sub = f[j] - t;
        if (sub < 0) sub += Q;
        f[j + len] = sub;
        let add = f[j] + t;
        if (add >= Q) add -= Q;
        f[j] = add;
      }
    }
  }
  return f;
}

function invNtt(poly) {
  const f = new Int32Array(poly);
  let i = 127;
  for (let len = 2; len <= 128; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS[i--];
      for (let j = start; j < start + len; j++) {
        const t = f[j];
        let add = t + f[j + len];
        if (add >= Q) add -= Q;
        f[j] = add;
        let diff = f[j + len] - t;
        if (diff < 0) diff += Q;
        f[j + len] = (zeta * diff) % Q;
      }
    }
  }
  for (let j = 0; j < N; j++) {
    f[j] = (f[j] * INV_128) % Q;
  }
  return f;
}

function multiplyNtts(f, g) {
  const c = new Int32Array(N);
  for (let i = 0; i < 128; i++) {
    const a0 = f[2 * i];
    const a1 = f[2 * i + 1];
    const b0 = g[2 * i];
    const b1 = g[2 * i + 1];
    const gamma = GAMMAS[i];
    c[2 * i] = (a0 * b0 + ((a1 * b1) % Q) * gamma) % Q;
    c[2 * i + 1] = (a0 * b1 + a1 * b0) % Q;
  }
  return c;
}

function polyAdd(a, b) {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    const s = a[i] + b[i];
    out[i] = s >= Q ? s - Q : s;
  }
  return out;
}

function polySub(a, b) {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    const d = a[i] - b[i];
    out[i] = d < 0 ? d + Q : d;
  }
  return out;
}

function compress(x, d) {
  const pow2d = 1 << d;
  return Math.floor((x * pow2d + 1664) / Q) & (pow2d - 1);
}

function decompress(y, d) {
  return (Q * y + (1 << (d - 1))) >>> d;
}

function byteEncode(coeffs, d) {
  const out = new Uint8Array(32 * d);
  let bitPos = 0;
  for (let i = 0; i < N; i++) {
    let val = coeffs[i];
    for (let b = 0; b < d; b++) {
      if ((val >>> b) & 1) {
        out[bitPos >>> 3] |= 1 << (bitPos & 7);
      }
      bitPos++;
    }
  }
  return out;
}

function byteDecode(bytes, d, checkRange = false) {
  const coeffs = new Int32Array(N);
  let bitPos = 0;
  for (let i = 0; i < N; i++) {
    let val = 0;
    for (let b = 0; b < d; b++) {
      const bit = (bytes[bitPos >>> 3] >>> (bitPos & 7)) & 1;
      val |= bit << b;
      bitPos++;
    }
    if (checkRange && val >= Q) {
      throw new Error('Invalid ML-KEM-1024 public key: coefficient >= q');
    }
    coeffs[i] = val;
  }
  return coeffs;
}

function sampleNtt(rho, j, i) {
  const sponge = new KeccakSponge(168, 0x1f);
  const seed = new Uint8Array(34);
  seed.set(rho, 0);
  seed[32] = j;
  seed[33] = i;
  sponge.absorb(seed);

  const a = new Int32Array(N);
  let idx = 0;
  while (idx < N) {
    const buf = sponge.squeeze(3);
    const d1 = buf[0] + 256 * (buf[1] & 0x0f);
    const d2 = (buf[1] >>> 4) + 16 * buf[2];
    if (d1 < Q) a[idx++] = d1;
    if (d2 < Q && idx < N) a[idx++] = d2;
  }
  sponge.wipe();
  return a;
}

function prfEta2(sigma, nByte) {
  const input = new Uint8Array(33);
  input.set(sigma, 0);
  input[32] = nByte;
  return shake256(input, 128);
}

function samplePolyCbd2(bytes) {
  const f = new Int32Array(N);
  for (let i = 0; i < 64; i++) {
    const t =
      bytes[2 * i] |
      (bytes[2 * i + 1] << 8);
    for (let j = 0; j < 4; j++) {
      const nibble = (t >>> (4 * j)) & 0x0f;
      const a = (nibble & 1) + ((nibble >>> 1) & 1);
      const b = ((nibble >>> 2) & 1) + ((nibble >>> 3) & 1);
      f[4 * i + j] = modQ(a - b);
    }
  }
  return f;
}

function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function kpkeKeyGen(d) {
  const gInput = new Uint8Array(33);
  gInput.set(d, 0);
  gInput[32] = K;
  const gOut = sha3_512(gInput);
  const rho = gOut.subarray(0, 32);
  const sigma = gOut.subarray(32, 64);

  const A = Array.from({ length: K }, (_, i) =>
    Array.from({ length: K }, (_, j) => sampleNtt(rho, j, i))
  );

  let nCtr = 0;
  const s = Array.from({ length: K }, () => samplePolyCbd2(prfEta2(sigma, nCtr++)));
  const e = Array.from({ length: K }, () => samplePolyCbd2(prfEta2(sigma, nCtr++)));

  const sHat = s.map(ntt);
  const eHat = e.map(ntt);

  const tHat = Array.from({ length: K }, (_, i) => {
    let acc = new Int32Array(N);
    for (let j = 0; j < K; j++) {
      acc = polyAdd(acc, multiplyNtts(A[i][j], sHat[j]));
    }
    return polyAdd(acc, eHat[i]);
  });

  const ekParts = tHat.map((p) => byteEncode(p, 12));
  ekParts.push(new Uint8Array(rho));
  const ekPke = concatBytes(...ekParts);
  const dkPke = concatBytes(...sHat.map((p) => byteEncode(p, 12)));

  secureWipe(gInput, gOut, ...s, ...e, ...sHat, ...eHat);
  return { ekPke, dkPke };
}

function kpkeEncrypt(ekPke, m, r) {
  const tHat = [];
  for (let i = 0; i < K; i++) {
    tHat.push(byteDecode(ekPke.subarray(i * 384, (i + 1) * 384), 12, true));
  }
  const rho = ekPke.subarray(384 * K, 384 * K + 32);

  const AT = Array.from({ length: K }, (_, i) =>
    Array.from({ length: K }, (_, j) => sampleNtt(rho, i, j))
  );

  let nCtr = 0;
  const rVec = Array.from({ length: K }, () => samplePolyCbd2(prfEta2(r, nCtr++)));
  const e1 = Array.from({ length: K }, () => samplePolyCbd2(prfEta2(r, nCtr++)));
  const e2 = samplePolyCbd2(prfEta2(r, nCtr++));

  const rHat = rVec.map(ntt);

  const u = Array.from({ length: K }, (_, i) => {
    let acc = new Int32Array(N);
    for (let j = 0; j < K; j++) {
      acc = polyAdd(acc, multiplyNtts(AT[i][j], rHat[j]));
    }
    return polyAdd(invNtt(acc), e1[i]);
  });

  const muDecoded = byteDecode(m, 1);
  const mu = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    mu[i] = decompress(muDecoded[i], 1);
  }

  let vAcc = new Int32Array(N);
  for (let j = 0; j < K; j++) {
    vAcc = polyAdd(vAcc, multiplyNtts(tHat[j], rHat[j]));
  }
  const v = polyAdd(polyAdd(invNtt(vAcc), e2), mu);

  const c1Parts = u.map((poly) => {
    const comp = new Int32Array(N);
    for (let i = 0; i < N; i++) comp[i] = compress(poly[i], DU);
    return byteEncode(comp, DU);
  });

  const vComp = new Int32Array(N);
  for (let i = 0; i < N; i++) vComp[i] = compress(v[i], DV);
  const c2 = byteEncode(vComp, DV);

  return concatBytes(...c1Parts, c2);
}

function kpkeDecrypt(dkPke, ct) {
  const c1Len = 32 * DU * K;
  const c1 = ct.subarray(0, c1Len);
  const c2 = ct.subarray(c1Len);

  const u = [];
  const uStep = 32 * DU;
  for (let i = 0; i < K; i++) {
    const dec = byteDecode(c1.subarray(i * uStep, (i + 1) * uStep), DU);
    const poly = new Int32Array(N);
    for (let j = 0; j < N; j++) poly[j] = decompress(dec[j], DU);
    u.push(poly);
  }

  const vDec = byteDecode(c2, DV);
  const v = new Int32Array(N);
  for (let i = 0; i < N; i++) v[i] = decompress(vDec[i], DV);

  const sHat = [];
  for (let i = 0; i < K; i++) {
    sHat.push(byteDecode(dkPke.subarray(i * 384, (i + 1) * 384), 12));
  }

  let acc = new Int32Array(N);
  for (let i = 0; i < K; i++) {
    acc = polyAdd(acc, multiplyNtts(sHat[i], ntt(u[i])));
  }
  const w = polySub(v, invNtt(acc));

  const mComp = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    mComp[i] = compress(w[i], 1);
  }
  return byteEncode(mComp, 1);
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function constantTimeSelect(cond, ifTrue, ifFalse) {
  const mask = cond ? 0xff : 0x00;
  const out = new Uint8Array(ifTrue.length);
  for (let i = 0; i < out.length; i++) {
    out[i] = (ifTrue[i] & mask) | (ifFalse[i] & (~mask & 0xff));
  }
  return out;
}

function getRandomBytes(len) {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/**
 * Deterministic ML-KEM-1024 KeyGen from 32-byte `d` and 32-byte `z` seeds (FIPS 203 Alg 16).
 * @param {Uint8Array} d
 * @param {Uint8Array} z
 * @returns {{ ek: Uint8Array, dk: Uint8Array }}
 */
export function mlkem1024KeyGenInternal(d, z) {
  if (d.length !== 32 || z.length !== 32) {
    throw new Error('ML-KEM-1024 seeds d and z must be 32 bytes each');
  }
  const { ekPke, dkPke } = kpkeKeyGen(d);
  const hEk = sha3_256(ekPke);
  const dk = concatBytes(dkPke, ekPke, hEk, z);
  return { ek: ekPke, dk };
}

/**
 * Generate a fresh ML-KEM-1024 keypair using CSPRNG (FIPS 203 Alg 19).
 * @returns {{ ek: Uint8Array, dk: Uint8Array }}
 */
export function mlkem1024KeyGen() {
  const d = getRandomBytes(32);
  const z = getRandomBytes(32);
  const res = mlkem1024KeyGenInternal(d, z);
  secureWipe(d, z);
  return res;
}

/**
 * Deterministic ML-KEM-1024 Encapsulation given 32-byte randomness `m` (FIPS 203 Alg 17).
 * @param {Uint8Array} ek
 * @param {Uint8Array} m
 * @returns {{ ct: Uint8Array, ss: Uint8Array }}
 */
export function mlkem1024EncapsInternal(ek, m) {
  if (!(ek instanceof Uint8Array) || ek.length !== MLKEM1024_EK_BYTES) {
    throw new Error(`ML-KEM-1024 encapsulation key must be ${MLKEM1024_EK_BYTES} bytes`);
  }
  if (!(m instanceof Uint8Array) || m.length !== 32) {
    throw new Error('ML-KEM-1024 randomness m must be 32 bytes');
  }
  const hEk = sha3_256(ek);
  const kr = sha3_512(concatBytes(m, hEk));
  const ss = new Uint8Array(kr.subarray(0, 32));
  const r = kr.subarray(32, 64);
  const ct = kpkeEncrypt(ek, m, r);
  secureWipe(kr);
  return { ct, ss };
}

/**
 * ML-KEM-1024 Encapsulation using CSPRNG (FIPS 203 Alg 20).
 * @param {Uint8Array} ek
 * @returns {{ ct: Uint8Array, ss: Uint8Array }}
 */
export function mlkem1024Encaps(ek) {
  const m = getRandomBytes(32);
  const res = mlkem1024EncapsInternal(ek, m);
  secureWipe(m);
  return res;
}

/**
 * ML-KEM-1024 Decapsulation with implicit rejection (FIPS 203 Alg 18 / 21).
 * @param {Uint8Array} dk
 * @param {Uint8Array} ct
 * @returns {Uint8Array} 32-byte shared secret
 */
export function mlkem1024Decaps(dk, ct) {
  if (!(dk instanceof Uint8Array) || dk.length !== MLKEM1024_DK_BYTES) {
    throw new Error(`ML-KEM-1024 decapsulation key must be ${MLKEM1024_DK_BYTES} bytes`);
  }
  if (!(ct instanceof Uint8Array) || ct.length !== MLKEM1024_CT_BYTES) {
    throw new Error(`ML-KEM-1024 ciphertext must be ${MLKEM1024_CT_BYTES} bytes`);
  }
  const dkPke = dk.subarray(0, 1536);
  const ekPke = dk.subarray(1536, 3104);
  const h = dk.subarray(3104, 3136);
  const z = dk.subarray(3136, 3168);

  const mPrime = kpkeDecrypt(dkPke, ct);
  const krPrime = sha3_512(concatBytes(mPrime, h));
  const kPrime = krPrime.subarray(0, 32);
  const rPrime = krPrime.subarray(32, 64);

  const kBar = shake256(concatBytes(z, ct), 32);
  const ctPrime = kpkeEncrypt(ekPke, mPrime, rPrime);

  const ok = constantTimeEqual(ct, ctPrime);
  const ss = constantTimeSelect(ok, kPrime, kBar);

  secureWipe(mPrime, krPrime, kBar);
  return ss;
}
