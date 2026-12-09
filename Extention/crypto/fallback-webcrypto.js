/**
 * Pure-JS Fallback for WebCrypto PBKDF2-HMAC-SHA512 and AES-256-GCM.
 * Used ONLY when `globalThis.crypto.subtle` is unavailable (e.g. non-HTTPS LAN previews
 * on mobile Safari or restricted Worker scopes).
 * Produces byte-for-byte identical output to WebCrypto SubtleCrypto.
 */
import { secureWipe } from './keccak.js';

// --- SHA-512 (64-bit hi/lo Uint32) ---

const K512_HI = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  0xca273ece, 0xd186b8c7, 0xeada7dd6, 0xf57d4f7f, 0x06f067aa, 0x0a637dc5, 0x113f9804, 0x1b710b35,
  0x28db77f5, 0x32caab7b, 0x3c9ebe0a, 0x431d67c4, 0x4cc5d4be, 0x597f299c, 0x5fcb6fab, 0x6c44198c
]);

const K512_LO = new Uint32Array([
  0xd728ae22, 0x23ef65cd, 0xec4d3b2f, 0x8189dbbc, 0xf348b538, 0xb605d019, 0xaf194f9b, 0xda6d8118,
  0xa3030242, 0x45706fbe, 0x4ee4b28c, 0xd5ffb4e2, 0xf27b896f, 0x3b1696b1, 0x25c71235, 0xcf692694,
  0x9ef14ad2, 0x384f25e3, 0x8b8cd5b5, 0x77ac9c65, 0x592b0275, 0x6ea6e483, 0xbd41fbd4, 0x831153b5,
  0xee66dfab, 0x2db43210, 0x98fb213f, 0xbeef0ee4, 0x3da88fc2, 0x930aa725, 0xe003826f, 0x0a0e6e70,
  0x46d22ffc, 0x5c26c926, 0x5ac42aed, 0x9d95b3df, 0x8baf63de, 0x3c77b2a8, 0x47edaee6, 0x1482353b,
  0x4cf10364, 0xbc423001, 0xd0f89791, 0x0654be30, 0xd6ef5218, 0x5565a910, 0x5771202a, 0x32bbd1b8,
  0xb8d2d0c8, 0x5141ab53, 0xdf8eeb99, 0xe19b48a8, 0xc5c95a63, 0xe3418acb, 0x7763e373, 0xd6b2b8a3,
  0x5defb2fc, 0x43172f60, 0xa1f0ab72, 0x1a6439ec, 0x23631e28, 0xde82bde9, 0xb2c67915, 0xe372532b,
  0xea26619c, 0x21c0c207, 0xcde0eb1e, 0xee6ed178, 0x72176fba, 0xa2c898a6, 0xbef90dae, 0x131c471b,
  0x23047d84, 0x40c72493, 0x15c9bebc, 0x9c100d4c, 0xcb3e42b6, 0xfc657e2a, 0x3ad6faec, 0x4a475817
]);

const H512_INIT_HI = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
]);
const H512_INIT_LO = new Uint32Array([
  0xf3bcc908, 0x84caa73b, 0xfe94f82b, 0x5f1d36f1, 0xade682d1, 0x2b3e6c1f, 0xfb41bd6b, 0x137e2179
]);

const W_HI = new Uint32Array(80);
const W_LO = new Uint32Array(80);

function sha512Compress(hHi, hLo, block, off) {
  for (let i = 0; i < 16; i++) {
    const o = off + i * 8;
    W_HI[i] = (block[o] << 24) | (block[o + 1] << 16) | (block[o + 2] << 8) | block[o + 3];
    W_LO[i] = (block[o + 4] << 24) | (block[o + 5] << 16) | (block[o + 6] << 8) | block[o + 7];
  }
  for (let i = 16; i < 80; i++) {
    const xh = W_HI[i - 15], xl = W_LO[i - 15];
    const yh = W_HI[i - 2], yl = W_LO[i - 2];

    // s0 = rotr(1) ^ rotr(8) ^ shr(7)
    const s0h = ((xh >>> 1) | (xl << 31)) ^ ((xh >>> 8) | (xl << 24)) ^ (xh >>> 7);
    const s0l = ((xl >>> 1) | (xh << 31)) ^ ((xl >>> 8) | (xh << 24)) ^ ((xl >>> 7) | (xh << 25));

    // s1 = rotr(19) ^ rotr(61) ^ shr(6)
    const s1h = ((yh >>> 19) | (yl << 13)) ^ ((yl >>> 29) | (yh << 3)) ^ (yh >>> 6);
    const s1l = ((yl >>> 19) | (yh << 13)) ^ ((yh >>> 29) | (yl << 3)) ^ ((yl >>> 6) | (yh << 26));

    let t = (W_LO[i - 16] >>> 0) + (s0l >>> 0);
    let lo = t | 0;
    let hi = (W_HI[i - 16] + s0h + (t > 0xffffffff ? 1 : 0)) | 0;
    t = (lo >>> 0) + (W_LO[i - 7] >>> 0);
    lo = t | 0;
    hi = (hi + W_HI[i - 7] + (t > 0xffffffff ? 1 : 0)) | 0;
    t = (lo >>> 0) + (s1l >>> 0);
    W_LO[i] = t | 0;
    W_HI[i] = (hi + s1h + (t > 0xffffffff ? 1 : 0)) | 0;
  }

  let ah = hHi[0], al = hLo[0];
  let bh = hHi[1], bl = hLo[1];
  let ch = hHi[2], cl = hLo[2];
  let dh = hHi[3], dl = hLo[3];
  let eh = hHi[4], el = hLo[4];
  let fh = hHi[5], fl = hLo[5];
  let gh = hHi[6], gl = hLo[6];
  let hh = hHi[7], hl = hLo[7];

  for (let i = 0; i < 80; i++) {
    // S1 = rotr(14) ^ rotr(18) ^ rotr(41)
    const S1h = ((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23));
    const S1l = ((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23));

    const chh = (eh & fh) ^ (~eh & gh);
    const chl = (el & fl) ^ (~el & gl);

    let t = (hl >>> 0) + (S1l >>> 0);
    let t1l = t | 0;
    let t1h = (hh + S1h + (t > 0xffffffff ? 1 : 0)) | 0;
    t = (t1l >>> 0) + (chl >>> 0);
    t1l = t | 0;
    t1h = (t1h + chh + (t > 0xffffffff ? 1 : 0)) | 0;
    t = (t1l >>> 0) + (K512_LO[i] >>> 0);
    t1l = t | 0;
    t1h = (t1h + K512_HI[i] + (t > 0xffffffff ? 1 : 0)) | 0;
    t = (t1l >>> 0) + (W_LO[i] >>> 0);
    t1l = t | 0;
    t1h = (t1h + W_HI[i] + (t > 0xffffffff ? 1 : 0)) | 0;

    // S0 = rotr(28) ^ rotr(34) ^ rotr(39)
    const S0h = ((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25));
    const S0l = ((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25));

    const majh = (ah & bh) ^ (ah & ch) ^ (bh & ch);
    const majl = (al & bl) ^ (al & cl) ^ (bl & cl);

    t = (S0l >>> 0) + (majl >>> 0);
    const t2l = t | 0;
    const t2h = (S0h + majh + (t > 0xffffffff ? 1 : 0)) | 0;

    hh = gh; hl = gl;
    gh = fh; gl = fl;
    fh = eh; fl = el;
    t = (dl >>> 0) + (t1l >>> 0);
    el = t | 0;
    eh = (dh + t1h + (t > 0xffffffff ? 1 : 0)) | 0;
    dh = ch; dl = cl;
    ch = bh; cl = bl;
    bh = ah; bl = al;
    t = (t1l >>> 0) + (t2l >>> 0);
    al = t | 0;
    ah = (t1h + t2h + (t > 0xffffffff ? 1 : 0)) | 0;
  }

  const add = (idx, hi, lo) => {
    const t = (hLo[idx] >>> 0) + (lo >>> 0);
    hLo[idx] = t | 0;
    hHi[idx] = (hHi[idx] + hi + (t > 0xffffffff ? 1 : 0)) | 0;
  };
  add(0, ah, al); add(1, bh, bl); add(2, ch, cl); add(3, dh, dl);
  add(4, eh, el); add(5, fh, fl); add(6, gh, gl); add(7, hh, hl);
}

export function sha512(input) {
  const len = input.length;
  const totalBlocks = Math.ceil((len + 17) / 128);
  const padded = new Uint8Array(totalBlocks * 128);
  padded.set(input, 0);
  padded[len] = 0x80;
  const bitLen = len * 8;
  const hiBits = Math.floor(bitLen / 0x100000000);
  const loBits = bitLen >>> 0;
  const end = padded.length;
  padded[end - 8] = (hiBits >>> 24) & 0xff;
  padded[end - 7] = (hiBits >>> 16) & 0xff;
  padded[end - 6] = (hiBits >>> 8) & 0xff;
  padded[end - 5] = hiBits & 0xff;
  padded[end - 4] = (loBits >>> 24) & 0xff;
  padded[end - 3] = (loBits >>> 16) & 0xff;
  padded[end - 2] = (loBits >>> 8) & 0xff;
  padded[end - 1] = loBits & 0xff;

  const hHi = new Uint32Array(H512_INIT_HI);
  const hLo = new Uint32Array(H512_INIT_LO);
  for (let off = 0; off < padded.length; off += 128) {
    sha512Compress(hHi, hLo, padded, off);
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 8; i++) {
    const o = i * 8;
    out[o] = (hHi[i] >>> 24) & 0xff;
    out[o + 1] = (hHi[i] >>> 16) & 0xff;
    out[o + 2] = (hHi[i] >>> 8) & 0xff;
    out[o + 3] = hHi[i] & 0xff;
    out[o + 4] = (hLo[i] >>> 24) & 0xff;
    out[o + 5] = (hLo[i] >>> 16) & 0xff;
    out[o + 6] = (hLo[i] >>> 8) & 0xff;
    out[o + 7] = hLo[i] & 0xff;
  }
  return out;
}

class HmacSha512Context {
  constructor(keyBytes) {
    let k = keyBytes;
    if (k.length > 128) k = sha512(k);
    const ipad = new Uint8Array(128);
    const opad = new Uint8Array(128);
    ipad.fill(0x36);
    opad.fill(0x5c);
    for (let i = 0; i < k.length; i++) {
      ipad[i] ^= k[i];
      opad[i] ^= k[i];
    }
    this.iHi = new Uint32Array(H512_INIT_HI);
    this.iLo = new Uint32Array(H512_INIT_LO);
    sha512Compress(this.iHi, this.iLo, ipad, 0);

    this.oHi = new Uint32Array(H512_INIT_HI);
    this.oLo = new Uint32Array(H512_INIT_LO);
    sha512Compress(this.oHi, this.oLo, opad, 0);

    // Scratch 128-byte block for fast 64-byte MAC iterations (total msg = 128 + 64 = 192 bytes)
    this.innerBlock = new Uint8Array(128);
    this.outerBlock = new Uint8Array(128);
    this.innerBlock[64] = 0x80;
    // Bit length = (128 + 64) * 8 = 1536 = 0x0600
    this.innerBlock[126] = 0x06;
    this.outerBlock[64] = 0x80;
    this.outerBlock[126] = 0x06;

    this.workHi = new Uint32Array(8);
    this.workLo = new Uint32Array(8);
  }

  mac64(msg64, out64) {
    this.workHi.set(this.iHi);
    this.workLo.set(this.iLo);
    this.innerBlock.set(msg64, 0);
    sha512Compress(this.workHi, this.workLo, this.innerBlock, 0);

    for (let i = 0; i < 8; i++) {
      const o = i * 8;
      this.outerBlock[o] = (this.workHi[i] >>> 24) & 0xff;
      this.outerBlock[o + 1] = (this.workHi[i] >>> 16) & 0xff;
      this.outerBlock[o + 2] = (this.workHi[i] >>> 8) & 0xff;
      this.outerBlock[o + 3] = this.workHi[i] & 0xff;
      this.outerBlock[o + 4] = (this.workLo[i] >>> 24) & 0xff;
      this.outerBlock[o + 5] = (this.workLo[i] >>> 16) & 0xff;
      this.outerBlock[o + 6] = (this.workLo[i] >>> 8) & 0xff;
      this.outerBlock[o + 7] = this.workLo[i] & 0xff;
    }

    this.workHi.set(this.oHi);
    this.workLo.set(this.oLo);
    sha512Compress(this.workHi, this.workLo, this.outerBlock, 0);

    for (let i = 0; i < 8; i++) {
      const o = i * 8;
      out64[o] = (this.workHi[i] >>> 24) & 0xff;
      out64[o + 1] = (this.workHi[i] >>> 16) & 0xff;
      out64[o + 2] = (this.workHi[i] >>> 8) & 0xff;
      out64[o + 3] = this.workHi[i] & 0xff;
      out64[o + 4] = (this.workLo[i] >>> 24) & 0xff;
      out64[o + 5] = (this.workLo[i] >>> 16) & 0xff;
      out64[o + 6] = (this.workLo[i] >>> 8) & 0xff;
      out64[o + 7] = this.workLo[i] & 0xff;
    }
  }

  macArbitrary(msg) {
    const paddedLen = Math.ceil((msg.length + 17) / 128) * 128;
    const buf = new Uint8Array(paddedLen);
    buf.set(msg, 0);
    buf[msg.length] = 0x80;
    const bitLen = (128 + msg.length) * 8;
    const hiBits = Math.floor(bitLen / 0x100000000);
    const loBits = bitLen >>> 0;
    buf[paddedLen - 8] = (hiBits >>> 24) & 0xff;
    buf[paddedLen - 7] = (hiBits >>> 16) & 0xff;
    buf[paddedLen - 6] = (hiBits >>> 8) & 0xff;
    buf[paddedLen - 5] = hiBits & 0xff;
    buf[paddedLen - 4] = (loBits >>> 24) & 0xff;
    buf[paddedLen - 3] = (loBits >>> 16) & 0xff;
    buf[paddedLen - 2] = (loBits >>> 8) & 0xff;
    buf[paddedLen - 1] = loBits & 0xff;

    this.workHi.set(this.iHi);
    this.workLo.set(this.iLo);
    for (let off = 0; off < paddedLen; off += 128) {
      sha512Compress(this.workHi, this.workLo, buf, off);
    }

    for (let i = 0; i < 8; i++) {
      const o = i * 8;
      this.outerBlock[o] = (this.workHi[i] >>> 24) & 0xff;
      this.outerBlock[o + 1] = (this.workHi[i] >>> 16) & 0xff;
      this.outerBlock[o + 2] = (this.workHi[i] >>> 8) & 0xff;
      this.outerBlock[o + 3] = this.workHi[i] & 0xff;
      this.outerBlock[o + 4] = (this.workLo[i] >>> 24) & 0xff;
      this.outerBlock[o + 5] = (this.workLo[i] >>> 16) & 0xff;
      this.outerBlock[o + 6] = (this.workLo[i] >>> 8) & 0xff;
      this.outerBlock[o + 7] = this.workLo[i] & 0xff;
    }

    this.workHi.set(this.oHi);
    this.workLo.set(this.oLo);
    sha512Compress(this.workHi, this.workLo, this.outerBlock, 0);

    const out = new Uint8Array(64);
    for (let i = 0; i < 8; i++) {
      const o = i * 8;
      out[o] = (this.workHi[i] >>> 24) & 0xff;
      out[o + 1] = (this.workHi[i] >>> 16) & 0xff;
      out[o + 2] = (this.workHi[i] >>> 8) & 0xff;
      out[o + 3] = this.workHi[i] & 0xff;
      out[o + 4] = (this.workLo[i] >>> 24) & 0xff;
      out[o + 5] = (this.workLo[i] >>> 16) & 0xff;
      out[o + 6] = (this.workLo[i] >>> 8) & 0xff;
      out[o + 7] = this.workLo[i] & 0xff;
    }
    return out;
  }
}

function yieldEventLoop() {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

export async function pbkdf2Sha512Fallback(
  passwordBytes,
  saltBytes,
  iterations,
  outBytes = 64,
  onProgressFraction = null
) {
  const ctx = new HmacSha512Context(passwordBytes);
  const blockCount = Math.ceil(outBytes / 64);
  const out = new Uint8Array(outBytes);
  const saltBlock = new Uint8Array(saltBytes.length + 4);
  saltBlock.set(saltBytes, 0);
  const u = new Uint8Array(64);
  const t = new Uint8Array(64);

  for (let b = 1; b <= blockCount; b++) {
    saltBlock[saltBytes.length] = (b >>> 24) & 0xff;
    saltBlock[saltBytes.length + 1] = (b >>> 16) & 0xff;
    saltBlock[saltBytes.length + 2] = (b >>> 8) & 0xff;
    saltBlock[saltBytes.length + 3] = b & 0xff;

    const u1 = ctx.macArbitrary(saltBlock);
    u.set(u1);
    t.set(u1);

    for (let i = 1; i < iterations; i++) {
      ctx.mac64(u, u);
      for (let j = 0; j < 64; j++) t[j] ^= u[j];
      if ((i & 0x3fff) === 0) {
        onProgressFraction?.(((b - 1) + i / iterations) / blockCount);
        await yieldEventLoop();
      }
    }

    const offset = (b - 1) * 64;
    const take = Math.min(64, outBytes - offset);
    out.set(t.subarray(0, take), offset);
  }
  secureWipe(u, t, saltBlock, ctx.iHi, ctx.iLo, ctx.oHi, ctx.oLo, ctx.workHi, ctx.workLo, ctx.innerBlock, ctx.outerBlock, W_HI, W_LO);
  onProgressFraction?.(1);
  return out;
}

// --- AES-256-GCM (NIST FIPS 197 + SP 800-38D) ---

const SBOX = new Uint8Array([
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
]);

const RCON = new Uint8Array([0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]);

function xtime(x) {
  return ((x << 1) ^ ((x & 0x80) ? 0x1b : 0)) & 0xff;
}

function expandAes256Key(key) {
  const rk = new Uint8Array(240);
  rk.set(key, 0);
  let bytesGen = 32;
  let rconIdx = 0;
  const tmp = new Uint8Array(4);

  while (bytesGen < 240) {
    tmp[0] = rk[bytesGen - 4];
    tmp[1] = rk[bytesGen - 3];
    tmp[2] = rk[bytesGen - 2];
    tmp[3] = rk[bytesGen - 1];

    if (bytesGen % 32 === 0) {
      const t0 = SBOX[tmp[1]] ^ RCON[rconIdx++];
      tmp[1] = SBOX[tmp[2]];
      tmp[2] = SBOX[tmp[3]];
      tmp[3] = SBOX[tmp[0]];
      tmp[0] = t0;
    } else if (bytesGen % 32 === 16) {
      tmp[0] = SBOX[tmp[0]];
      tmp[1] = SBOX[tmp[1]];
      tmp[2] = SBOX[tmp[2]];
      tmp[3] = SBOX[tmp[3]];
    }

    for (let i = 0; i < 4; i++) {
      rk[bytesGen] = rk[bytesGen - 32] ^ tmp[i];
      bytesGen++;
    }
  }
  return rk;
}

function aes256EncryptBlock(rk, inp, out) {
  const s = new Uint8Array(inp);
  for (let i = 0; i < 16; i++) s[i] ^= rk[i];

  for (let round = 1; round <= 14; round++) {
    for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];

    // ShiftRows
    let t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
    t = s[2]; s[2] = s[10]; s[10] = t;
    t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

    if (round < 14) {
      for (let c = 0; c < 16; c += 4) {
        const a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3];
        const xorAll = a0 ^ a1 ^ a2 ^ a3;
        s[c] = a0 ^ xorAll ^ xtime(a0 ^ a1);
        s[c + 1] = a1 ^ xorAll ^ xtime(a1 ^ a2);
        s[c + 2] = a2 ^ xorAll ^ xtime(a2 ^ a3);
        s[c + 3] = a3 ^ xorAll ^ xtime(a3 ^ a0);
      }
    }

    const rOff = round * 16;
    for (let i = 0; i < 16; i++) s[i] ^= rk[rOff + i];
  }
  out.set(s);
}

function ghashMul(x, h) {
  const z = new Uint8Array(16);
  const v = new Uint8Array(h);

  for (let i = 0; i < 16; i++) {
    const byte = x[i];
    for (let bit = 7; bit >= 0; bit--) {
      if ((byte >>> bit) & 1) {
        for (let k = 0; k < 16; k++) z[k] ^= v[k];
      }
      const lsb = v[15] & 1;
      for (let k = 15; k > 0; k--) {
        v[k] = (v[k] >>> 1) | ((v[k - 1] & 1) << 7);
      }
      v[0] >>>= 1;
      if (lsb) v[0] ^= 0xe1;
    }
  }
  return z;
}

function ghash(h, aad, ct) {
  let y = new Uint8Array(16);
  const absorbPadded = (data) => {
    for (let off = 0; off < data.length; off += 16) {
      const blk = new Uint8Array(16);
      const take = Math.min(16, data.length - off);
      blk.set(data.subarray(off, off + take), 0);
      for (let i = 0; i < 16; i++) y[i] ^= blk[i];
      y = ghashMul(y, h);
    }
  };
  if (aad.length > 0) absorbPadded(aad);
  if (ct.length > 0) absorbPadded(ct);

  const lenBlk = new Uint8Array(16);
  const aadBits = aad.length * 8;
  const ctBits = ct.length * 8;
  const aadHi = Math.floor(aadBits / 0x100000000);
  const aadLo = aadBits >>> 0;
  const ctHi = Math.floor(ctBits / 0x100000000);
  const ctLo = ctBits >>> 0;
  lenBlk[0] = (aadHi >>> 24) & 0xff; lenBlk[1] = (aadHi >>> 16) & 0xff;
  lenBlk[2] = (aadHi >>> 8) & 0xff; lenBlk[3] = aadHi & 0xff;
  lenBlk[4] = (aadLo >>> 24) & 0xff; lenBlk[5] = (aadLo >>> 16) & 0xff;
  lenBlk[6] = (aadLo >>> 8) & 0xff; lenBlk[7] = aadLo & 0xff;
  lenBlk[8] = (ctHi >>> 24) & 0xff; lenBlk[9] = (ctHi >>> 16) & 0xff;
  lenBlk[10] = (ctHi >>> 8) & 0xff; lenBlk[11] = ctHi & 0xff;
  lenBlk[12] = (ctLo >>> 24) & 0xff; lenBlk[13] = (ctLo >>> 16) & 0xff;
  lenBlk[14] = (ctLo >>> 8) & 0xff; lenBlk[15] = ctLo & 0xff;

  for (let i = 0; i < 16; i++) y[i] ^= lenBlk[i];
  return ghashMul(y, h);
}

function inc32(cb) {
  for (let i = 15; i >= 12; i--) {
    cb[i] = (cb[i] + 1) & 0xff;
    if (cb[i] !== 0) break;
  }
}

export function aes256GcmEncryptFallback(keyBytes, iv12, plaintext, aadBytes) {
  const rk = expandAes256Key(keyBytes);
  const h = new Uint8Array(16);
  aes256EncryptBlock(rk, new Uint8Array(16), h);

  const j0 = new Uint8Array(16);
  j0.set(iv12, 0);
  j0[15] = 1;

  const cb = new Uint8Array(j0);
  const ct = new Uint8Array(plaintext.length);
  const ks = new Uint8Array(16);

  for (let off = 0; off < plaintext.length; off += 16) {
    inc32(cb);
    aes256EncryptBlock(rk, cb, ks);
    const take = Math.min(16, plaintext.length - off);
    for (let i = 0; i < take; i++) {
      ct[off + i] = plaintext[off + i] ^ ks[i];
    }
  }

  const s = ghash(h, aadBytes, ct);
  const tag = new Uint8Array(16);
  aes256EncryptBlock(rk, j0, tag);
  for (let i = 0; i < 16; i++) tag[i] ^= s[i];

  const out = new Uint8Array(ct.length + 16);
  out.set(ct, 0);
  out.set(tag, ct.length);
  secureWipe(rk, h, j0, cb, ks, s, tag);
  return out;
}

export function aes256GcmDecryptFallback(keyBytes, iv12, ctWithTag, aadBytes) {
  if (ctWithTag.length < 16) throw new Error('Invalid AES-GCM ciphertext');
  const ctLen = ctWithTag.length - 16;
  const ct = ctWithTag.subarray(0, ctLen);
  const tag = ctWithTag.subarray(ctLen);

  const rk = expandAes256Key(keyBytes);
  const h = new Uint8Array(16);
  aes256EncryptBlock(rk, new Uint8Array(16), h);

  const j0 = new Uint8Array(16);
  j0.set(iv12, 0);
  j0[15] = 1;

  const s = ghash(h, aadBytes, ct);
  const expectedTag = new Uint8Array(16);
  aes256EncryptBlock(rk, j0, expectedTag);
  let diff = 0;
  for (let i = 0; i < 16; i++) {
    diff |= tag[i] ^ (expectedTag[i] ^ s[i]);
  }
  if (diff !== 0) {
    secureWipe(rk, h, j0, s, expectedTag);
    throw new Error('AES-GCM authentication failed');
  }

  const cb = new Uint8Array(j0);
  const pt = new Uint8Array(ctLen);
  const ks = new Uint8Array(16);
  for (let off = 0; off < ctLen; off += 16) {
    inc32(cb);
    aes256EncryptBlock(rk, cb, ks);
    const take = Math.min(16, ctLen - off);
    for (let i = 0; i < take; i++) {
      pt[off + i] = ct[off + i] ^ ks[i];
    }
  }
  secureWipe(rk, h, j0, s, expectedTag, cb, ks);
  return pt;
}
