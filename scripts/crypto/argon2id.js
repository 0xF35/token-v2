/**
 * Pure ES Module RFC 9106 Argon2id + BLAKE2b (64-bit hi/lo Uint32 arithmetic)
 * Verified against official RFC 9106 Section 5.3 Argon2id test vectors.
 */

const BLAKE2B_IV_LO = new Uint32Array([
  0xf3bcc908, 0x84caa73b, 0xfe94f82b, 0x5f1d36f1,
  0xade682d1, 0x2b3e6c1f, 0xfb41bd6b, 0x137e2179
]);

const BLAKE2B_IV_HI = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
]);

const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3]
];

const vLo = new Uint32Array(16);
const vHi = new Uint32Array(16);
const mLo = new Uint32Array(16);
const mHi = new Uint32Array(16);

function b2g(a, b, c, d, xLo, xHi, yLo, yHi) {
  let al = vLo[a], ah = vHi[a];
  let bl = vLo[b], bh = vHi[b];
  let cl = vLo[c], ch = vHi[c];
  let dl = vLo[d], dh = vHi[d];

  // a = a + b + x
  let t = (al >>> 0) + (bl >>> 0);
  al = t | 0;
  ah = (ah + bh + (t > 0xffffffff ? 1 : 0)) | 0;
  t = (al >>> 0) + (xLo >>> 0);
  al = t | 0;
  ah = (ah + xHi + (t > 0xffffffff ? 1 : 0)) | 0;

  // d = rotr(d ^ a, 32) -> swap hi/lo
  let tmp = dl ^ al;
  dl = dh ^ ah;
  dh = tmp;

  // c = c + d
  t = (cl >>> 0) + (dl >>> 0);
  cl = t | 0;
  ch = (ch + dh + (t > 0xffffffff ? 1 : 0)) | 0;

  // b = rotr(b ^ c, 24)
  let xl = bl ^ cl;
  let xh = bh ^ ch;
  bl = (xl >>> 24) | (xh << 8);
  bh = (xh >>> 24) | (xl << 8);

  // a = a + b + y
  t = (al >>> 0) + (bl >>> 0);
  al = t | 0;
  ah = (ah + bh + (t > 0xffffffff ? 1 : 0)) | 0;
  t = (al >>> 0) + (yLo >>> 0);
  al = t | 0;
  ah = (ah + yHi + (t > 0xffffffff ? 1 : 0)) | 0;

  // d = rotr(d ^ a, 16)
  xl = dl ^ al;
  xh = dh ^ ah;
  dl = (xl >>> 16) | (xh << 16);
  dh = (xh >>> 16) | (xl << 16);

  // c = c + d
  t = (cl >>> 0) + (dl >>> 0);
  cl = t | 0;
  ch = (ch + dh + (t > 0xffffffff ? 1 : 0)) | 0;

  // b = rotr(b ^ c, 63) == rotl(1)
  xl = bl ^ cl;
  xh = bh ^ ch;
  bl = (xl << 1) | (xh >>> 31);
  bh = (xh << 1) | (xl >>> 31);

  vLo[a] = al; vHi[a] = ah;
  vLo[b] = bl; vHi[b] = bh;
  vLo[c] = cl; vHi[c] = ch;
  vLo[d] = dl; vHi[d] = dh;
}

function blake2bCompress(hLo, hHi, block, tLow, tHigh, last) {
  for (let i = 0; i < 8; i++) {
    vLo[i] = hLo[i];
    vHi[i] = hHi[i];
    vLo[i + 8] = BLAKE2B_IV_LO[i];
    vHi[i + 8] = BLAKE2B_IV_HI[i];
  }
  vLo[12] ^= tLow;
  vHi[12] ^= tHigh;
  if (last) {
    vLo[14] = ~vLo[14];
    vHi[14] = ~vHi[14];
  }

  for (let i = 0; i < 16; i++) {
    const o = i * 8;
    mLo[i] = block[o] | (block[o + 1] << 8) | (block[o + 2] << 16) | (block[o + 3] << 24);
    mHi[i] = block[o + 4] | (block[o + 5] << 8) | (block[o + 6] << 16) | (block[o + 7] << 24);
  }

  for (let r = 0; r < 12; r++) {
    const s = SIGMA[r];
    b2g(0, 4, 8, 12, mLo[s[0]], mHi[s[0]], mLo[s[1]], mHi[s[1]]);
    b2g(1, 5, 9, 13, mLo[s[2]], mHi[s[2]], mLo[s[3]], mHi[s[3]]);
    b2g(2, 6, 10, 14, mLo[s[4]], mHi[s[4]], mLo[s[5]], mHi[s[5]]);
    b2g(3, 7, 11, 15, mLo[s[6]], mHi[s[6]], mLo[s[7]], mHi[s[7]]);
    b2g(0, 5, 10, 15, mLo[s[8]], mHi[s[8]], mLo[s[9]], mHi[s[9]]);
    b2g(1, 6, 11, 12, mLo[s[10]], mHi[s[10]], mLo[s[11]], mHi[s[11]]);
    b2g(2, 7, 8, 13, mLo[s[12]], mHi[s[12]], mLo[s[13]], mHi[s[13]]);
    b2g(3, 4, 9, 14, mLo[s[14]], mHi[s[14]], mLo[s[15]], mHi[s[15]]);
  }

  for (let i = 0; i < 8; i++) {
    hLo[i] ^= vLo[i] ^ vLo[i + 8];
    hHi[i] ^= vHi[i] ^ vHi[i + 8];
  }
}

export function blake2b(input, outLen = 64) {
  const hLo = new Uint32Array(BLAKE2B_IV_LO);
  const hHi = new Uint32Array(BLAKE2B_IV_HI);
  hLo[0] ^= 0x01010000 | (outLen & 0xff);

  const buf = new Uint8Array(128);
  let pos = 0;
  let tLow = 0;
  let tHigh = 0;

  if (input.length === 0) {
    blake2bCompress(hLo, hHi, buf, 0, 0, true);
  } else {
    while (pos < input.length) {
      const rem = input.length - pos;
      const take = Math.min(128, rem);
      buf.fill(0);
      buf.set(input.subarray(pos, pos + take), 0);
      pos += take;
      const newLow = (tLow >>> 0) + take;
      if (newLow > 0xffffffff) tHigh = (tHigh + 1) | 0;
      tLow = newLow | 0;
      const isLast = pos === input.length;
      blake2bCompress(hLo, hHi, buf, tLow, tHigh, isLast);
    }
  }

  const out = new Uint8Array(outLen);
  for (let i = 0; i < outLen; i++) {
    const word = (i & 7) < 4 ? hLo[i >>> 3] : hHi[i >>> 3];
    out[i] = (word >>> ((i & 3) * 8)) & 0xff;
  }
  return out;
}

function writeU32LE(arr, offset, val) {
  arr[offset] = val & 0xff;
  arr[offset + 1] = (val >>> 8) & 0xff;
  arr[offset + 2] = (val >>> 16) & 0xff;
  arr[offset + 3] = (val >>> 24) & 0xff;
}

function blake2bLong(input, outLen) {
  const pre = new Uint8Array(4 + input.length);
  writeU32LE(pre, 0, outLen);
  pre.set(input, 4);

  if (outLen <= 64) {
    return blake2b(pre, outLen);
  }

  const out = new Uint8Array(outLen);
  let v = blake2b(pre, 64);
  out.set(v.subarray(0, 32), 0);
  let offset = 32;
  while (outLen - offset > 64) {
    v = blake2b(v, 64);
    out.set(v.subarray(0, 32), offset);
    offset += 32;
  }
  v = blake2b(v, outLen - offset);
  out.set(v, offset);
  return out;
}

// Argon2id G-function operating on two 256-word (1024-byte) blocks in Uint32Array
// Each 64-bit word i is stored at [2*i] (lo) and [2*i + 1] (hi).
function gb(R, a, b, c, d) {
  const ia = a * 2, ib = b * 2, ic = c * 2, id = d * 2;
  let al = R[ia], ah = R[ia + 1];
  let bl = R[ib], bh = R[ib + 1];
  let cl = R[ic], ch = R[ic + 1];
  let dl = R[id], dh = R[id + 1];

  // fBlaMka(a, b) = a + b + 2 * uint64(uint32(a)) * uint64(uint32(b))
  let mul = Math.imul(al, bl);
  // Compute full 64-bit product of unsigned 32-bit al * bl cleanly using 16-bit splits
  let al0 = al & 0xffff, al1 = al >>> 16;
  let bl0 = bl & 0xffff, bl1 = bl >>> 16;
  let p00 = al0 * bl0;
  let p01 = al0 * bl1;
  let p10 = al1 * bl0;
  let p11 = al1 * bl1;
  let mid = ((p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff));
  let mLo32 = ((p00 & 0xffff) | (mid << 16)) >>> 0;
  let mHi32 = ((p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0);
  // 2 * prod:
  let twoHi = ((mHi32 << 1) | (mLo32 >>> 31)) >>> 0;
  let twoLo = (mLo32 << 1) >>> 0;

  let t = (al >>> 0) + (bl >>> 0);
  al = t | 0;
  ah = (ah + bh + (t > 0xffffffff ? 1 : 0)) | 0;
  t = (al >>> 0) + twoLo;
  al = t | 0;
  ah = (ah + twoHi + (t > 0xffffffff ? 1 : 0)) | 0;

  // d = rotr(d ^ a, 32)
  let tmp = dl ^ al;
  dl = dh ^ ah;
  dh = tmp;

  // c = fBlaMka(c, d)
  let cl0 = cl & 0xffff, cl1 = cl >>> 16;
  let dl0 = dl & 0xffff, dl1 = dl >>> 16;
  p00 = cl0 * dl0; p01 = cl0 * dl1; p10 = cl1 * dl0; p11 = cl1 * dl1;
  mid = ((p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff));
  mLo32 = ((p00 & 0xffff) | (mid << 16)) >>> 0;
  mHi32 = ((p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0);
  twoHi = ((mHi32 << 1) | (mLo32 >>> 31)) >>> 0;
  twoLo = (mLo32 << 1) >>> 0;

  t = (cl >>> 0) + (dl >>> 0);
  cl = t | 0;
  ch = (ch + dh + (t > 0xffffffff ? 1 : 0)) | 0;
  t = (cl >>> 0) + twoLo;
  cl = t | 0;
  ch = (ch + twoHi + (t > 0xffffffff ? 1 : 0)) | 0;

  // b = rotr(b ^ c, 24)
  let xl = bl ^ cl;
  let xh = bh ^ ch;
  bl = (xl >>> 24) | (xh << 8);
  bh = (xh >>> 24) | (xl << 8);

  // a = fBlaMka(a, b)
  al0 = al & 0xffff; al1 = al >>> 16;
  bl0 = bl & 0xffff; bl1 = bl >>> 16;
  p00 = al0 * bl0; p01 = al0 * bl1; p10 = al1 * bl0; p11 = al1 * bl1;
  mid = ((p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff));
  mLo32 = ((p00 & 0xffff) | (mid << 16)) >>> 0;
  mHi32 = ((p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0);
  twoHi = ((mHi32 << 1) | (mLo32 >>> 31)) >>> 0;
  twoLo = (mLo32 << 1) >>> 0;

  t = (al >>> 0) + (bl >>> 0);
  al = t | 0;
  ah = (ah + bh + (t > 0xffffffff ? 1 : 0)) | 0;
  t = (al >>> 0) + twoLo;
  al = t | 0;
  ah = (ah + twoHi + (t > 0xffffffff ? 1 : 0)) | 0;

  // d = rotr(d ^ a, 16)
  xl = dl ^ al;
  xh = dh ^ ah;
  dl = (xl >>> 16) | (xh << 16);
  dh = (xh >>> 16) | (xl << 16);

  // c = fBlaMka(c, d)
  cl0 = cl & 0xffff; cl1 = cl >>> 16;
  dl0 = dl & 0xffff; dl1 = dl >>> 16;
  p00 = cl0 * dl0; p01 = cl0 * dl1; p10 = cl1 * dl0; p11 = cl1 * dl1;
  mid = ((p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff));
  mLo32 = ((p00 & 0xffff) | (mid << 16)) >>> 0;
  mHi32 = ((p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0);
  twoHi = ((mHi32 << 1) | (mLo32 >>> 31)) >>> 0;
  twoLo = (mLo32 << 1) >>> 0;

  t = (cl >>> 0) + (dl >>> 0);
  cl = t | 0;
  ch = (ch + dh + (t > 0xffffffff ? 1 : 0)) | 0;
  t = (cl >>> 0) + twoLo;
  cl = t | 0;
  ch = (ch + twoHi + (t > 0xffffffff ? 1 : 0)) | 0;

  // b = rotr(b ^ c, 63)
  xl = bl ^ cl;
  xh = bh ^ ch;
  bl = (xl << 1) | (xh >>> 31);
  bh = (xh << 1) | (xl >>> 31);

  R[ia] = al; R[ia + 1] = ah;
  R[ib] = bl; R[ib + 1] = bh;
  R[ic] = cl; R[ic + 1] = ch;
  R[id] = dl; R[id + 1] = dh;
}

function permuteP(R) {
  // 8 row passes: P(v_0..v_15) = columns of 4x4 then diagonals of 4x4
  for (let i = 0; i < 8; i++) {
    const r = i * 16;
    gb(R, r, r + 4, r + 8, r + 12);
    gb(R, r + 1, r + 5, r + 9, r + 13);
    gb(R, r + 2, r + 6, r + 10, r + 14);
    gb(R, r + 3, r + 7, r + 11, r + 15);
    gb(R, r, r + 5, r + 10, r + 15);
    gb(R, r + 1, r + 6, r + 11, r + 12);
    gb(R, r + 2, r + 7, r + 8, r + 13);
    gb(R, r + 3, r + 4, r + 9, r + 14);
  }
  // 8 column passes
  for (let i = 0; i < 8; i++) {
    const c = i * 2;
    gb(R, c, c + 32, c + 64, c + 96);
    gb(R, c + 1, c + 33, c + 65, c + 97);
    gb(R, c + 16, c + 48, c + 80, c + 112);
    gb(R, c + 17, c + 49, c + 81, c + 113);
    gb(R, c, c + 33, c + 80, c + 113);
    gb(R, c + 1, c + 48, c + 81, c + 96);
    gb(R, c + 16, c + 49, c + 64, c + 97);
    gb(R, c + 17, c + 32, c + 65, c + 112);
  }
}

function compressBlock(mem, dstOff, xOff, yOff, xorDst, scratchR, scratchZ) {
  for (let i = 0; i < 256; i++) {
    scratchR[i] = mem[xOff + i] ^ mem[yOff + i];
  }
  scratchZ.set(scratchR);
  permuteP(scratchR);
  if (xorDst) {
    for (let i = 0; i < 256; i++) {
      mem[dstOff + i] ^= scratchR[i] ^ scratchZ[i];
    }
  } else {
    for (let i = 0; i < 256; i++) {
      mem[dstOff + i] = scratchR[i] ^ scratchZ[i];
    }
  }
}

function compressStandalone(outArr, inArr, scratchZ) {
  scratchZ.set(inArr);
  permuteP(inArr);
  for (let i = 0; i < 256; i++) {
    outArr[i] = inArr[i] ^ scratchZ[i];
  }
}

function indexAlpha(pass, slice, index, pseudoRand, sameSegment, segmentLen, laneLen) {
  let refAreaSize;
  if (pass === 0) {
    if (slice === 0) {
      refAreaSize = index - 1;
    } else if (sameSegment) {
      refAreaSize = slice * segmentLen + index - 1;
    } else {
      refAreaSize = slice * segmentLen + (index === 0 ? -1 : 0);
    }
  } else if (sameSegment) {
    refAreaSize = laneLen - segmentLen + index - 1;
  } else {
    refAreaSize = laneLen - segmentLen + (index === 0 ? -1 : 0);
  }

  // x = floor((J1^2) / 2^32), y = floor((refAreaSize * x) / 2^32), z = refAreaSize - 1 - y
  // Exact 16-bit split multiplication keeps all intermediate products < 2^33 without BigInt.
  const j1 = pseudoRand >>> 0;
  const jLo = j1 & 0xffff;
  const jHi = j1 >>> 16;
  const xMid = 2 * jHi * jLo + ((jLo * jLo) >>> 16);
  const x = (jHi * jHi + Math.floor(xMid / 65536)) >>> 0;

  const r = refAreaSize >>> 0;
  const rLo = r & 0xffff;
  const rHi = r >>> 16;
  const xLo = x & 0xffff;
  const xHi = x >>> 16;
  const yMid = rHi * xLo + rLo * xHi + ((rLo * xLo) >>> 16);
  const y = (rHi * xHi + Math.floor(yMid / 65536)) >>> 0;

  const relPos = refAreaSize - 1 - y;
  const startPos = pass !== 0 && slice !== 3 ? (slice + 1) * segmentLen : 0;
  return (startPos + relPos) % laneLen;
}

/**
 * RFC 9106 Argon2id.
 * @param {Uint8Array} password
 * @param {Uint8Array} salt
 * @param {{ t?: number, m?: number, p?: number, outLen?: number, key?: Uint8Array, ad?: Uint8Array }} opts
 * @returns {Uint8Array}
 */
export function argon2id(password, salt, opts = {}) {
  const t = opts.t ?? 2;
  const m = opts.m ?? 8192; // KiB (8192 KiB = 8 MiB)
  const p = opts.p ?? 1;
  const outLen = opts.outLen ?? 64;
  const secret = opts.key ?? new Uint8Array(0);
  const ad = opts.ad ?? new Uint8Array(0);

  const segmentLen = Math.floor(m / (4 * p));
  const laneLen = segmentLen * 4;
  const memoryBlocks = laneLen * p;

  const h0In = new Uint8Array(40 + password.length + salt.length + secret.length + ad.length);
  let pos = 0;
  writeU32LE(h0In, pos, p); pos += 4;
  writeU32LE(h0In, pos, outLen); pos += 4;
  writeU32LE(h0In, pos, m); pos += 4;
  writeU32LE(h0In, pos, t); pos += 4;
  writeU32LE(h0In, pos, 0x13); pos += 4;
  writeU32LE(h0In, pos, 2); pos += 4; // Argon2id = 2
  writeU32LE(h0In, pos, password.length); pos += 4;
  h0In.set(password, pos); pos += password.length;
  writeU32LE(h0In, pos, salt.length); pos += 4;
  h0In.set(salt, pos); pos += salt.length;
  writeU32LE(h0In, pos, secret.length); pos += 4;
  h0In.set(secret, pos); pos += secret.length;
  writeU32LE(h0In, pos, ad.length); pos += 4;
  h0In.set(ad, pos); pos += ad.length;

  const h0 = blake2b(h0In, 64);
  h0In.fill(0);

  const mem = new Uint32Array(memoryBlocks * 256);
  const seed = new Uint8Array(72);
  seed.set(h0, 0);

  for (let lane = 0; lane < p; lane++) {
    writeU32LE(seed, 68, lane);
    for (let idx = 0; idx < 2; idx++) {
      writeU32LE(seed, 64, idx);
      const b = blake2bLong(seed, 1024);
      const dst = (lane * laneLen + idx) * 256;
      for (let w = 0; w < 256; w++) {
        const o = w * 4;
        mem[dst + w] = b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24);
      }
      b.fill(0);
    }
  }
  h0.fill(0);
  seed.fill(0);

  const scratchR = new Uint32Array(256);
  const scratchZ = new Uint32Array(256);
  const addrInput = new Uint32Array(256);
  const addrWork = new Uint32Array(256);
  const addrOut = new Uint32Array(256);

  for (let pass = 0; pass < t; pass++) {
    for (let slice = 0; slice < 4; slice++) {
      for (let lane = 0; lane < p; lane++) {
        const dataIndependent = pass === 0 && slice < 2;
        const startIdx = pass === 0 && slice === 0 ? 2 : 0;
        let addrCounter = 0;

        if (dataIndependent) {
          addrInput.fill(0);
          addrInput[0] = pass;
          addrInput[2] = lane;
          addrInput[4] = slice;
          addrInput[6] = memoryBlocks;
          addrInput[8] = t;
          addrInput[10] = 2; // Argon2id
        }

        for (let idx = startIdx; idx < segmentLen; idx++) {
          const curIdx = slice * segmentLen + idx;
          const prevIdx = curIdx === 0 ? laneLen - 1 : curIdx - 1;
          const curOff = (lane * laneLen + curIdx) * 256;
          const prevOff = (lane * laneLen + prevIdx) * 256;

          let j1;
          let j2;
          if (dataIndependent) {
            if (idx === startIdx || (idx & 127) === 0) {
              addrCounter++;
              addrInput[12] = addrCounter;
              addrWork.set(addrInput);
              compressStandalone(addrOut, addrWork, scratchZ);
              addrWork.set(addrOut);
              compressStandalone(addrOut, addrWork, scratchZ);
            }
            const pair = (idx & 127) * 2;
            j1 = addrOut[pair];
            j2 = addrOut[pair + 1];
          } else {
            j1 = mem[prevOff];
            j2 = mem[prevOff + 1];
          }

          let refLane = (j2 >>> 0) % p;
          if (pass === 0 && slice === 0) refLane = lane;
          const refIdx = indexAlpha(
            pass,
            slice,
            idx,
            j1,
            refLane === lane,
            segmentLen,
            laneLen
          );
          const refOff = (refLane * laneLen + refIdx) * 256;
          compressBlock(mem, curOff, prevOff, refOff, pass !== 0, scratchR, scratchZ);
        }
      }
    }
  }

  // Final XOR across last block of all lanes
  const finalBlock = new Uint32Array(256);
  for (let lane = 0; lane < p; lane++) {
    const off = (lane * laneLen + laneLen - 1) * 256;
    for (let i = 0; i < 256; i++) {
      finalBlock[i] ^= mem[off + i];
    }
  }

  const finalBytes = new Uint8Array(1024);
  for (let w = 0; w < 256; w++) {
    writeU32LE(finalBytes, w * 4, finalBlock[w]);
  }
  const out = blake2bLong(finalBytes, outLen);

  mem.fill(0);
  scratchR.fill(0);
  scratchZ.fill(0);
  addrInput.fill(0);
  addrWork.fill(0);
  addrOut.fill(0);
  finalBlock.fill(0);
  finalBytes.fill(0);
  return out;
}
