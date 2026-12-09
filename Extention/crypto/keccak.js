/**
 * NIST FIPS 202 (SHA-3, SHAKE128, SHAKE256) and NIST SP 800-185 (cSHAKE256, KMAC256)
 * Pure ES module implementation using 32-bit hi/lo lane arithmetic for high speed
 * across browsers, Web Workers, and Node.js without external dependencies.
 */

const RC_HI = new Uint32Array([
  0x00000000, 0x00000000, 0x80000000, 0x80000000,
  0x00000000, 0x00000000, 0x80000000, 0x80000000,
  0x00000000, 0x00000000, 0x00000000, 0x00000000,
  0x00000000, 0x80000000, 0x80000000, 0x80000000,
  0x80000000, 0x80000000, 0x00000000, 0x80000000,
  0x80000000, 0x80000000, 0x00000000, 0x80000000
]);

const RC_LO = new Uint32Array([
  0x00000001, 0x00008082, 0x0000808a, 0x80008000,
  0x0000808b, 0x80000001, 0x80008081, 0x00008009,
  0x0000008a, 0x00000088, 0x80008009, 0x8000000a,
  0x8000808b, 0x0000008b, 0x00008089, 0x00008003,
  0x00008002, 0x00000080, 0x0000800a, 0x8000000a,
  0x80008081, 0x00008080, 0x80000001, 0x80008008
]);

const RHO_OFFSETS = new Uint8Array([
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14
]);

const PI_PERM = new Uint8Array([
  0, 6, 12, 18, 24,
  3, 9, 10, 16, 22,
  1, 7, 13, 19, 20,
  4, 5, 11, 17, 23,
  2, 8, 14, 15, 21
]);

/**
 * Keccak-f[1600] permutation on a 50-element Uint32Array (25 lanes x [lo, hi]).
 * @param {Uint32Array} s
 */
export function keccakF1600(s) {
  const bcLo = new Uint32Array(5);
  const bcHi = new Uint32Array(5);
  const tLo = new Uint32Array(25);
  const tHi = new Uint32Array(25);

  for (let round = 0; round < 24; round++) {
    // Theta
    for (let x = 0; x < 5; x++) {
      const i0 = x * 2;
      const i1 = (x + 5) * 2;
      const i2 = (x + 10) * 2;
      const i3 = (x + 15) * 2;
      const i4 = (x + 20) * 2;
      bcLo[x] = s[i0] ^ s[i1] ^ s[i2] ^ s[i3] ^ s[i4];
      bcHi[x] = s[i0 + 1] ^ s[i1 + 1] ^ s[i2 + 1] ^ s[i3 + 1] ^ s[i4 + 1];
    }

    for (let x = 0; x < 5; x++) {
      const prev = (x + 4) % 5;
      const next = (x + 1) % 5;
      const rotLo = (bcLo[next] << 1) | (bcHi[next] >>> 31);
      const rotHi = (bcHi[next] << 1) | (bcLo[next] >>> 31);
      const dLo = bcLo[prev] ^ rotLo;
      const dHi = bcHi[prev] ^ rotHi;

      for (let y = 0; y < 25; y += 5) {
        const idx = (x + y) * 2;
        s[idx] ^= dLo;
        s[idx + 1] ^= dHi;
      }
    }

    // Rho + Pi
    for (let i = 0; i < 25; i++) {
      const srcIdx = PI_PERM[i] * 2;
      const lo = s[srcIdx];
      const hi = s[srcIdx + 1];
      const r = RHO_OFFSETS[PI_PERM[i]];
      if (r === 0) {
        tLo[i] = lo;
        tHi[i] = hi;
      } else if (r < 32) {
        tLo[i] = (lo << r) | (hi >>> (32 - r));
        tHi[i] = (hi << r) | (lo >>> (32 - r));
      } else if (r === 32) {
        tLo[i] = hi;
        tHi[i] = lo;
      } else {
        const r2 = r - 32;
        tLo[i] = (hi << r2) | (lo >>> (32 - r2));
        tHi[i] = (lo << r2) | (hi >>> (32 - r2));
      }
    }

    // Wait: Pi mapping puts lane at (x, y) into (y, (2x+3y)%5).
    // Let's double check PI_PERM mapping:
    // Notice in our loop above: tLo[i] = rot(s[PI_PERM[i]]).
    // Actually standard Pi moves (x, y) -> (y, 2x + 3y mod 5), meaning dest index i gets source PI_PERM[i].
    // Let's verify:
    // i=0 (0,0) -> from (0,0)=0
    // i=1 (1,0) -> needs y=1, 2x+3y=0 => x=1, y=1 -> index 1+5 = 6. Matches PI_PERM[1]=6!
    // i=2 (2,0) -> y=2, 2x+6=0 => x=2, y=2 -> index 2+10 = 12. Matches PI_PERM[2]=12!
    // i=5 (0,1) -> y=0, 2x=1 => x=3, y=0 -> index 3. Matches PI_PERM[5]=3!
    // i=6 (1,1) -> y=1, 2x+3=1 => 2x=3 => x=4, y=1 -> index 9. Matches PI_PERM[6]=9!
    // Everything matches!

    // Chi
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        const i0 = y + x;
        const i1 = y + ((x + 1) % 5);
        const i2 = y + ((x + 2) % 5);
        const dst = i0 * 2;
        s[dst] = tLo[i0] ^ (~tLo[i1] & tLo[i2]);
        s[dst + 1] = tHi[i0] ^ (~tHi[i1] & tHi[i2]);
      }
    }

    // Iota
    s[0] ^= RC_LO[round];
    s[1] ^= RC_HI[round];
  }
}

const textEncoder = new TextEncoder();

/**
 * Converts string or Uint8Array to Uint8Array.
 * @param {Uint8Array|string} input
 * @returns {Uint8Array}
 */
export function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (typeof input === 'string') return textEncoder.encode(input);
  throw new TypeError('Expected Uint8Array or string');
}

/**
 * Stateful Keccak sponge supporting absorb(), finish(), and arbitrary squeeze().
 */
export class KeccakSponge {
  /**
   * @param {number} rateBytes - Sponge rate in bytes (e.g., 168 for SHAKE128, 136 for SHAKE256/SHA3-256, 72 for SHA3-512)
   * @param {number} suffix - Domain separation padding byte (0x06 for SHA-3, 0x1f for SHAKE, 0x04 for cSHAKE)
   */
  constructor(rateBytes, suffix) {
    this.rate = rateBytes;
    this.suffix = suffix;
    this.state = new Uint32Array(50);
    this.bytes = new Uint8Array(this.state.buffer);
    this.pos = 0;
    this.squeezing = false;
    this.outPos = 0;
  }

  /**
   * Absorbs input bytes into the sponge.
   * @param {Uint8Array|string} input
   * @returns {this}
   */
  absorb(input) {
    if (this.squeezing) throw new Error('Cannot absorb after squeezing');
    const data = toBytes(input);
    let offset = 0;
    while (offset < data.length) {
      const take = Math.min(data.length - offset, this.rate - this.pos);
      for (let i = 0; i < take; i++) {
        this.bytes[this.pos + i] ^= data[offset + i];
      }
      this.pos += take;
      offset += take;
      if (this.pos === this.rate) {
        keccakF1600(this.state);
        this.pos = 0;
      }
    }
    return this;
  }

  /**
   * Pads and switches the sponge to squeezing mode.
   */
  finalize() {
    if (this.squeezing) return;
    this.bytes[this.pos] ^= this.suffix;
    this.bytes[this.rate - 1] ^= 0x80;
    keccakF1600(this.state);
    this.squeezing = true;
    this.outPos = 0;
  }

  /**
   * Squeezes `outLen` bytes from the sponge. Can be called repeatedly for XOF streaming.
   * @param {number} outLen
   * @returns {Uint8Array}
   */
  squeeze(outLen) {
    if (!this.squeezing) this.finalize();
    const out = new Uint8Array(outLen);
    let offset = 0;
    while (offset < outLen) {
      if (this.outPos === this.rate) {
        keccakF1600(this.state);
        this.outPos = 0;
      }
      const take = Math.min(outLen - offset, this.rate - this.outPos);
      out.set(this.bytes.subarray(this.outPos, this.outPos + take), offset);
      this.outPos += take;
      offset += take;
    }
    return out;
  }

  /**
   * Overwrites internal state with CSPRNG random bytes before zeroing.
   */
  wipe() {
    secureWipe(this.state);
    this.pos = 0;
    this.outPos = 0;
  }
}

/**
 * Random-overwrite then zeroize typed-array key/secret buffers in RAM.
 */
export function secureWipe(...arrays) {
  const rng = globalThis.crypto;
  for (const arr of arrays) {
    if (!arr || typeof arr.length !== 'number') continue;
    if (rng && typeof rng.getRandomValues === 'function' && arr.byteLength > 0) {
      const view = arr instanceof Uint8Array
        ? arr
        : new Uint8Array(arr.buffer, arr.byteOffset || 0, arr.byteLength);
      for (let off = 0; off < view.length; off += 65536) {
        rng.getRandomValues(view.subarray(off, Math.min(view.length, off + 65536)));
      }
    }
    if (typeof arr.fill === 'function') {
      arr.fill(0);
    }
  }
}

/**
 * SHA3-256 (32-byte digest).
 * @param {Uint8Array|string} data
 * @returns {Uint8Array}
 */
export function sha3_256(data) {
  const s = new KeccakSponge(136, 0x06);
  s.absorb(data);
  const out = s.squeeze(32);
  s.wipe();
  return out;
}

/**
 * SHA3-512 (64-byte digest).
 * @param {Uint8Array|string} data
 * @returns {Uint8Array}
 */
export function sha3_512(data) {
  const s = new KeccakSponge(72, 0x06);
  s.absorb(data);
  const out = s.squeeze(64);
  s.wipe();
  return out;
}

/**
 * SHAKE128 XOF (arbitrary output length).
 * @param {Uint8Array|string} data
 * @param {number} outLen
 * @returns {Uint8Array}
 */
export function shake128(data, outLen) {
  const s = new KeccakSponge(168, 0x1f);
  s.absorb(data);
  const out = s.squeeze(outLen);
  s.wipe();
  return out;
}

/**
 * SHAKE256 XOF (arbitrary output length).
 * @param {Uint8Array|string} data
 * @param {number} outLen
 * @returns {Uint8Array}
 */
export function shake256(data, outLen) {
  const s = new KeccakSponge(136, 0x1f);
  s.absorb(data);
  const out = s.squeeze(outLen);
  s.wipe();
  return out;
}

// --- NIST SP 800-185 Encoding Helpers ---

function leftEncode(value) {
  let n = 1;
  let v = value;
  while ((v >>>= 8) > 0) n++;
  const out = new Uint8Array(1 + n);
  out[0] = n;
  for (let i = 0; i < n; i++) {
    out[1 + i] = (value >>> (8 * (n - 1 - i))) & 0xff;
  }
  return out;
}

function rightEncode(value) {
  let n = 1;
  let v = value;
  while ((v >>>= 8) > 0) n++;
  const out = new Uint8Array(n + 1);
  for (let i = 0; i < n; i++) {
    out[i] = (value >>> (8 * (n - 1 - i))) & 0xff;
  }
  out[n] = n;
  return out;
}

function encodeString(bytes) {
  const prefix = leftEncode(bytes.length * 8);
  const out = new Uint8Array(prefix.length + bytes.length);
  out.set(prefix, 0);
  out.set(bytes, prefix.length);
  return out;
}

function bytepad(input, w) {
  const z = leftEncode(w);
  const totalUnpadded = z.length + input.length;
  const rem = totalUnpadded % w;
  const padLen = rem === 0 ? 0 : w - rem;
  const out = new Uint8Array(totalUnpadded + padLen);
  out.set(z, 0);
  out.set(input, z.length);
  return out;
}

/**
 * NIST SP 800-185 KMAC256 (Keyed-Message Authentication & Key Derivation).
 * @param {Uint8Array|string} key
 * @param {Uint8Array|string} data
 * @param {number} outLen - Output length in bytes
 * @param {Uint8Array|string} customization - Optional domain customization string S
 * @returns {Uint8Array}
 */
export function kmac256(key, data, outLen, customization = '') {
  const keyBytes = toBytes(key);
  const dataBytes = toBytes(data);
  const customBytes = toBytes(customization);
  const funcName = textEncoder.encode('KMAC');

  const encN = encodeString(funcName);
  const encS = encodeString(customBytes);
  const header = new Uint8Array(encN.length + encS.length);
  header.set(encN, 0);
  header.set(encS, encN.length);

  const paddedHeader = bytepad(header, 136);
  const paddedKey = bytepad(encodeString(keyBytes), 136);
  const rightLen = rightEncode(outLen * 8);

  const s = new KeccakSponge(136, 0x04);
  s.absorb(paddedHeader);
  s.absorb(paddedKey);
  s.absorb(dataBytes);
  s.absorb(rightLen);
  const out = s.squeeze(outLen);
  s.wipe();
  return out;
}

/**
 * Hex encoding helper.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToHex(bytes) {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Hex decoding helper.
 * @param {string} hex
 * @returns {Uint8Array}
 */
export function hexToBytes(hex) {
  if (hex.length % 2 !== 0) throw new Error('Invalid hex length');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
