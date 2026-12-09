import test from 'node:test';
import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

import {
  sha3_256,
  sha3_512,
  shake128,
  shake256,
  kmac256,
  bytesToHex,
  hexToBytes
} from '../scripts/crypto/keccak.js';
import { argon2id, blake2b } from '../scripts/crypto/argon2id.js';
import {
  sha512,
  pbkdf2Sha512Fallback,
  aes256GcmEncryptFallback,
  aes256GcmDecryptFallback
} from '../scripts/crypto/fallback-webcrypto.js';
import {
  mlkem1024KeyGen,
  mlkem1024KeyGenInternal,
  mlkem1024Encaps,
  mlkem1024EncapsInternal,
  mlkem1024Decaps,
  MLKEM1024_EK_BYTES,
  MLKEM1024_DK_BYTES,
  MLKEM1024_CT_BYTES,
  MLKEM1024_SS_BYTES
} from '../scripts/crypto/mlkem1024.js';
import {
  canonicalSeedFrame,
  normalizePlatformInput,
  deriveIdentityToken,
  protectToken,
  unlockVault,
  derivePassword,
  createSessionKeyBox
} from '../scripts/crypto/vault.js';

test('FIPS 202 SHA3-256, SHA3-512, SHAKE128, SHAKE256 match OpenSSL', () => {
  const inputs = [
    '',
    'abc',
    'Token v2 post-quantum deterministic vault',
    'x'.repeat(500)
  ];

  for (const msg of inputs) {
    assert.equal(bytesToHex(sha3_256(msg)), nodeCrypto.createHash('sha3-256').update(msg).digest('hex'));
    assert.equal(bytesToHex(sha3_512(msg)), nodeCrypto.createHash('sha3-512').update(msg).digest('hex'));
    assert.equal(bytesToHex(shake128(msg, 96)), nodeCrypto.createHash('shake128', { outputLength: 96 }).update(msg).digest('hex'));
    assert.equal(bytesToHex(shake256(msg, 128)), nodeCrypto.createHash('shake256', { outputLength: 128 }).update(msg).digest('hex'));
  }
});

test('NIST SP 800-185 KMAC256 official KAT vector & domain separation', () => {
  const nistKey = hexToBytes('404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f');
  const nistData = hexToBytes('00010203');
  const nistGot = bytesToHex(kmac256(nistKey, nistData, 64, 'My Tagged Application'));
  assert.equal(
    nistGot,
    '20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd'
  );

  const key = new Uint8Array(32).fill(0x42);
  const a = kmac256(key, 'github.com', 32, 'TOKENV2-SITE-PW');
  const c = kmac256(key, 'github.com', 32, 'OTHER-DOMAIN');
  assert.notDeepEqual(a, c);
});

test('RFC 9106 Argon2id official KAT vector & OpenSSL 8 MiB parity', () => {
  assert.equal(
    bytesToHex(blake2b(Buffer.from('abc'), 32)),
    'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319'
  );

  const p = new Uint8Array(32).fill(1);
  const s = new Uint8Array(16).fill(2);
  const k = new Uint8Array(8).fill(3);
  const x = new Uint8Array(12).fill(4);

  const rfcGot = bytesToHex(argon2id(p, s, { t: 3, m: 32, p: 4, outLen: 32, key: k, ad: x }));
  assert.equal(rfcGot, '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659');

  const exp8m = nodeCrypto.argon2Sync('argon2id', {
    message: p,
    nonce: s,
    parallelism: 1,
    tagLength: 64,
    memory: 8192,
    passes: 2
  }).toString('hex');
  const got8m = bytesToHex(argon2id(p, s, { t: 2, m: 8192, p: 1, outLen: 64 }));
  assert.equal(got8m, exp8m);
});

test('FIPS 203 ML-KEM-1024 round-trip, CCA implicit rejection, and OpenSSL 3.5 interop', () => {
  const { ek, dk } = mlkem1024KeyGen();
  assert.equal(ek.length, MLKEM1024_EK_BYTES);
  assert.equal(dk.length, MLKEM1024_DK_BYTES);

  const { ct, ss } = mlkem1024Encaps(ek);
  assert.equal(ct.length, MLKEM1024_CT_BYTES);
  assert.equal(ss.length, MLKEM1024_SS_BYTES);
  assert.deepEqual(mlkem1024Decaps(dk, ct), ss);

  // Tamper ciphertext -> implicit rejection must return different pseudorandom key
  const badCt = new Uint8Array(ct);
  badCt[17] ^= 0x01;
  const ssRejected = mlkem1024Decaps(dk, badCt);
  assert.equal(ssRejected.length, MLKEM1024_SS_BYTES);
  assert.notDeepEqual(ssRejected, ss);

  // Bidirectional interoperability with OpenSSL 3.5 ML-KEM-1024
  const osslPair = nodeCrypto.generateKeyPairSync('ml-kem-1024');
  const osslSpki = osslPair.publicKey.export({ format: 'der', type: 'spki' });
  const spkiHeader = osslSpki.subarray(0, 22);
  const osslEk = new Uint8Array(osslSpki.subarray(22));

  const encToOssl = mlkem1024Encaps(osslEk);
  const osslDecap = nodeCrypto.decapsulate(osslPair.privateKey, Buffer.from(encToOssl.ct));
  assert.deepEqual(Buffer.from(encToOssl.ss), osslDecap);

  const jsPubObj = nodeCrypto.createPublicKey({
    key: Buffer.concat([spkiHeader, Buffer.from(ek)]),
    format: 'der',
    type: 'spki'
  });
  const osslEnc = nodeCrypto.encapsulate(jsPubObj);
  const jsDecap = mlkem1024Decaps(dk, new Uint8Array(osslEnc.ciphertext));
  assert.deepEqual(Buffer.from(jsDecap), osslEnc.sharedKey);
});

test('FIPS 203 ML-KEM-1024 deterministic seed reproducibility & ek modulus check', () => {
  const d = new Uint8Array(32).fill(1);
  const z = new Uint8Array(32).fill(2);
  const m = new Uint8Array(32).fill(3);

  const kp1 = mlkem1024KeyGenInternal(d, z);
  const kp2 = mlkem1024KeyGenInternal(d, z);
  assert.deepEqual(kp1.ek, kp2.ek);
  assert.deepEqual(kp1.dk, kp2.dk);

  const enc1 = mlkem1024EncapsInternal(kp1.ek, m);
  assert.deepEqual(mlkem1024Decaps(kp1.dk, enc1.ct), enc1.ss);

  const invalidEk = new Uint8Array(kp1.ek);
  invalidEk[0] = 0xff;
  invalidEk[1] = 0x0f;
  assert.throws(() => mlkem1024EncapsInternal(invalidEk, m), /coefficient >= q/);
});

test('Canonical framing & smart URL normalization', () => {
  const f1 = canonicalSeedFrame('al', 'ice', 'secret');
  const f2 = canonicalSeedFrame('a', 'lice', 'secret');
  assert.notDeepEqual(f1, f2);

  // Internal spaces preserved, trailing trimmed
  const s1 = canonicalSeedFrame('ada', 'lovelace', 'my secret');
  const s2 = canonicalSeedFrame('ada', 'lovelace', 'my secret   ');
  assert.deepEqual(s1, s2);

  assert.equal(normalizePlatformInput('https://GitHub.com/login?next=%2F'), 'github.com');
  assert.equal(normalizePlatformInput('app.netlify.com/sites'), 'app.netlify.com');
  assert.equal(normalizePlatformInput('  Netflix '), 'netflix');
});

test('Argon2id identity derivation, ML-KEM-1024 vault seal, CRC gatekeeper, and re-key round-trip', async () => {
  const id1 = await deriveIdentityToken('Ada', 'Lovelace', 'Analytical-Engine-1843!');
  const id2 = await deriveIdentityToken('ada', 'lovelace', 'Analytical-Engine-1843!');
  assert.equal(id1.tokenBytes.length, 64);
  assert.deepEqual(id1.tokenBytes, id2.tokenBytes);
  assert.equal(id1.sigil.id, id2.sigil.id);
  assert.equal(id1.sigil.grid.length, 5);
  assert.ok(id1.elapsedMs < 5000, `Expected fast KDF (<5000ms), got ${id1.elapsedMs}ms`);

  const { vault } = await protectToken(id1.tokenBytes, 'Quantum-Master-Pass-99!');
  assert.equal(vault.version, 2);
  assert.equal(vault.argon2MemoryKiB, 65536);
  assert.match(vault.crcChunk, /^[0-9a-f]{8}$/);

  await assert.rejects(
    () => unlockVault(vault, 'Wrong-Master-Pass'),
    (err) => err.code === 'INVALID_CRC'
  );

  const unlocked = await unlockVault(vault, 'Quantum-Master-Pass-99!');
  assert.deepEqual(unlocked.tokenBytes, id1.tokenBytes);
  assert.equal(unlocked.sigil.id, id1.sigil.id);

  // Tampered ciphertext (with valid CRC) must fail AEAD
  const tampered = structuredClone(vault);
  const flipChar = tampered.wrappedRoot[0] === 'A' ? 'B' : 'A';
  tampered.wrappedRoot = flipChar + tampered.wrappedRoot.slice(1);
  await assert.rejects(() => unlockVault(tampered, 'Quantum-Master-Pass-99!'));

  // Change master password re-seal preserves identical Root Token
  const { vault: rekeyed } = await protectToken(unlocked.tokenBytes, 'New-Master-Pass-2026!');
  const unlocked2 = await unlockVault(rekeyed, 'New-Master-Pass-2026!');
  assert.deepEqual(unlocked2.tokenBytes, id1.tokenBytes);
});

test('Unbiased deterministic Password (20), Alphanumeric (20), and Dual PIN (4 & 6)', async () => {
  const { tokenBytes } = await deriveIdentityToken('grace', 'hopper', 'compiler-1952');

  const pw1 = derivePassword(tokenBytes, { platform: 'https://GitHub.com/settings', mode: 'full', length: 20 });
  const pw2 = derivePassword(tokenBytes, { platform: 'github.com', mode: 'full', length: 20 });
  assert.equal(pw1.password, pw2.password);
  assert.equal(pw1.normalizedPlatform, 'github.com');
  assert.equal(pw1.password.length, 20);
  assert.match(pw1.password, /[a-z]/);
  assert.match(pw1.password, /[A-Z]/);
  assert.match(pw1.password, /[0-9]/);
  assert.match(pw1.password, /[!@#$%^&*\-_=+?]/);

  const alnum = derivePassword(tokenBytes, { platform: 'github.com', mode: 'alnum', length: 20 });
  assert.equal(alnum.password.length, 20);
  assert.match(alnum.password, /^[a-zA-Z0-9]{20}$/);

  const pin4 = derivePassword(tokenBytes, { platform: 'bank.com', mode: 'pin', length: 4 });
  const pin6 = derivePassword(tokenBytes, { platform: 'bank.com', mode: 'pin', length: 6 });
  assert.match(pin4.password, /^[0-9]{4}$/);
  assert.match(pin6.password, /^[0-9]{6}$/);
});

test('HTML DOM IDs, CSP purity, static assets, Service Worker, _headers, and JS syntax check', () => {
  const landingHtml = fs.readFileSync('index.html', 'utf8');
  const appHtml = fs.readFileSync('app/index.html', 'utf8');
  assert.ok(!landingHtml.includes(' style="'), 'index.html must not contain inline style attributes under strict CSP');
  assert.ok(!appHtml.includes(' style="'), 'app/index.html must not contain inline style attributes under strict CSP');

  const appSrc = fs.readFileSync('scripts/app.js', 'utf8');
  const uiSrc = fs.readFileSync('scripts/ui.js', 'utf8');
  assert.ok(!appSrc.includes('innerHTML'), 'scripts/app.js must not use innerHTML DOM sinks');
  assert.ok(!uiSrc.includes('innerHTML'), 'scripts/ui.js must not use innerHTML DOM sinks');
  const appMatches = [
    ...appSrc.matchAll(/(?:\$\(|getElementById\()'([^']+)'/g),
    ...uiSrc.matchAll(/\$\('([^']+)'\)/g)
  ].map((m) => m[1]);
  for (const id of new Set(appMatches)) {
    assert.ok(appHtml.includes(`id="${id}"`), `scripts/app.js or ui.js references missing DOM id="${id}"`);
  }

  const landingSrc = fs.readFileSync('scripts/landing.js', 'utf8');
  const landingMatches = [...landingSrc.matchAll(/\$\("#([^"]+)"\)/g)].map((m) => m[1]);
  for (const id of new Set(landingMatches)) {
    assert.ok(landingHtml.includes(`id="${id}"`), `scripts/landing.js references missing DOM id="${id}"`);
  }

  for (const html of [landingHtml, appHtml]) {
    const ldMatches = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)];
    assert.ok(ldMatches.length > 0, 'Page must include Schema.org JSON-LD structured data');
    for (const m of ldMatches) {
      const parsed = JSON.parse(m[1]);
      assert.ok(parsed['@context'] === 'https://schema.org');
    }
  }

  const requiredFiles = [
    '_headers',
    'sw.js',
    'robots.txt',
    'sitemap.xml',
    'llms.txt',
    'llms-full.txt',
    'styles/landing.css',
    'styles/style.css',
    'static/apple-touch-icon.png',
    'static/favicon-32x32.png',
    'static/favicon-16x16.png',
    'static/favicon.ico',
    'static/icon.ico',
    'static/icon.svg',
    'static/icon-full.svg',
    'static/mark.svg',
    'static/maskable-192x192.png',
    'static/maskable-512x512.png',
    'static/ico-no-vault.svg',
    'static/ico-quantum.svg',
    'static/ico-memory.svg',
    'static/ico-wipe.svg',
    'static/ico-offline.svg',
    'static/ico-recover.svg',
    'static/sm.svg',
    'static/md.svg',
    'static/xl.svg',
    'static/banner.jpg',
    'static/site.webmanifest',
    'static/fonts/geist.woff2',
    'static/fonts/geist-mono.woff2'
  ];
  for (const rel of requiredFiles) {
    assert.ok(fs.existsSync(path.resolve(rel)), `Missing required asset: ${rel}`);
  }

  assert.ok(!fs.existsSync('fonts/syne.ttf'), 'Unused fonts/syne.ttf should be pruned');
  assert.ok(!fs.existsSync('scripts/crypto/wordlist.js'), 'Unused wordlist.js should be pruned');

  const jsFiles = [
    'sw.js',
    'scripts/landing.js',
    'scripts/app.js',
    'scripts/ui.js',
    'scripts/vault-client.js',
    'scripts/passkey.js',
    'scripts/crypto/worker.js',
    'scripts/crypto/vault.js',
    'scripts/crypto/fallback-webcrypto.js',
    'scripts/crypto/mlkem1024.js',
    'scripts/crypto/argon2id.js',
    'scripts/crypto/keccak.js'
  ];
  for (const jf of jsFiles) {
    execFileSync(process.execPath, ['--check', path.resolve(jf)]);
  }
});

test('Pure-JS WebCrypto fallback matches Node SubtleCrypto byte-for-byte', async () => {
  const enc = new TextEncoder();
  const sample = enc.encode('token-v2-pure-js-fallback-parity-vector');
  const nodeSha512 = new Uint8Array(nodeCrypto.createHash('sha512').update(sample).digest());
  assert.deepEqual(sha512(sample), nodeSha512);

  const subtle = nodeCrypto.webcrypto.subtle;
  const pass = enc.encode('correct horse battery staple');
  const salt = new Uint8Array(32).map((_, i) => (i * 7 + 3) & 0xff);
  const keyMat = await subtle.importKey('raw', pass, 'PBKDF2', false, ['deriveBits']);
  const subtleBits = new Uint8Array(
    await subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 1200, hash: 'SHA-512' }, keyMat, 512)
  );
  const fbBits = await pbkdf2Sha512Fallback(pass, salt, 1200, 64);
  assert.deepEqual(fbBits, subtleBits);

  const aesKey = fbBits.subarray(0, 32);
  const iv = new Uint8Array(12).map((_, i) => (i * 11 + 5) & 0xff);
  const aad = enc.encode('TOKENV2-AAD-HEADER');
  const pt = enc.encode('Post-quantum payload inside AES-256-GCM fallback container');

  const gcmKey = await subtle.importKey('raw', aesKey, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  const subtleCt = new Uint8Array(
    await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, gcmKey, pt)
  );
  const fbCt = aes256GcmEncryptFallback(aesKey, iv, pt, aad);
  assert.deepEqual(fbCt, subtleCt);

  const fbPt = aes256GcmDecryptFallback(aesKey, iv, subtleCt, aad);
  assert.deepEqual(fbPt, pt);

  const tampered = fbCt.slice();
  tampered[tampered.length - 1] ^= 0x01;
  assert.throws(() => aes256GcmDecryptFallback(aesKey, iv, tampered, aad));
});

test('SessionKeyBox seals K_root with non-extractable key and random-wipes source buffer', async () => {
  const secret = new Uint8Array(64).map((_, i) => (i * 13 + 7) & 0xff);
  const expectedCopy = new Uint8Array(secret);
  const box = createSessionKeyBox();

  await box.seal(secret);
  assert.equal(secret.every((b) => b === 0), true, 'Original tokenBytes must be randomized then wiped on seal()');
  assert.equal(box.isUnlocked(), true);

  let derivedInside = null;
  await box.withUnwrapped((raw) => {
    assert.deepEqual(raw, expectedCopy);
    derivedInside = derivePassword(raw, { platform: 'github.com', mode: 'full', length: 20 });
  });
  assert.equal(derivedInside.password.length, 20);

  box.wipe();
  assert.equal(box.isUnlocked(), false);
  await assert.rejects(() => box.withUnwrapped(() => {}));
});
