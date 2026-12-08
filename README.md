<p align="center">
  <img src="./static/banner.jpg" alt="Token v2 — Zero Database. Post-Quantum Math." width="100%" />
</p>

<h1 align="center">Token v2</h1>

<p align="center">
  <strong>Zero-Database, Post-Quantum Deterministic Password Manager</strong><br />
  One personal identity. Every password on demand. Nothing stored on any server.
</p>

<p align="center">
  <a href="https://token-v2.0xf35.in/"><strong>Live Landing Page</strong></a> •
  <a href="https://token-v2.0xf35.in/app/"><strong>Open Vault App (/app)</strong></a> •
  <a href="https://github.com/0xF35/token-v1"><strong>Token v1</strong></a>
</p>

---

## Overview

**Token v2** is a complete architectural and cryptographic evolution of [Token v1](https://github.com/0xF35/token-v1). Instead of storing encrypted lists of website logins in cloud databases—or even in local files—Token v2 derives deterministic, site-specific passwords and PINs purely from math in your browser.

It preserves Token v1's core **zero-database + key-hash CRC chunk** philosophy while eliminating v1's 60-second main-thread freeze, fixing its key-leakage and modulo-bias flaws, adding **NIST FIPS 203 ML-KEM-1024** post-quantum key encapsulation, and delivering a clean Swiss-editorial light-theme UI built for both desktop and mobile.

---

## Token v1 vs. Token v2

| Dimension | Token v1 | Token v2 |
| --- | --- | --- |
| **Execution Speed** | ~50–60 s synchronous main-thread freeze (500× 10 Mb SHAKE-256) | **~160 ms** non-blocking Web Worker + WebCrypto PBKDF2-SHA512 + **8 MiB RFC 9106 Argon2id** |
| **Database / Stored Passwords** | 0 stored passwords | **0 stored passwords** |
| **CRC Gatekeeper** | Stored `password.slice(0, 4)` of the XOR encryption key itself (leaked 16 bits of key) | Stores an 8-hex-char (**32-bit**) chunk of an **independent** domain-separated `SHA3-512` hash (**0 bits** of wrapping keys leaked) |
| **Encryption & Post-Quantum** | Raw XOR (`xor_hashes`) without salt or integrity tag | **ML-KEM-1024 (FIPS 203)** + **AES-256-GCM** + **KMAC-256 (SP 800-185)** with per-vault 32-byte random salt |
| **Seed & URL Framing** | Simple concatenation (`first + last + secret`) — boundary collisions possible | Canonical UTF-8 NFC length-prefixed framing (`len:first\|len:last\|len:secret`) + smart URL hostname normalization |
| **Password Sampling** | `parseInt(hex, 16) % 78` (modulo bias) | **SHAKE-256 XOF rejection sampling** + unbiased Fisher-Yates shuffle (0% bias) |
| **Output Formats** | Fixed 20-char mixed string only | Fixed **20-char Password**, fixed **20-char Alphanumeric**, and dual **4- & 6-digit PINs** |
| **Session Hygiene & Unlock** | Instant one-click `Logout` wiped `localStorage` without confirmation | Wipe confirmation modal, 5-min RAM auto-lock, 30 s clipboard auto-clear, **Change Master Password**, optional **Passkey PRF biometric unlock**, `.tok2` backup export/import, 5×5 dot SVG sigil |
| **Offline & Security Headers** | Included 366 KB runtime Tailwind JIT CDN script | Zero external scripts; **Offline PWA Service Worker (`sw.js`)**; strict CSP & **Cloudflare Pages `_headers`** |

---

## How It Works (Zero-Database + 32-bit CRC Gatekeeper)

```text
[1. Deterministic Identity Derivation]
  canonicalSeedFrame(firstName, lastName, secret)
    ──▶ PBKDF2-HMAC-SHA512 (150,000 rounds, WebCrypto)
    ──▶ RFC 9106 Argon2id (8 MiB, t=2, p=1) ──▶ KMAC-256
    ──▶ 512-bit Root Token (K_root)  +  One-Way 5×5 Dot SVG Sigil

[2. Post-Quantum Local Sealing]
  Master Password + 32-byte random salt
    ──▶ PBKDF2-HMAC-SHA512 (210,000 rounds) + Argon2id (8 MiB) ──▶ K_master
         ├── SHA3-512("TOKENV2-CRC-GATEKEEPER|" || K_master || salt)[0..8] ──▶ crcChunk (ONLY 32-bit check stored)
         ├── KMAC-256(K_master, salt, "TOKENV2-KEK") ──▶ AES-256-GCM wraps ML-KEM-1024 dk (3,168 B)
         └── KMAC-256(ss_kem, K_sym, "TOKENV2-VAULT-AEAD") ──▶ AES-256-GCM wraps K_root (64 B)

[3. On-Demand Password Derivation]
  K_root + platform
    ──▶ KMAC-256(K_root, params, "TOKENV2-SITE-PW")
    ──▶ SHAKE-256 XOF Rejection Sampling + Fisher-Yates Shuffle
    ──▶ Fixed 20-char Password / 20-char Alphanumeric / Dual 4- & 6-Digit PINs
```

### What Actually Lives in `localStorage` (`token_v2_vault`)
When you seal your vault on a device, **no website names and no passwords are saved**. Only the following JSON envelope is stored:
- `version`: `2`
- `salt`: 32-byte random CSPRNG salt
- `crcChunk`: 8-hex-character (32-bit) gatekeeper chunk from an independent `SHA3-512` hash
- `ek`: ML-KEM-1024 encapsulation key (`1568 B`)
- `ctKem`: ML-KEM-1024 ciphertext (`1568 B`)
- `ivDk`, `wrappedDk`: AES-256-GCM encrypted ML-KEM-1024 decapsulation key (`3168 B` + GCM tag)
- `ivRoot`, `wrappedRoot`: AES-256-GCM encrypted 512-bit Root Token

---

## Cryptographic Primitives

All cryptographic primitives are implemented as clean, dependency-free ES modules and verified against official NIST/RFC vectors and OpenSSL 3.5:

- **NIST FIPS 202 & SP 800-185** ([`scripts/crypto/keccak.js`](./scripts/crypto/keccak.js)): `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`, `cSHAKE256`, and `KMAC256`.
- **RFC 9106 Argon2id & BLAKE2b** ([`scripts/crypto/argon2id.js`](./scripts/crypto/argon2id.js)): Memory-hard key derivation (`8 MiB`, `t=2`, `p=1`) verified against official RFC 9106 and OpenSSL 3.5.
- **NIST FIPS 203 ML-KEM-1024** ([`scripts/crypto/mlkem1024.js`](./scripts/crypto/mlkem1024.js)): Category-5 Module-LWE Key Encapsulation Mechanism ($n=256, q=3329, k=4$) with implicit IND-CCA2 rejection and bidirectional OpenSSL 3.5 interop.
- **Vault & Password Engine** ([`scripts/crypto/vault.js`](./scripts/crypto/vault.js)): Canonical framing, URL hostname normalization, hybrid PQ sealing, and unbiased password/PIN generation.
- **Passkey Quick-Unlock** ([`scripts/passkey.js`](./scripts/passkey.js)): Optional local WebAuthn PRF biometric wrapping.
- **Non-Blocking Web Worker** ([`scripts/crypto/worker.js`](./scripts/crypto/worker.js) & [`scripts/vault-client.js`](./scripts/vault-client.js)): Runs heavy derivations off the UI thread with automatic main-thread async fallback on `file://`.

---

## Routes & Repository Structure

- **`/`** ([`index.html`](./index.html)) — Editorial landing page with cursor-reactive kinetic hero canvas, interactive 3D precision cipher dial, sticky scroll walkthrough, live simulator, CPU benchmark, and FAQ.
- **`/app`** ([`app/index.html`](./app/index.html)) — Dedicated zero-database vault application (`Create Identity` → `Protect` → `Unlock` → `Derive Passwords & Dual PINs`).

```text
token-v2/
├── _headers                    # Cloudflare Pages security & cache headers
├── sw.js                       # Offline PWA Service Worker
├── index.html                  # Landing page (https://token-v2.0xf35.in/)
├── app/
│   └── index.html              # Vault application (https://token-v2.0xf35.in/app/)
├── scripts/
│   ├── app.js                  # App state, UI handlers, session auto-lock & clipboard clear
│   ├── ascii-landing.js        # Hero cursor canvas, 3D precision dial, scroll choreography
│   ├── passkey.js              # Optional WebAuthn PRF local biometric quick-unlock
│   ├── vault-client.js         # Web Worker bridge & localStorage persistence
│   └── crypto/
│       ├── keccak.js           # FIPS 202 (SHA3/SHAKE) & SP 800-185 (KMAC256)
│       ├── argon2id.js         # RFC 9106 Argon2id + BLAKE2b memory-hard KDF
│       ├── mlkem1024.js        # FIPS 203 ML-KEM-1024 post-quantum KEM
│       ├── vault.js            # Identity KDF, CRC gatekeeper, PQ seal & password derivation
│       └── worker.js           # Web Worker execution entrypoint
├── styles/
│   └── style.css               # Swiss light-theme mobile-first stylesheet
├── static/                     # Icons (SVG/PNG/ICO), OG banner, site.webmanifest
├── fonts/                      # Locally bundled Plus Jakarta Sans, Inter & JetBrains Mono
└── tests/
    ├── crypto.test.mjs         # Cryptographic KAT, OpenSSL interop, DOM/CSP & syntax tests
    └── browser-e2e.mjs         # Headless Chrome E2E, mobile overflow & Web Worker tests
```

---

## Running Locally & Testing

Token v2 requires **no build step** and **no npm packages**.

### 1. Run Unit, KAT & Browser E2E Tests
Requires Node.js 20+ (tested on Node v24):
```bash
node --test tests/crypto.test.mjs tests/browser-e2e.mjs
```

### 2. Serve Locally
Start any static HTTP server from the project root:
```bash
python -m http.server 8080 --bind 127.0.0.1
```
Then open:
- Landing page: `http://127.0.0.1:8080/`
- Vault app: `http://127.0.0.1:8080/app/`

---

## Security Policy & Privacy

- **Zero Telemetry / Zero Network Requests**: Verified by strict Content Security Policy (`default-src 'self'`).
- **RAM Zeroing**: Temporary key buffers (`K_master`, `K_kek`, `K_sym`, `dk`, `ssKem`, `K_vault`) and unlocked session tokens are explicitly zero-filled on lock, reset, or page unload.
- **No Recovery Backdoors**: If you forget your Master Password, reset the local vault and re-enter your exact First Name, Last Name, and Personal Secret—or import a previously exported `.tok2` backup.

---

## License

MIT License — see [`LICENSE`](./LICENSE).
