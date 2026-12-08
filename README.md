<p align="center">
  <img src="./static/banner.jpg" alt="Token v2 — Zero Database. Post-Quantum Math." width="100%" />
</p>

<h1 align="center">Token v2</h1>

<p align="center">
  <strong>Cloud password managers are centralized honeypots with great PR. Token v2 deletes the database completely.</strong><br />
  Zero servers. Zero accounts. Zero synced blobs. Zero stored site names. Zero stored passwords. Just post-quantum math in your browser.
</p>

<p align="center">
  <a href="https://token-v2.0xf35.in/"><strong>Live Site</strong></a> •
  <a href="https://token-v2.0xf35.in/app/"><strong>Launch Vault (/app)</strong></a> •
  <a href="https://token-v2.0xf35.in/llms.txt"><strong>llms.txt</strong></a> •
  <a href="https://github.com/0xF35/token-v1"><strong>Token v1 (Legacy)</strong></a>
</p>

---

## Stop Paying SaaS Companies to Hold Your Keys

Every mainstream password manager sells the exact same fairy tale: *"Put every bank, crypto exchange, email, and SSH key you own into one encrypted vault, upload it to our cloud servers, pay us every month, and trust us never to get breached."*

History says otherwise. Vault dumps happen. Backups leak. Insider threats exist. And any encrypted database sitting on a third-party server today is free target practice for **"Harvest Now, Decrypt Later"** quantum adversaries tomorrow.

**Token v2 rejects the entire premise.**
There is no backend. There is no user account. There is no credential table to breach or decrypt. Your browser derives your **512-bit Root Identity** purely from math, wraps it locally with **NIST FIPS 203 ML-KEM-1024** + **AES-256-GCM** + **64 MiB Argon2id**, seals unlocked session keys inside an isolated **Web Worker + non-extractable WebCrypto hardware key box**, overwrites wiped RAM buffers with **CSPRNG random bytes before zeroing**, and **erases your local vault automatically after 3 consecutive wrong Master Password attempts**.

No breach notification email will ever come from Token v2 — because there is nothing to steal.

---

## Cloud Vaults vs. Token v1 vs. Token v2

| Dimension | Typical Cloud Vault | Token v1 (Legacy Prototype) | Token v2 |
| --- | --- | --- | --- |
| **Server Attack Surface** | Synced vault buckets & auth APIs | 0 servers | **0 servers (`connect-src 'self'`, strict CSP)** |
| **What Touches Storage** | Encrypted list of *every site & password* | XOR blob + leaked key prefix | **0 site names, 0 passwords** — sealed envelope only |
| **Post-Quantum Defense** | Mostly classical AES/RSA/ECC vault sync | None (`xor_hashes`) | **NIST FIPS 203 ML-KEM-1024 (Cat-5)** + `KMAC-256` + `AES-256-GCM` |
| **Offline KDF Hardness** | Varies; often classical PBKDF2 only | 50–60s main-thread freeze, no salt | **PBKDF2-SHA512 (210k)** + **RFC 9106 Argon2id (`64 MiB`, `t=2`, `p=1`)** |
| **CRC Gatekeeper** | Server verifies account login | Stored `password.slice(0, 4)` (leaked 16 key bits) | **32-bit `SHA3-512` domain hash** — leaks **0 bits** of wrapping keys |
| **Unlocked Key Custody** | Plaintext key objects in UI heap | Plaintext in `localStorage` | **Isolated Worker + non-extractable WebCrypto `AES-256-GCM` key box** |
| **Memory Scrubbing** | Left to JS garbage collector | Basic clear only | **`secureWipe()` overwrites with `crypto.getRandomValues()` before `.fill(0)`** |
| **Brute-Force Lockout** | Unlimited offline cracks on copied vaults | Unlimited | **3 wrong Master Password tries erase the local vault immediately** |
| **Password Sampling** | Standard RNG | Modulo bias (`hex % 78`) | **`SHAKE-256` rejection sampling** + unbiased Fisher-Yates shuffle |
| **Supply Chain** | Heavy runtime dependency trees | 366 KB Tailwind JIT CDN | **Zero runtime dependencies. Zero build step.** OpenSSL 3.5 verified |

---

## How Token v2 Works (Without Storing Passwords)

### 1. Deterministic 512-Bit Identity (`deriveIdentityToken`)
Your `First Name`, `Last Name`, and `Personal Secret` are normalized (`UTF-8 NFC`, lowercased names) and strictly framed with explicit byte lengths (`TOKENV2:SEED|fLen:f|lLen:l|sLen:s`) so boundary tricks like `"al" + "ice"` vs. `"a" + "lice"` are impossible. That seed runs through **150,000 rounds of PBKDF2-HMAC-SHA512**, **64 MiB RFC 9106 Argon2id**, and **KMAC-256** inside a Web Worker to produce your deterministic **512-bit Root Token (`K_root`)** and one-way `5×5` visual sigil.

### 2. Hybrid Post-Quantum Local Vault (`protectToken`)
When sealing your vault with a Master Password, Token v2 mixes the password + a random 32-byte salt through **210,000 rounds of PBKDF2-HMAC-SHA512** and **64 MiB Argon2id (`t=2`, `p=1`)**, then splits the master key via domain separation:
- **`crcChunk`:** First 8 hex chars (32 bits) of an independent `SHA3-512("TOKENV2-CRC-GATEKEEPER|" || K_master || salt)` digest — reveals **zero bits** of encryption keys.
- **`wrappedDk`:** Freshly generated **ML-KEM-1024** decapsulation key (`dk`, 3,168 B) sealed with `AES-256-GCM(K_kek)`.
- **`wrappedRoot`:** Your 64-byte `K_root` sealed with `AES-256-GCM(KMAC-256(ss_kem, K_sym))`, with context bound via AEAD Additional Authenticated Data.

Only `token_v2_vault` is saved locally — containing zero logins, zero URLs, and zero derived passwords.

### 3. Runtime Isolation, Random-Before-Zero Wipe & 3-Try Self-Destruct
- **Non-Extractable Session Custody:** UI state (`scripts/app.js`) stores zero plaintext root keys (`state.unlocked` is boolean-only). Inside `scripts/crypto/worker.js`, `createSessionKeyBox()` wraps `K_root` under a non-extractable WebCrypto `AES-256-GCM` `CryptoKey` (`extractable: false`), unwrapping strictly for sub-millisecond operations before wiping the temporary view.
- **CSPRNG Overwrite Before Zero:** `secureWipe()` overwrites every sensitive buffer (`K_root`, `K_master`, `K_kek`, `K_sym`, `dk`, `ss_kem`, `K_vault`, Argon2id arena, Keccak sponge, and Passkey keys) with `crypto.getRandomValues()` before zero-filling.
- **3-Attempt Erase (`MAX_UNLOCK_ATTEMPTS = 3`):** Failed Master Password unlocks persist across page reloads in `localStorage['token_v2_unlock_attempts']`. On the 3rd consecutive failure, Token v2 wipes the vault, passkey envelope, attempt counter, and worker session RAM automatically and resets to the Create Identity panel.

### 4. Stateless Passwords & PINs on Demand (`derivePassword`)
Site inputs are normalized cleanly (`https://www.GitHub.com/login` → `github.com`), mixed with `K_root` via `KMAC-256`, expanded using `SHAKE-256`, filtered with rejection sampling (`limit = 256 - (256 % N)` — zero modulo bias), and shuffled with unbiased Fisher-Yates into:
- **20-char Full Password** (uppercase, lowercase, digits, symbols guaranteed)
- **20-char Alphanumeric Password**
- **Dual 4-digit & 6-digit PINs**

---

## Real-World Speed Benchmarks

High security shouldn't freeze your browser tab, and instant speed shouldn't mean weak KDFs:

| Operation | Token v1 (Legacy) | Token v2 (Measured) | Why |
| --- | --- | --- | --- |
| **Root Identity Derivation** | ~55,000 ms (**frozen tab**) | **~1,180–1,200 ms** (non-blocking Worker) | 150k `PBKDF2-SHA512` + **64 MiB Argon2id** (`t=2`) + `KMAC-256` |
| **Vault Seal / Master Password Unlock** | Instant XOR (**0 ms** KDF hardness) | **~1,150–1,200 ms** (non-blocking Worker) | 210k `PBKDF2-SHA512` + **64 MiB Argon2id** + **ML-KEM-1024** + `AES-256-GCM` |
| **Passkey Biometric Unlock** | N/A | **~50 ms** | WebAuthn PRF -> `KMAC-256` -> `AES-256-GCM` |
| **Site Password / Dual PIN Derivation** | ~10 ms (with modulo bias) | **~0.06 ms (< 1 ms)** | Unbiased `KMAC-256` + `SHAKE-256` rejection sampling inside Worker |
| **Memory Scrubbing on Wipe / Lock** | GC wait only | **< 40 ms** | `secureWipe()` overwrites arrays with `crypto.getRandomValues()` before `.fill(0)` |

The intentional **~1,200 ms (1.2 s)** KDF unlock budget makes **offline brute-force against stolen `.tok2` backups brutally expensive** per guess, while deriving every site password after unlock finishes in **`0.06 ms` (`< 1 ms`)**.

---

## Honest Limits (No Security Theater)

Any tool claiming to be invincible in every scenario is lying to you:

- **Web pages cannot beat an infected OS or rogue extensions:** Even with strict CSP (`default-src 'self'`), zero `.innerHTML` sinks, Web Worker isolation, and non-extractable `CryptoKey` RAM custody, kernel keyloggers or user-installed extensions with page permissions can inspect what you type or copy. Keep a clean browser profile.
- **Weak inputs still lose offline:** **64 MiB Argon2id + 210k PBKDF2-SHA512 + ML-KEM-1024 + 3-try erase** punish brute-force attacks heavily, unless you export a `.tok2` backup protected by `"password123"`. Use high-entropy Master Passwords and Personal Secrets.
- **Zero recovery backdoors means zero recovery:** Lose your 3 identity inputs *and* trigger the 3-attempt wipe without a `.tok2` backup, and nobody on Earth can unlock your passwords. That is the cost of real zero-knowledge math.

---

## Interface, Offline PWA & Discovery

- **Kinetic WebGL Landing (`/`):** `token-v2-acid` dark experience featuring an interactive WebGL particle wireframe torus (`scripts/landing.js`) with **2D omnidirectional drag rotation**, per-section rotation isolation, live cipher simulator, and CPU speed benchmark.
- **Vault Application (`/app/`):** Full create, protect, unlock (3-try limit + optional WebAuthn PRF Passkey biometric unlock), derive, copy (30 s auto-clear), lock (5-min idle timer), master password rotation, and unlock-gated `.tok2` backup export/import.
- **Offline & Hardened by Default:** Cached offline via Service Worker (`sw.js`), locked down by strict Cloudflare Pages headers (`_headers`), and indexed cleanly with Schema.org JSON-LD, [`sitemap.xml`](./sitemap.xml), [`robots.txt`](./robots.txt), [`llms.txt`](./llms.txt), and [`llms-full.txt`](./llms-full.txt).

---

## Key Modules

| Path | Role |
| --- | --- |
| [`index.html`](./index.html) & [`scripts/landing.js`](./scripts/landing.js) | WebGL particle showcase, live simulator & speed benchmark |
| [`app/index.html`](./app/index.html) & [`scripts/app.js`](./scripts/app.js) | Zero-DB Vault UI, 3-try lockout, idle timer & clipboard clear |
| [`scripts/vault-client.js`](./scripts/vault-client.js) | Web Worker bridge, `localStorage` envelope & attempt counter |
| [`scripts/passkey.js`](./scripts/passkey.js) | Optional local WebAuthn PRF biometric wrapping |
| [`scripts/crypto/keccak.js`](./scripts/crypto/keccak.js) | NIST FIPS 202 (`SHA3`/`SHAKE`), SP 800-185 (`KMAC256`), `secureWipe()` |
| [`scripts/crypto/argon2id.js`](./scripts/crypto/argon2id.js) | RFC 9106 `Argon2id` + `BLAKE2b` (`64 MiB` offline KDF) |
| [`scripts/crypto/mlkem1024.js`](./scripts/crypto/mlkem1024.js) | NIST FIPS 203 `ML-KEM-1024` with implicit IND-CCA2 rejection |
| [`scripts/crypto/fallback-webcrypto.js`](./scripts/crypto/fallback-webcrypto.js) | Pure-JS `PBKDF2-SHA512` & `AES-256-GCM` fallback for `file://` |
| [`scripts/crypto/vault.js`](./scripts/crypto/vault.js) | Canonical framing, CRC gatekeeper, PQ seal, `SessionKeyBox` & generator |
| [`scripts/crypto/worker.js`](./scripts/crypto/worker.js) | Isolated Web Worker holding sealed session `K_root` |
| [`tests/`](./tests) | Cryptographic KAT, OpenSSL 3.5 interop, CSP/DOM & Headless Chrome E2E |

---

## Run Locally & Verify

No `npm install`. No bundler.

### Run the Test Suite
Requires Node.js 20+ (verified on Node v24 with OpenSSL 3.5 and Chrome/Edge):
```bash
node --test tests/crypto.test.mjs tests/browser-e2e.mjs
```
Covers official NIST/RFC test vectors, OpenSSL 3.5 `ML-KEM-1024` & `Argon2id` parity, `SessionKeyBox` memory sealing, strict CSP / zero-`.innerHTML` checks, mobile viewport rendering, and full Headless Chrome E2E including the 3-attempt unlock erase.

### Serve Locally
```bash
python -m http.server 8080 --bind 127.0.0.1
```
- Landing Page: `http://127.0.0.1:8080/`
- Vault App: `http://127.0.0.1:8080/app/`

---

## License

MIT License — see [`LICENSE`](./LICENSE).
