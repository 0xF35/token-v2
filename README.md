<p align="center">
  <img src="./Web/static/banner.jpg" alt="Token v2 — Zero-Database Post-Quantum Credential Engine" width="100%" />
</p>

<h1 align="center">Token v2</h1>

<p align="center">
  <strong>Cloud password managers are centralized honeypots with great PR. Token v2 deletes the database completely.</strong><br />
  Zero servers. Zero accounts. Zero synced blobs. Zero stored site names. Zero stored passwords. Pure post-quantum math running locally in RAM.
</p>

<p align="center">
  <a href="https://token.0xf35.in/"><strong>Live Site</strong></a> ·
  <a href="https://token.0xf35.in/app/"><strong>Open Vault (/app)</strong></a> ·
  <a href="https://github.com/0xF35/token-v2/releases/tag/extention_v1.0.0"><strong>Chrome Extension (v1.0.0)</strong></a> ·
  <a href="https://token.0xf35.in/llms.txt"><strong>llms.txt</strong></a> ·
  <a href="https://github.com/0xF35/token-v1"><strong>Token v1 (Legacy)</strong></a>
</p>

---

## Stop Paying SaaS Companies to Hold Your Keys

Every mainstream password manager sells the same pitch: *"Upload every bank, exchange, email, and SSH key you own to our servers, pay monthly rent, and hope nobody breaches us."*

History is clear. Cloud vaults breach. Backups leak. Insiders slip. Encrypted databases sitting on remote servers today become free **Harvest Now, Decrypt Later** targets tomorrow.

**Token v2 deletes the target.**  
There is no backend. There is no user account. There is no credential table to dump. Your device derives a **512-bit Root Identity (`K_root`)** from your inputs, seals it locally under **NIST FIPS 203 ML-KEM-1024 + AES-256-GCM + 64 MiB RFC 9106 Argon2id**, isolates unlocked session keys inside a non-extractable WebCrypto box (`extractable: false`), overwrites wiped RAM buffers with CSPRNG noise before zeroing, and **auto-erases local storage after 3 failed unlock attempts**.

No breach notification email will ever come from Token v2—because nothing exists to steal.

---

## Cloud Vaults vs. Token v1 vs. Token v2

| Dimension | Cloud Password Vaults | Token v1 (Legacy) | Token v2 |
| --- | --- | --- | --- |
| **Server Attack Surface** | Remote DB & auth APIs | 0 servers | **0 servers (`connect-src 'self'`, strict CSP)** |
| **Stored Credentials** | Encrypted list of every login | XOR blob + leaked prefix | **0 site names, 0 passwords stored anywhere** |
| **Post-Quantum Envelope** | Classical AES / RSA / ECC | None (`xor_hashes`) | **NIST FIPS 203 ML-KEM-1024 (Cat-5)** + `KMAC-256` + `AES-256-GCM` |
| **Offline KDF Cost** | Varies by vendor | 55 s frozen UI thread | **PBKDF2-SHA512 (210k)** + **64 MiB Argon2id (`t=2`, `p=1`)** |
| **Unlock Check Gate** | Server login check | Leaked 16 bits of key | **32-bit `SHA3-512` CRC** — leaks **0 key bits** |
| **Runtime Memory Custody** | Plaintext JS heap | Plaintext in storage | **Isolated Worker + non-extractable WebCrypto wrap** |
| **Memory Scrubbing** | Wait for JS GC | Partial clear | **`secureWipe()` CSPRNG random overwrite before `.fill(0)`** |
| **Brute-Force Lockout** | Unlimited cracks on dump | Unlimited | **3 wrong unlocks wipe local vault immediately** |
| **Password Sampling** | Standard RNG | Modulo bias (`hex % 78`) | **`SHAKE-256` rejection sampling** + unbiased Fisher-Yates |
| **Dependencies** | Heavy package trees | External CSS CDN | **Zero runtime dependencies. Zero build step.** |

---

## How the Math Replaces the Database

1. **Deterministic 512-Bit Root Identity (`deriveIdentityToken`):** `First Name`, `Last Name`, and `Personal Secret` normalize (`UTF-8 NFC`, no-space lowercase names) into explicit byte-length framing (`TOKENV2:SEED|fLen:f|lLen:l|sLen:s`)—eliminating boundary collisions before running **150k PBKDF2-HMAC-SHA512** rounds, **64 MiB Argon2id**, and **KMAC-256** inside an isolated Worker. Same 3 inputs reconstruct the identical key and `5×5` visual sigil on any device. 
2. **Post-Quantum Local Envelope (`protectToken`):** Sealing your Master Password runs **210k PBKDF2-SHA512** + **64 MiB Argon2id**, deriving an independent 32-bit `SHA3-512` gatekeeper (`crcChunk`) plus AES-GCM keys wrapping a fresh **3,168-byte ML-KEM-1024** decapsulation key and your 512-bit `K_root`. Zero domains or generated passwords are ever saved.
3. **Isolated Execution & 3-Try Wipe:** Unlocked `K_root` stays sealed inside `SessionKeyBox` (`extractable: false`), unwrapping solely for `< 1 ms` derivations before `crypto.getRandomValues()` memory scrubbing. Three consecutive unlock failures wipe `localStorage` and session RAM automatically.
4. **Unbiased Credentials on Demand (`derivePassword`):** Target domains collapse cleanly (`https://www.GitHub.com/login` → `github.com`) and feed `KMAC-256` + `SHAKE-256` rejection sampling to produce **20-char Full**, **20-char Alphanumeric**, or **Dual 4 & 6-digit PINs** in `~0.06 ms` with **0.00% modulo bias**.

---

## Measured Speed Benchmarks

| Operation | Token v1 | Token v2 (Measured) | Notes |
| --- | --- | --- | --- |
| **Identity Root Derivation** | ~55,000 ms (tab frozen) | **~1,180 ms** (Worker) | 150k `PBKDF2-SHA512` + **64 MiB Argon2id** |
| **Master Password Seal / Unlock** | Instant XOR (`0 ms` KDF) | **~1,150 ms** (Worker) | 210k `PBKDF2-SHA512` + **64 MiB Argon2id** + **ML-KEM-1024** |
| **WebAuthn PRF Passkey Unlock** | N/A | **~50 ms** | Hardware biometric unwrap |
| **Per-Site Password / PIN Derive** | ~10 ms (biased) | **~0.06 ms** | `KMAC-256` + `SHAKE-256` rejection sampling |
| **CSPRNG Memory Wipe** | GC wait | **< 40 ms** | Random overwrite prior to `.fill(0)` |

---

## Honest Threat Boundaries

- **Infected Host OS / Rogue Extensions:** Strict CSP (`default-src 'self'`), zero `.innerHTML` sinks, and non-extractable Worker keys harden the browser enclave, yet no webpage can stop an OS keylogger or privileged extension inspecting active DOM inputs.
- **Weak Secrets Stay Weak:** **64 MiB Argon2id + ML-KEM-1024** makes each offline brute-force guess expensive, not invincible against `"password123"`. Choose high-entropy passphrases.
- **No Backdoor Recovery:** Trigger the 3-attempt wipe *and* forget your 3 identity details without a `.tok2` backup, and no reset link on Earth can restore your vault.

---

## Ecosystem & Platforms

- **[Web Platform (`./Web`)](./Web):**
  - **Obsidian Ledger UI (`/` & `/app/`):** Matte obsidian & champagne brass instrument design featuring a live **Zero-DB Derivation Proof**, 4-stage interactive cryptographic inspector, **Adversarial AI Security Audit** launcher (Claude, ChatGPT, Gemini), strict offline PWA (`sw.js`), timestamped 5-min auto-lock & 30 s clipboard overwrite, `.tok2` encrypted backups, and WebAuthn PRF passkeys.
- **[Chrome Extension (`./Extention`) — Available Now (`extention_v1.0.0`)](https://github.com/0xF35/token-v2/releases/tag/extention_v1.0.0):**
  - Live Manifest V3 extension sharing the exact same FIPS 202/203 & RFC 9106 core (`./Extention/crypto/`), site-root derivation, inline password-field injector UI, offscreen Worker session isolation, and wall-clock auto-lock timers. Download the packed release from [GitHub Releases (`extention_v1.0.0`)](https://github.com/0xF35/token-v2/releases/tag/extention_v1.0.0).
- **Native Desktop & Mobile:** Windows, macOS, Android, and iOS clients planned on the same deterministic key schedule.

---

## Repository Layout

| Path | Role |
| --- | --- |
| [`Web/index.html`](./Web/index.html) & [`Web/scripts/landing.js`](./Web/scripts/landing.js) | Landing page, Zero-DB hero proof board, 4-stage spec inspector & AI Audit |
| [`Web/app/index.html`](./Web/app/index.html) & [`Web/scripts/app.js`](./Web/scripts/app.js) | Offline Vault app, 3-try lockout, idle & clipboard timers, Passkeys |
| [`Web/scripts/crypto/`](./Web/scripts/crypto) | Zero-dependency SHA3/SHAKE/KMAC256, Argon2id, ML-KEM-1024, `SessionKeyBox` |
| [`Web/tests/`](./Web/tests) | NIST/RFC KAT vectors, OpenSSL 3.5 parity, CSP/DOM & Headless Chrome E2E |
| [`Extention/`](./Extention) | Chrome Manifest V3 extension ([`extention_v1.0.0` Release](https://github.com/0xF35/token-v2/releases/tag/extention_v1.0.0)) & [`sync-assets.mjs`](./Extention/sync-assets.mjs) |

---

## Verify Locally

Zero `npm install`. Zero build step. Requires Node.js 20+ (verified with Node v24, OpenSSL 3.5, and Chrome):

```bash
cd Web
node --test tests/crypto.test.mjs tests/browser-e2e.mjs
```

Serve locally:

```bash
cd Web
python -m http.server 8080 --bind 127.0.0.1
```

- Landing Page: `http://127.0.0.1:8080/`
- Vault App: `http://127.0.0.1:8080/app/`

---

## License

MIT License — see [`Web/LICENSE`](./Web/LICENSE).
