<p align="center">
  <img src="./static/banner.jpg" alt="Token v2 — Zero Database. Post-Quantum Math." width="100%" />
</p>

<h1 align="center">Token v2</h1>

<p align="center">
  <strong>Cloud password managers are centralized honeypots with great PR. Token v2 deletes the database completely.</strong><br />
  Zero servers. Zero synced vaults. Zero stored site names. Zero stored passwords. Pure post-quantum math in your browser.
</p>

<p align="center">
  <a href="https://token-v2.0xf35.in/"><strong>Live Site</strong></a> •
  <a href="https://token-v2.0xf35.in/app/"><strong>Launch Vault (/app)</strong></a> •
  <a href="https://token-v2.0xf35.in/llms.txt"><strong>llms.txt</strong></a> •
  <a href="https://github.com/0xF35/token-v1"><strong>Token v1 (Legacy)</strong></a>
</p>

---

## Stop Paying SaaS Companies to Hold Your Keys

Every mainstream password manager sells the exact same fairy tale: *"Put every bank, exchange, email, and SSH key you own into one encrypted blob, upload it to our cloud servers, pay us every month, and trust us never to get breached."*

History says otherwise. Vault dumps happen. Backups leak. Inside threats exist. And anything sitting on someone else's server today is **free target practice for "Harvest Now, Decrypt Later" quantum adversaries tomorrow**.

**Token v2 rejects the entire premise.**
There is no server. There is no user account. There is no database of logins to leak in the first place. Your browser derives your **512-bit Root Identity** locally from your personal identity inputs, seals it locally using **NIST FIPS 203 ML-KEM-1024** + **AES-256-GCM** + **64 MiB Argon2id**, holds the unlocked key inside an isolated **Web Worker + non-extractable WebCrypto hardware key box**, overwrites wiped buffers with **CSPRNG random bytes before zeroing**, and **erases the vault automatically after 3 wrong Master Password attempts**.

No breach notification email will ever come from Token v2—because there is nothing to breach.

---

## End-to-End Architecture

```mermaid
flowchart TB
  subgraph Browser["Client Browser Origin (https://token-v2.0xf35.in) — Strict CSP: default-src 'self'"]
    UI["/app/ Vault UI<br/>Zero Plaintext Root Key in UI State | Zero .innerHTML Sinks<br/>5-min Idle Lock | 30s Clipboard Clear | Lockout After 3 Bad Tries"]
    PK["Optional WebAuthn PRF<br/>Hardware / Biometric Unlock"]

    subgraph Worker["Isolated Web Worker (scripts/crypto/worker.js)"]
      ID["Identity Derivation<br/>Canonical Frame -> PBKDF2-SHA512 (150k) -> Argon2id (64 MiB, t=2) -> KMAC-256"]
      SEAL["Post-Quantum Sealing<br/>PBKDF2-SHA512 (210k) -> Argon2id (64 MiB, t=2) -> ML-KEM-1024 + AES-256-GCM"]
      BOX["createSessionKeyBox()<br/>K_root Kept Sealed in Non-Extractable WebCrypto AES-256-GCM CryptoKey<br/>Unwrapped for sub-ms per call -> secureWipe() CSPRNG Random -> 0"]
      DERIVE["Stateless Site Derivation<br/>Normalized Domain -> KMAC-256 -> SHAKE-256 Rejection Sampling"]
    end

    LS[("localStorage<br/>token_v2_vault (Sealed Envelope Only)<br/>token_v2_unlock_attempts (3-Try Self-Destruct)<br/>0 Website Names | 0 Stored Passwords")]
  end

  CLOUD["Cloud Servers / Sync DBs / Analytics / Trackers"] -. "ZERO NETWORK TRAFFIC POST-LOAD" .- Browser

  UI -->|"Commands + Domain Name Only"| Worker
  ID --> BOX
  BOX --> SEAL
  SEAL --> LS
  LS -->|"3rd Failed Unlock -> Immediate Full Wipe"| UI
  PK <-->|"Hardware PRF Unwrap in Worker"| BOX
  BOX --> DERIVE
```

---

## Why Legacy Tools & Cloud Vaults Look Ancient Here

| Security Dimension | Typical Cloud Password Manager | Token v1 (Our Own Legacy Prototype) | Token v2 |
| --- | --- | --- | --- |
| **Attack Surface on Servers** | Centralized vault buckets & billing DBs | 0 servers | **0 servers (`connect-src 'self'`, strict CSP)** |
| **What Gets Written to Storage** | Encrypted database of *every site, username & password* | XOR blob + leaked key prefix | **0 site names, 0 passwords.** Only sealed PQ envelope (`token_v2_vault`) |
| **Post-Quantum Resistance** | Mostly classical AES/RSA/ECC vault sync | None (raw XOR) | **NIST FIPS 203 ML-KEM-1024 (Cat-5)** + `KMAC-256` + `AES-256-GCM` |
| **Offline Brute-Force Cost** | Variable; often classical PBKDF2 alone | 50–60s UI freeze, zero salt | **PBKDF2-HMAC-SHA512 (210k)** + **RFC 9106 Argon2id (`64 MiB`, `t=2`, `p=1`)** |
| **CRC Gatekeeper** | Server checks account auth | Stored `password.slice(0, 4)` (leaked 16 bits of key!) | **32-bit `SHA3-512` domain-separated gate** — leaks **0 bits** of wrapping keys |
| **RAM Custody While Unlocked** | Plaintext JS objects/arrays in UI memory | Plaintext in `localStorage` | **Isolated Worker + non-extractable WebCrypto `AES-256-GCM` RAM wrapper** |
| **Memory Scrubbing** | Wait for garbage collector whenever | `.fill(0)` at best | **`secureWipe()` overwrites with `crypto.getRandomValues()` BEFORE `.fill(0)`** |
| **Brute-Force Unlock Defense** | Unlimited offline guesses once file copied | Unlimited | **3 wrong Master Password tries = automatic browser vault self-destruct** |
| **Password Uniformity** | Random generator | Modulo bias (`hex % 78`) | **SHAKE-256 XOF rejection sampling** + unbiased Fisher-Yates shuffle |
| **External Dependencies** | Massive runtime dependency trees | 366 KB Tailwind JIT CDN | **Zero runtime dependencies. Zero build step.** Verified vs OpenSSL 3.5 |

---

## Inside the Cryptographic Engine

No shortcuts, no invented primitives, and zero black-box npm bloat. Every cipher runs natively as auditable, dependency-free ES modules (`scripts/crypto/`) verified against official **NIST/RFC KAT vectors** and **OpenSSL 3.5**.

### 1. Identity Derivation & Hybrid Post-Quantum Sealing (`protectToken`)

```mermaid
flowchart LR
  subgraph Identity["Deterministic 512-bit Root Identity"]
    IN["First Name + Last Name<br/>+ Personal Secret"] -->|"canonicalSeedFrame()<br/>UTF-8 NFC + Length Prefixes"| P1["PBKDF2-SHA512<br/>150,000 rounds"]
    P1 --> A1["Argon2id<br/>64 MiB, t=2, p=1"]
    A1 --> K1["KMAC-256<br/>'TOKENV2-IDENTITY-ROOT'"]
    K1 --> KROOT["64-byte K_root<br/>+ 5x5 Deterministic Dot Sigil"]
  end

  subgraph Wrap["Master Password Post-Quantum Envelope"]
    MP["Master Password<br/>+ 32B Random Salt"] --> P2["PBKDF2-SHA512<br/>210,000 rounds"]
    P2 --> A2["Argon2id<br/>64 MiB, t=2, p=1"]
    A2 --> KM["KMAC-256 -> K_master (64B)"]

    KM -->|"SHA3-512 Domain Hash"| CRC["crcChunk (first 8 hex = 32 bits)"]
    KM -->|"KMAC-256 ('TOKENV2-KEK')"| KEK["K_kek (32B)"]
    KM -->|"KMAC-256 ('TOKENV2-SYM')"| KSYM["K_sym (32B)"]

    KEM["CSPRNG ML-KEM-1024 KeyGen + Encaps<br/>ek (1568B), ctKem (1568B), dk (3168B), ssKem (32B)"] -->|"Wrap dk"| WDK["wrappedDk = AES-256-GCM(K_kek, dk)<br/>AAD = 'TOKENV2-DK|' + crc + salt"]
    KEM -->|"Mix ssKem + K_sym"| KV["K_vault = KMAC-256(ssKem, K_sym)"]
    KROOT -->|"Double-Sealed AEAD"| WROOT["wrappedRoot = AES-256-GCM(K_vault, K_root)<br/>AAD = 'TOKENV2-ROOT|' + crc + SHA3-256(ek)"]
    KV --> WROOT
  end
```

- **Eliminated Boundary Ambiguity:** Inputs are normalized (`NFC`, lowercased names) and framed with explicit byte lengths (`TOKENV2:SEED|fLen:f|lLen:l|sLen:s`) so `"al" + "ice"` can never collide with `"a" + "lice"`.
- **Zero-Leak Gatekeeper:** `crcChunk` is derived from `SHA3-512("TOKENV2-CRC-GATEKEEPER|" || K_master || salt)` — completely domain-separated from `K_kek` and `K_sym`. Compromising `crcChunk` gives an attacker **zero bits** of encryption key material.
- **Unbiased Passwords & PINs:** Domain names are cleanly normalized (`https://www.GitHub.com/login` → `github.com`), mixed via `KMAC-256`, expanded with `SHAKE-256`, rejection-sampled (`limit = 256 - (256 % N)`), and Fisher-Yates shuffled into:
  - Fixed **20-char Full Password** (uppercase, lowercase, digits, symbols guaranteed)
  - Fixed **20-char Alphanumeric Password**
  - Dual **4-digit & 6-digit PINs**

### 2. Disk Custody, RAM Sealing & 3-Attempt Self-Destruct

```mermaid
flowchart TD
  STORE["Persistent Browser Storage<br/>• token_v2_vault: salt, crcChunk, ek, ctKem, wrappedDk, wrappedRoot<br/>• token_v2_passkey (optional WebAuthn PRF wrap)<br/>• token_v2_unlock_attempts (persistent counter)"]

  STORE -->|"User enters Master Password"| UNLOCK{"Verify CRC Gate &<br/>Unwrap AES-256-GCM + ML-KEM-1024<br/>in Worker"}

  UNLOCK -->|"Success"| WORKER["Reset attempts = 0<br/>Seal K_root inside Worker via<br/>createSessionKeyBox() (extractable: false)"]
  UNLOCK -->|"Wrong Password"| INC["Increment token_v2_unlock_attempts<br/>(persists across page refreshes)"]

  INC -->|"1 or 2 failures"| WARN["Display remaining tries (#unlock-attempts-hint)<br/>Return to #panel-unlock"]
  INC -->|"3rd consecutive failure"| WIPE["AUTO-WIPE TRIGGERED<br/>• clearVault() & clearPasskeyEnvelope()<br/>• resetUnlockAttempts()<br/>• secureWipe() CSPRNG -> 0 in RAM<br/>• Redirect cleanly to Create Identity"]
```

---

## Honest Threat Boundaries (No Security Theater)

Any security tool claiming *"100% unhackable in every scenario"* is lying to you. Here is Token v2's real line in the sand:

1. **You can NEVER beat kernel malware or rogue extensions from a webpage.**
   We isolate `K_root` in a Web Worker, wrap it under a non-extractable `AES-256-GCM` `CryptoKey`, overwrite wiped arrays with CSPRNG noise before `.fill(0)`, enforce `default-src 'self'`, and eliminated every `.innerHTML` sink in the codebase. Still, if you install shady Chrome extensions with page-read permissions or run keyloggers on an infected OS, **the OS/extension sees what you type**. Keep a clean browser profile.
2. **Trash passwords produce trash security.**
   Requiring `PBKDF2 (210k)` + `Argon2id (64 MiB)` + `ML-KEM-1024` + `3-try auto-wipe` punishes attackers—unless someone backs up a `.tok2` file protected by `"password123"`. Use a real Master Password and a real Personal Secret.
3. **Zero recovery backdoors means ZERO recovery.**
   If you lose all 3 identity inputs **and** blow through 3 wrong Master Password unlocks without an external `.tok2` backup, your vault is gone. That is the price of true zero-knowledge math.

---

## Features & Engineering Highlights

- **Kinetic WebGL Showcase (`/`):** Cursor-reactive wireframe torus particle morphing engine ([`scripts/landing.js`](./scripts/landing.js)) with **2D omnidirectional drag rotation**, per-section rotation isolation, smooth mobile adaptation, live stateless simulator, CPU speed benchmark, and `token-v2-acid` design.
- **Standalone Zero-DB Vault App (`/app/`):** Full identity derivation, Master Password protection, CRC-gated unlock with 3-attempt auto-wipe, in-session Master Password rotation, locked-guarded `.tok2` export/import, optional **WebAuthn PRF Passkey** quick-unlock, 5-minute RAM auto-lock, and 30-second clipboard clear.
- **Offline PWA + Edge Headers + AI/Search Discovery:** Works completely offline via Service Worker ([`sw.js`](./sw.js)), ships strict security headers ([`_headers`](./_headers)), and includes structured Schema.org JSON-LD, [`sitemap.xml`](./sitemap.xml), [`robots.txt`](./robots.txt), [`llms.txt`](./llms.txt), and [`llms-full.txt`](./llms-full.txt).

---

## Repository Structure

```text
token-v2/
├── _headers                          # Cloudflare Pages CSP, HSTS & framing headers
├── sw.js                             # Offline PWA Service Worker
├── index.html                        # WebGL landing page & interactive simulator
├── robots.txt                        # Crawler policy (search engines + AI bots)
├── sitemap.xml                       # Canonical URL index
├── llms.txt                          # Concise LLM/AI-agent reference
├── llms-full.txt                     # Full technical specification for AI agents
├── app/
│   └── index.html                    # Zero-database Vault application (/app/)
├── scripts/
│   ├── app.js                        # Vault UI state, 3-try lockout & session controls
│   ├── landing.js                    # WebGL particle morpher, drag rotation & benchmark
│   ├── passkey.js                    # Optional WebAuthn PRF biometric wrapping
│   ├── vault-client.js               # Worker bridge, localStorage & unlock attempt counter
│   └── crypto/
│       ├── keccak.js                 # FIPS 202 (SHA3/SHAKE), SP 800-185 (KMAC256), secureWipe()
│       ├── argon2id.js               # RFC 9106 Argon2id + BLAKE2b (64 MiB hardened)
│       ├── mlkem1024.js              # NIST FIPS 203 ML-KEM-1024 + implicit CCA rejection
│       ├── fallback-webcrypto.js     # Pure-JS PBKDF2-SHA512 & AES-256-GCM fallback (file://)
│       ├── vault.js                  # Canonical framing, PQ sealing, SessionKeyBox & generator
│       └── worker.js                 # Isolated Web Worker holding sealed session K_root
├── styles/
│   ├── landing.css                   # token-v2-acid landing styles
│   └── style.css                     # Vault application styles
├── static/                           # App icons, OG banner, manifest & local Geist fonts
└── tests/
    ├── crypto.test.mjs               # OpenSSL 3.5 interop, NIST/RFC KAT, DOM/CSP & fallback tests
    └── browser-e2e.mjs               # Headless Chrome E2E (landing, mobile, 3-try wipe, worker)
```

---

## Run Locally & Verify Every Claim

**Zero npm install. Zero bundlers. Zero excuses.**

### 1. Run the Full Automated Verification Suite
Requires Node.js 20+ (verified on Node v24 with OpenSSL 3.5 and Chrome/Edge installed):
```bash
node --test tests/crypto.test.mjs tests/browser-e2e.mjs
```
This tests SHA3/SHAKE/KMAC256 KAT vectors, OpenSSL 3.5 ML-KEM-1024 & Argon2id interop, non-extractable `SessionKeyBox` memory isolation, zero `.innerHTML` / CSP hygiene, and a full Headless Chrome flow including the 3-attempt vault auto-wipe.

### 2. Serve Locally
```bash
python -m http.server 8080 --bind 127.0.0.1
```
- Landing Page: `http://127.0.0.1:8080/`
- Vault App: `http://127.0.0.1:8080/app/`

---

## License

MIT License — see [`LICENSE`](./LICENSE).
