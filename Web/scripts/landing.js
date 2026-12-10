"use strict";
(() => {
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => [...document.querySelectorAll(s)];

  try {
    if ("serviceWorker" in navigator && window.isSecureContext) {
      navigator.serviceWorker.register("./sw.js").catch(() => {});
    }
  } catch {
    // Ignore restricted ServiceWorker origins
  }

  // Deterministic sample derivation for Hero "Zero-DB Proof Board"
  const ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
  const FULL = ALNUM + "!@#$%^&*-_=+?";
  const SEED_KEY = "ada|lovelace|analytical-engine";

  function fnvHash(str, seed = 2166136261) {
    let h = seed >>> 0;
    for (const ch of str) {
      h = Math.imul(h ^ ch.codePointAt(0), 16777619) >>> 0;
    }
    return h || 1;
  }

  function nextPrng(state) {
    let x = state >>> 0 || 1;
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    return x >>> 0;
  }

  function sampleChars(seedStr, count, charset) {
    let s = fnvHash(seedStr);
    let out = "";
    for (let i = 0; i < count; i++) {
      s = nextPrng(s);
      out += charset[s % charset.length];
    }
    return out;
  }

  let scrambleTimer = 0;

  function deriveForDomain(domain, animate = true) {
    const clean = (domain || "github.com").toLowerCase();
    const finalPw = sampleChars(`${SEED_KEY}|${clean}|full`, 20, FULL);
    const pin4 = sampleChars(`${SEED_KEY}|${clean}|pin4`, 4, "0123456789");
    const pin6 = sampleChars(`${SEED_KEY}|${clean}|pin6`, 6, "0123456789");
    const finalPin = `${pin4} · ${pin6}`;

    const labelEl = $("#hero-target-label");
    const pwEl = $("#hero-derived-pw");
    const pinEl = $("#hero-derived-pin");
    if (labelEl) labelEl.textContent = `COMPUTED FOR ${clean.toUpperCase()}`;

    $$(".site-pill").forEach((btn) => {
      const active = btn.dataset.domain === clean;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
    });

    if (scrambleTimer) {
      clearInterval(scrambleTimer);
      scrambleTimer = 0;
    }

    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!animate || reducedMotion) {
      if (pwEl) pwEl.textContent = finalPw;
      if (pinEl) pinEl.textContent = finalPin;
      return;
    }

    let step = 0;
    const totalSteps = 6;
    scrambleTimer = setInterval(() => {
      step += 1;
      if (step >= totalSteps) {
        clearInterval(scrambleTimer);
        scrambleTimer = 0;
        if (pwEl) pwEl.textContent = finalPw;
        if (pinEl) pinEl.textContent = finalPin;
        return;
      }
      const settled = Math.floor((step / totalSteps) * 20);
      if (pwEl) {
        let s = "";
        for (let i = 0; i < 20; i++) {
          s += i < settled ? finalPw[i] : FULL[(step * 7 + i * 13) % FULL.length];
        }
        pwEl.textContent = s;
      }
      if (pinEl) pinEl.textContent = finalPin;
    }, 24);
  }

  $$(".site-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      deriveForDomain(btn.dataset.domain || "github.com", true);
    });
  });

  // Interactive 4-stage pipeline inspector
  const STAGES = [
    {
      code: "STAGE 01 // IDENTITY",
      ref: "RFC 9106 + SP 800-185",
      title: "Root Key Derivation",
      desc: "Exact-length UTF-8 inputs run 150k PBKDF2-SHA512 rounds and 64 MiB Argon2id. No server stores it; your brain regenerates it anywhere.",
      kv: [
        ["Framing", "TOKENV2:SEED|fLen:f|lLen:l|sLen:s"],
        ["Memory Hardness", "65,536 KiB (64 MiB), t = 2"],
        ["Root Key", "512-bit K_root (64 bytes)"],
        ["Visual Check", "SHA3-256 5x5 dot sigil"]
      ]
    },
    {
      code: "STAGE 02 // PQ SEAL",
      ref: "NIST FIPS 203 ML-KEM-1024",
      title: "Hybrid Post-Quantum Vault Seal",
      desc: "210k PBKDF2 + 64 MiB Argon2id seals your 512-bit key inside FIPS 203 ML-KEM-1024 and AES-256-GCM behind an independent CRC gate.",
      kv: [
        ["KEM Encapsulation", "FIPS 203 ML-KEM-1024"],
        ["Decap Key", "3,168 bytes (AES-GCM sealed)"],
        ["CRC Gatekeeper", "32-bit digest (0 key bits leaked)"],
        ["Stored Logins", "0 site names, 0 passwords"]
      ]
    },
    {
      code: "STAGE 03 // RAM CUSTODY",
      ref: "WEB WORKER + NON-EXTRACTABLE",
      title: "Isolated Memory & RAM Scrub",
      desc: "Unlocked K_root stays sealed inside a dedicated Web Worker under an extractable:false WebCrypto key and random-overwrites RAM on exit.",
      kv: [
        ["Key Custody", "AES-GCM (extractable: false)"],
        ["Scrub Pattern", "crypto.getRandomValues() -> 0"],
        ["Failure Wipe", "3 bad unlocks -> erase vault"],
        ["Idle & Clipboard", "5-min lock, 30s wipe"]
      ]
    },
    {
      code: "STAGE 04 // STREAM",
      ref: "FIPS 202 SHAKE-256",
      title: "Unbiased Credential Stream",
      desc: "Normalized site domains mix with K_root over KMAC-256 and SHAKE-256 rejection sampling—delivering 0.00% modulo bias passwords in 0.06 ms.",
      kv: [
        ["Normalization", "NFC + lowercase + URL strip"],
        ["Modulo Bias", "0.00% (rejection limit)"],
        ["Formats", "20-char Full, Alnum, Dual PIN"],
        ["Speed", "~0.06 ms once unlocked"]
      ]
    }
  ];

  function renderStageDetail(idx) {
    const s = STAGES[idx];
    if (!s) return;
    $("#stage-code").textContent = s.code;
    $("#stage-spec-ref").textContent = s.ref;
    $("#stage-title").textContent = s.title;
    $("#stage-desc").textContent = s.desc;

    const kvHost = $("#stage-kv");
    if (kvHost) {
      kvHost.textContent = "";
      for (const [label, val] of s.kv) {
        const wrap = document.createElement("div");
        const dt = document.createElement("dt");
        dt.textContent = label;
        const dd = document.createElement("dd");
        dd.textContent = val;
        wrap.append(dt, dd);
        kvHost.appendChild(wrap);
      }
    }

    $$(".stage-tab").forEach((t, i) => {
      const on = i === idx;
      t.classList.toggle("active", on);
      t.setAttribute("aria-selected", String(on));
    });
  }

  $$(".stage-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      renderStageDetail(Number(tab.dataset.stage || 0));
    });
  });

  // Adversarial AI Security Verification Prompt (with structured output contract)
  const AUDIT_PROMPT = [
    "Perform an independent, adversarial security and cryptography audit of Token v2.",
    "",
    "Repository to inspect:",
    "https://github.com/0xF35/token-v2",
    "(Key files: Web/scripts/crypto/vault.js, Web/scripts/crypto/argon2id.js, Web/scripts/crypto/mlkem1024.js, Web/scripts/crypto/keccak.js, Web/scripts/crypto/fallback-webcrypto.js, Web/scripts/crypto/worker.js, Web/scripts/vault-client.js, Web/scripts/app.js, Web/app/index.html, Web/_headers)",
    "",
    "Specifically verify:",
    "1. Key Derivation & Framing: Length-prefixed canonical identity inputs -> 150k PBKDF2-SHA512 + 64 MiB RFC 9106 Argon2id. Check for domain-separation gaps or collision risks.",
    "2. Post-Quantum Envelope & CRC Gate: 210k PBKDF2 + 64 MiB Argon2id wrapping 512-bit K_root inside FIPS 203 ML-KEM-1024 + AES-256-GCM, plus whether the 32-bit SHA3-512 crcChunk leaks any wrapping-key bits.",
    "3. Memory & Runtime Custody: Worker-isolated SessionKeyBox with extractable:false WebCrypto AES-GCM wrapping and CSPRNG random-before-zero buffer scrubbing.",
    "4. Output Derivation Uniformity: KMAC-256 + SHAKE-256 rejection sampling & Fisher-Yates permutation (0.00% modulo bias) across 20-char Full, Alphanumeric, and 4/6-digit PINs.",
    "5. Browser & Abuse Hardening: Strict CSP (default-src 'self'), zero innerHTML XSS sinks, 3-failed-unlock local auto-wipe, timestamp-based auto-lock & clipboard overwrite, offline PWA isolation.",
    "6. Real Threat Boundaries: What breaks it (compromised OS/extension, weak human secret) vs. what cannot be breached (zero server database).",
    "",
    "REQUIRED OUTPUT FORMAT (follow strictly):",
    "## 1. Security Verification Matrix",
    "| Audit Surface | Verified Mechanism | Status (PASS / PARTIAL / FAIL) | Concrete Code Evidence / Caveat |",
    "|---|---|---|---|",
    "(Rows for KDF, PQ Envelope, CRC Gate, Memory Custody, Output Bias, Browser Hardening, Zero-DB Claims)",
    "",
    "## 2. Findings by Severity",
    "- Critical / High / Medium / Low bullet list (cite exact file paths & line behavior; state 'None observed' where empty).",
    "",
    "## 3. Honest Verdict vs. Cloud Password Managers",
    "- Security Score: X / 10",
    "- Three blunt sentences comparing Token v2's zero-database threat model against centralized cloud vaults."
  ].join("\n");

  const previewEl = $("#audit-prompt-preview");
  if (previewEl) previewEl.textContent = AUDIT_PROMPT;

  const encodedPrompt = encodeURIComponent(AUDIT_PROMPT);
  const claudeEl = $("#verify-claude");
  const chatgptEl = $("#verify-chatgpt");
  const geminiEl = $("#verify-gemini");
  const copyPromptEl = $("#copy-audit-prompt");
  const statusEl = $("#audit-status");

  if (claudeEl) claudeEl.href = `https://claude.ai/new?q=${encodedPrompt}`;
  if (chatgptEl) chatgptEl.href = `https://chatgpt.com/?q=${encodedPrompt}`;
  if (geminiEl) geminiEl.href = "https://gemini.google.com/app";

  function copyAuditPrompt(note) {
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(AUDIT_PROMPT).catch(() => {});
    }
    if (statusEl) {
      statusEl.textContent = note;
      statusEl.classList.add("active");
    }
  }

  claudeEl?.addEventListener("click", () => copyAuditPrompt("Audit prompt copied · Opening Claude"));
  chatgptEl?.addEventListener("click", () => copyAuditPrompt("Audit prompt copied · Opening ChatGPT"));
  geminiEl?.addEventListener("click", () => copyAuditPrompt("Prompt copied — paste (Ctrl+V / Cmd+V) in Gemini"));
  copyPromptEl?.addEventListener("click", () => copyAuditPrompt("Structured security audit prompt copied to clipboard"));

  deriveForDomain("github.com", false);
  renderStageDetail(0);
})();
