import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { deriveIdentityToken, derivePassword } from '../crypto/vault.js';
import { injectDerivedSecret } from '../scripts/autofill.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, '..');
const webCryptoDir = path.resolve(__dirname, '..', '..', 'Web', 'scripts', 'crypto');

const CHROME_CANDIDATES = [
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe'
];
const CHROME_PATH = CHROME_CANDIDATES.find((p) => fs.existsSync(p)) || '';

class CDPClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
  }

  async connect() {
    await new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve, { once: true });
      this.ws.addEventListener('error', reject, { once: true });
    });
    this.ws.addEventListener('message', (msg) => {
      const data = JSON.parse(msg.data);
      if (data.id && this.pending.has(data.id)) {
        const { resolve, reject } = this.pending.get(data.id);
        this.pending.delete(data.id);
        if (data.error) reject(new Error(data.error.message));
        else resolve(data.result);
      }
    });
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalJS(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true
    });
    if (res.exceptionDetails) {
      throw new Error(res.exceptionDetails.exception?.description || res.exceptionDetails.text);
    }
    return res.result?.value;
  }

  close() {
    this.ws.close();
  }
}

async function waitFor(fn, timeoutMs = 15000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const val = await fn();
    if (val) return val;
    await new Promise((r) => setTimeout(r, 80));
  }
  throw new Error('Timed out waiting for condition');
}

test('Extension crypto sync parity, MV3 manifest CSP, DOM hygiene & JS syntax', () => {
  const extCryptoDir = path.join(extDir, 'crypto');
  const webFiles = fs.readdirSync(webCryptoDir).filter((f) => f.endsWith('.js')).sort();
  const extFiles = fs.readdirSync(extCryptoDir).filter((f) => f.endsWith('.js')).sort();
  assert.deepEqual(extFiles, webFiles);

  for (const f of webFiles) {
    const h1 = crypto.createHash('sha256').update(fs.readFileSync(path.join(webCryptoDir, f))).digest('hex');
    const h2 = crypto.createHash('sha256').update(fs.readFileSync(path.join(extCryptoDir, f))).digest('hex');
    assert.equal(h2, h1, `Extension crypto/${f} drifted from Web/scripts/crypto/${f}`);
  }

  const manifest = JSON.parse(fs.readFileSync(path.join(extDir, 'manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.content_security_policy.extension_pages, "script-src 'self'; object-src 'none';");
  assert.ok(manifest.permissions.includes('activeTab'));
  assert.ok(manifest.content_scripts.some((c) => c.js.includes('scripts/badge-overlay.js')));

  const appSrc = fs.readFileSync(path.join(extDir, 'scripts', 'ext-app.js'), 'utf8');
  const neededIds = [...appSrc.matchAll(/\$\('([^']+)'\)/g)].map((m) => m[1]);
  for (const page of ['popup.html', 'sidepanel.html', 'vault.html']) {
    const html = fs.readFileSync(path.join(extDir, page), 'utf8');
    assert.ok(!html.includes(' style="'), `${page} must not use inline style attributes`);
    assert.ok(!html.includes('class="chips"'), `${page} must not include site suggestion chips`);
    for (const id of new Set(neededIds)) {
      if (id === 'open-sidepanel-btn' && page !== 'popup.html') continue;
      assert.ok(html.includes(`id="${id}"`), `${page} missing id="${id}"`);
    }
  }

  const jsPaths = [
    path.join(extDir, 'background.js'),
    path.join(extDir, 'offscreen.js'),
    path.join(extDir, 'sync-assets.mjs'),
    path.join(extDir, 'scripts', 'ext-app.js'),
    path.join(extDir, 'scripts', 'utils.js'),
    path.join(extDir, 'scripts', 'autofill.js'),
    path.join(extDir, 'scripts', 'badge-overlay.js')
  ];
  for (const jp of jsPaths) {
    const code = fs.readFileSync(jp, 'utf8');
    assert.ok(!code.includes('innerHTML'), `${jp} must never use innerHTML`);
    execFileSync(process.execPath, ['--check', jp]);
  }
  const badgeCode = fs.readFileSync(path.join(extDir, 'scripts', 'badge-overlay.js'), 'utf8');
  assert.match(badgeCode, /\.trigger[\s\S]*?box-shadow:\s*none/, 'Inline trigger button must have zero shadow');
});

test('Chrome MV3 Extension E2E: Create, Seal, Cross-Platform Parity, ActiveTab Autofill & 3-Try Wipe', async (t) => {
  if (!CHROME_PATH) {
    t.skip('Chrome binary not found');
    return;
  }

  // Serve mock target login page with real + confirm + hidden honeypot fields
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!DOCTYPE html><html><body>
      <form id="login-form">
        <input id="user" type="text" autocomplete="username" />
        <input id="pw1" type="password" autocomplete="new-password" />
        <input id="pw2" type="password" autocomplete="new-password" />
        <input id="honeypot" type="password" style="opacity:0; position:fixed; left:-9999px;" />
      </form>
      <script>
        window.__events = 0;
        for (const id of ['pw1', 'pw2']) {
          const el = document.getElementById(id);
          el.addEventListener('input', () => { window.__events++; });
          el.addEventListener('change', () => { window.__events++; });
        }
      </script>
    </body></html>`);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const targetUrl = `http://127.0.0.1:${server.address().port}/login`;

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tok2-ext-'));
  const proc = spawn(
    CHROME_PATH,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-first-run',
      '--no-default-browser-check',
      `--disable-extensions-except=${extDir}`,
      `--load-extension=${extDir}`,
      '--remote-debugging-port=0',
      `--user-data-dir=${userDataDir}`,
      'about:blank'
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] }
  );

  let client;
  let targetClient;
  try {
    const wsUrl = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Chrome startup timeout')), 12000);
      proc.stderr.on('data', (chunk) => {
        const m = chunk.toString().match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (m) {
          clearTimeout(timer);
          resolve(m[1]);
        }
      });
    });

    const port = new URL(wsUrl).port;
    const extId = await waitFor(async () => {
      const targets = await fetch(`http://127.0.0.1:${port}/json/list`).then((r) => r.json());
      const swTargets = targets.filter((x) => x.url?.startsWith('chrome-extension://') && x.url.endsWith('/background.js'));
      for (const swT of swTargets) {
        try {
          const swCli = new CDPClient(swT.webSocketDebuggerUrl);
          await swCli.connect();
          await swCli.send('Runtime.enable');
          const m = await swCli.evalJS('fetch(chrome.runtime.getURL("manifest.json")).then(r => r.json()).then(x => x.name).catch(() => "")');
          swCli.close();
          if (String(m).startsWith('Token v2')) {
            return new URL(swT.url).hostname;
          }
        } catch {
          // Ignore built-in extension targets
        }
      }
      return null;
    });

    const targets = await fetch(`http://127.0.0.1:${port}/json/list`).then((r) => r.json());
    const pageTarget = targets.find((x) => x.type === 'page') || targets[0];
    client = new CDPClient(pageTarget.webSocketDebuggerUrl);
    await client.connect();
    await client.send('Page.enable');
    await client.send('Runtime.enable');

    // Open target login page first, then open extension workspace tab directly
    const loginTabRes = await client.send('Target.createTarget', { url: targetUrl });
    const extTabRes = await client.send('Target.createTarget', { url: `chrome-extension://${extId}/vault.html` });
    const allTargets = await fetch(`http://127.0.0.1:${port}/json/list`).then((r) => r.json());
    const loginTarget = allTargets.find((x) => x.id === loginTabRes.targetId);
    const extPageTarget = allTargets.find((x) => x.id === extTabRes.targetId);
    targetClient = new CDPClient(loginTarget.webSocketDebuggerUrl);
    await targetClient.connect();
    await targetClient.send('Runtime.enable');
    await waitFor(() => targetClient.evalJS('document.readyState === "complete"'));

    client.close();
    client = new CDPClient(extPageTarget.webSocketDebuggerUrl);
    await client.connect();
    await client.send('Page.enable');
    await client.send('Runtime.enable');
    await waitFor(() => client.evalJS('document.readyState === "complete" && !!document.getElementById("create-form")'));

    // Check web-to-extension deterministic password parity
    const webIdentity = await deriveIdentityToken('ada', 'lovelace', 'Quantum Secret2026');
    const expectedLocalPw = derivePassword(webIdentity.tokenBytes, {
      platform: '127.0.0.1',
      version: 1,
      mode: 'full',
      length: 20
    }).password;

    // 1. Create identity with space-stripping & auto-lowercasing
    const cleanedNames = await client.evalJS(`(() => {
      const fn = document.getElementById('first-name');
      const ln = document.getElementById('last-name');
      fn.value = '  Ada ';
      ln.value = 'LoVe Lace ';
      fn.dispatchEvent(new Event('input'));
      ln.dispatchEvent(new Event('input'));
      return { first: fn.value, last: ln.value };
    })()`);
    assert.equal(cleanedNames.first, 'ada');
    assert.equal(cleanedNames.last, 'lovelace');

    await client.evalJS(`(() => {
      document.getElementById('secret').value = 'Quantum Secret2026';
      document.getElementById('create-form').requestSubmit();
    })()`);

    await waitFor(() => client.evalJS('!document.getElementById("panel-protect").classList.contains("hidden")'), 20000);
    const sigilDots = await client.evalJS('document.querySelectorAll("#protect-sigil-svg circle").length');
    assert.equal(sigilDots, 25);

    // 2. Seal vault
    await client.evalJS(`(() => {
      document.getElementById('masterpassword').value = 'MasterPass2026!';
      document.getElementById('c-masterpassword').value = 'MasterPass2026!';
      document.getElementById('protect-form').requestSubmit();
    })()`);
    await waitFor(() => client.evalJS('!document.getElementById("panel-home").classList.contains("hidden")'), 20000);

    // Always use root domain (verify subdomain/URL extraction & mismatch defense)
    const rootParityPw = derivePassword(webIdentity.tokenBytes, {
      platform: 'github.com',
      version: 1,
      mode: 'full',
      length: 20
    }).password;
    await client.evalJS(`(() => {
      const p = document.getElementById('platform');
      p.value = 'https://gist.github.com/login';
      p.dispatchEvent(new Event('input'));
    })()`);
    await waitFor(async () => (await client.evalJS('document.getElementById("result-password").value')) === rootParityPw);
    const rootHint = await client.evalJS('document.getElementById("platform-normalized-hint").textContent');
    assert.equal(rootHint, 'Root: github.com', 'UI must derive using site root domain automatically');

    // Derive password for 127.0.0.1 and verify idle timer stays intact across popup reopen
    await client.evalJS(`(() => {
      const p = document.getElementById('platform');
      p.value = '127.0.0.1';
      p.dispatchEvent(new Event('input'));
    })()`);
    await waitFor(async () => (await client.evalJS('document.getElementById("result-password").value')) === expectedLocalPw);
    const extPw = await client.evalJS('document.getElementById("result-password").value');
    assert.equal(extPw, expectedLocalPw, 'Extension must derive byte-for-byte identical password to Web engine');

    // Record lockDeadline BEFORE switching modes & opening popup.html and assert countdown never resets
    const deadlineBeforePopup = await client.evalJS('chrome.storage.session.get("lockDeadline").then(x => x.lockDeadline)');
    await new Promise((r) => setTimeout(r, 1500));
    await client.evalJS('document.querySelector(\'.mode-pill[data-mode="alnum"]\').click()');
    await waitFor(async () => (await client.evalJS('document.getElementById("result-password").value.length')) === 20);
    await client.evalJS('document.querySelector(\'.mode-pill[data-mode="pin"]\').click()');
    await waitFor(async () => (await client.evalJS('document.getElementById("result-pin4").value.length')) === 4);
    await client.evalJS('document.querySelector(\'.mode-pill[data-mode="full"]\').click()');
    await waitFor(async () => (await client.evalJS('document.getElementById("result-password").value')) === expectedLocalPw);
    const deadlineAfterModeSwitch = await client.evalJS('chrome.storage.session.get("lockDeadline").then(x => x.lockDeadline)');
    assert.equal(deadlineAfterModeSwitch, deadlineBeforePopup, 'Switching Password -> Alnum -> PIN must NEVER reset lockDeadline');

    const popRes = await client.send('Target.createTarget', { url: `chrome-extension://${extId}/popup.html` });
    const afterTargets = await fetch(`http://127.0.0.1:${port}/json/list`).then((r) => r.json());
    const popTarget = afterTargets.find((x) => x.id === popRes.targetId);
    const popClient = new CDPClient(popTarget.webSocketDebuggerUrl);
    await popClient.connect();
    await popClient.send('Runtime.enable');
    await popClient.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 590, deviceScaleFactor: 1, mobile: false });
    await waitFor(() => popClient.evalJS('document.readyState === "complete" && !document.getElementById("panel-home").classList.contains("hidden") && /^04:[0-5]\\d$/.test(document.getElementById("idle-lock-badge").textContent)'));
    const popLayout = await popClient.evalJS('({ ox: document.documentElement.scrollWidth > window.innerWidth, oy: document.documentElement.scrollHeight > window.innerHeight, badge: document.getElementById("idle-lock-badge").textContent })');
    assert.equal(popLayout.ox, false, 'popup.html must not overflow horizontally at 390x590');
    assert.equal(popLayout.oy, false, 'popup.html must not have vertical scrollbar at 390x590');
    assert.match(popLayout.badge, /^04:5[0-9]$/, `Reopened popup countdown must reflect elapsed time (got ${popLayout.badge})`);
    const deadlineAfterPopup = await client.evalJS('chrome.storage.session.get("lockDeadline").then(x => x.lockDeadline)');
    assert.equal(deadlineAfterPopup, deadlineBeforePopup, 'Closing and opening extension popup must NEVER reset the 5:00 idle timer');
    popClient.close();

    // 3. Activate target login page, verify inline password field overlay mounts cleanly (zero shadow & hides when inputs hide)
    await client.send('Target.activateTarget', { targetId: loginTabRes.targetId });
    await targetClient.evalJS('document.getElementById("pw1").focus()');
    await waitFor(() => targetClient.evalJS('!!document.querySelector("[data-token-v2-overlay]")'));
    const badgeSrcCheck = await targetClient.evalJS('document.getElementById("honeypot").focus(); !!document.querySelector("[data-token-v2-overlay]")');
    assert.equal(badgeSrcCheck, true);

    // Focusing/hovering a hidden input inside a hidden container must never keep or render overlay
    await targetClient.evalJS(`(() => {
      document.getElementById('pw1').style.display = 'none';
      document.getElementById('pw2').style.visibility = 'hidden';
    })()`);
    await waitFor(() => targetClient.evalJS('!document.querySelector("[data-token-v2-overlay]")'));

    // Restore visible password fields before running activeTab autofill test
    await targetClient.evalJS(`(() => {
      document.getElementById('pw1').style.display = '';
      document.getElementById('pw2').style.visibility = '';
      document.getElementById('pw1').focus();
    })()`);
    await waitFor(() => targetClient.evalJS('!!document.querySelector("[data-token-v2-overlay]")'));

    const badOriginRes = await targetClient.evalJS(`(${injectDerivedSecret.toString()})(${JSON.stringify({
      secret: extPw,
      mode: 'full',
      expectedHost: 'github.com',
      fillConfirm: true
    })})`);
    assert.equal(badOriginRes.ok, false);
    assert.equal(badOriginRes.code, 'ORIGIN_MISMATCH', 'Origin mismatch must abort autofill cleanly');

    const fillRes = await client.evalJS(`chrome.runtime.sendMessage({
      target: 'background',
      action: 'fillActiveTab',
      payload: { tabId: ${await client.evalJS(`chrome.tabs.query({ url: ${JSON.stringify(targetUrl)} }).then(ts => ts[0].id)`)}, mode: 'full', length: 20, fillConfirm: true, allowInsecureHttp: true }
    })`);
    assert.equal(fillRes.ok, true, `Autofill failed: ${JSON.stringify(fillRes)}`);
    assert.equal(fillRes.count, 2, 'Should fill both new-password and confirm password fields');

    const pageState = await targetClient.evalJS(`({
      pw1: document.getElementById('pw1').value,
      pw2: document.getElementById('pw2').value,
      honeypot: document.getElementById('honeypot').value,
      events: window.__events
    })`);
    assert.equal(pageState.pw1, expectedLocalPw);
    assert.equal(pageState.pw2, expectedLocalPw);
    assert.equal(pageState.honeypot, '', 'Hidden honeypot input must NEVER be filled');
    assert.ok(pageState.events >= 4, 'Controlled React/Vue input and change events must fire');

    // 4. Test background Offscreen clipboard write & wipe
    const clipSet = await client.evalJS(`chrome.runtime.sendMessage({
      target: 'background',
      action: 'copySecret',
      payload: { text: 'TestSecretForClipboard' }
    })`);
    assert.equal(clipSet.ok, true);
    const clipCleared = await client.evalJS(`chrome.runtime.sendMessage({
      target: 'background',
      action: 'clearClipboardNow'
    })`);
    assert.equal(clipCleared.ok, true);

    // 5. Enforce 3-attempt vault auto-wipe silently without displaying remaining tries
    await client.evalJS('chrome.runtime.sendMessage({ target: "background", action: "lockVault" })');
    await waitFor(() => client.evalJS('!document.getElementById("panel-unlock").classList.contains("hidden")'));
    assert.equal(await client.evalJS('document.getElementById("unlock-attempts-hint")'), null, 'Remaining tries hint must not be rendered');

    for (const [badPass, expectedCount] of [
      ['WrongPass1!', 1],
      ['WrongPass2!', 2]
    ]) {
      await client.evalJS(`(() => {
        document.getElementById('unlock-master-password').value = '${badPass}';
        document.getElementById('unlock-form').requestSubmit();
      })()`);
      await waitFor(() => client.evalJS(`chrome.storage.local.get("token_v2_unlock_attempts").then((d) => d.token_v2_unlock_attempts === ${expectedCount})`), 20000);
      const toastMsg = await client.evalJS('document.getElementById("toast-span").textContent');
      assert.doesNotMatch(toastMsg, /tries?|remaining|auto-wipe/i);
    }

    await client.evalJS(`(() => {
      document.getElementById('unlock-master-password').value = 'WrongPass3!';
      document.getElementById('unlock-form').requestSubmit();
    })()`);
    await waitFor(() => client.evalJS('!document.getElementById("panel-create").classList.contains("hidden")'), 20000);
    const storageAfterWipe = await client.evalJS('chrome.storage.local.get(["token_v2_vault", "token_v2_unlock_attempts"])');
    assert.equal(storageAfterWipe.token_v2_vault, undefined);
    assert.equal(storageAfterWipe.token_v2_unlock_attempts, undefined);
  } finally {
    try { client?.close(); } catch {}
    try { targetClient?.close(); } catch {}
    try { proc.kill(); } catch {}
    try { server.close(); } catch {}
    try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch {}
  }
});
