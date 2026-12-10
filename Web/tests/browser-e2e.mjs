import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';

const ROOT = path.resolve('.');
const CHROME_PATH = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.webmanifest': 'application/manifest+json'
};

function startStaticServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const reqPath = new URL(req.url, 'http://127.0.0.1').pathname;
      let filePath = path.join(ROOT, reqPath === '/' ? 'index.html' : reqPath);
      if (fs.existsSync(filePath) && fs.statSync(filePath).isDirectory()) {
        filePath = path.join(filePath, 'index.html');
      }
      if (!filePath.startsWith(ROOT) || !fs.existsSync(filePath)) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      const ext = path.extname(filePath).toLowerCase();
      res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
      fs.createReadStream(filePath).pipe(res);
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

class CDPClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.events = [];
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
      } else if (data.method) {
        this.events.push(data);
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

async function launchChrome() {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tok2-chrome-'));
  const proc = spawn(
    CHROME_PATH,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-first-run',
      '--no-default-browser-check',
      '--remote-debugging-port=0',
      `--user-data-dir=${userDataDir}`,
      'about:blank'
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] }
  );

  const wsUrl = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Chrome startup timeout')), 10000);
    proc.stderr.on('data', (chunk) => {
      const m = chunk.toString().match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) {
        clearTimeout(timer);
        resolve(m[1]);
      }
    });
    proc.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Chrome exited early with code ${code}`));
    });
  });

  // Get page target websocket URL
  const port = new URL(wsUrl).port;
  const targets = await fetch(`http://127.0.0.1:${port}/json/list`).then((r) => r.json());
  const pageTarget = targets.find((t) => t.type === 'page') || targets[0];
  const client = new CDPClient(pageTarget.webSocketDebuggerUrl);
  await client.connect();
  await client.send('Page.enable');
  await client.send('Runtime.enable');
  await client.send('Network.enable');

  return {
    client,
    cleanup: () => {
      try { client.close(); } catch {}
      try { proc.kill(); } catch {}
      try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch {}
    }
  };
}

async function waitFor(fn, timeoutMs = 8000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const val = await fn();
    if (val) return val;
    await new Promise((r) => setTimeout(r, 60));
  }
  throw new Error('Timed out waiting for condition');
}

test('Headless Chrome E2E: Landing page, mobile layout, Web Worker, and full /app vault flow', async (t) => {
  if (!fs.existsSync(CHROME_PATH)) {
    t.skip('Chrome binary not found');
    return;
  }

  const { server, baseUrl } = await startStaticServer();
  const chrome = await launchChrome();
  const { client } = chrome;

  try {
    // 1. Desktop Landing Page Check (1440x900)
    await client.send('Emulation.setDeviceMetricsOverride', {
      width: 1440,
      height: 900,
      deviceScaleFactor: 1,
      mobile: false
    });

    await client.send('Page.navigate', { url: `${baseUrl}/` });
    await waitFor(() => client.evalJS('document.readyState === "complete" && !!document.getElementById("hero-derived-pw")'));
    await new Promise((r) => setTimeout(r, 250));

    const desktopCheck = await client.evalJS(`(() => {
      const board = document.querySelector('.proof-board').getBoundingClientRect();
      const sitePills = document.querySelectorAll('.site-pill').length;
      const stageTabs = document.querySelectorAll('.stage-tab').length;
      const pw = document.getElementById('hero-derived-pw').textContent;
      const pin = document.getElementById('hero-derived-pin').textContent;
      return {
        overflow: document.documentElement.scrollWidth > window.innerWidth,
        boardW: board.width,
        boardH: board.height,
        sitePills,
        stageTabs,
        pw,
        pin
      };
    })()`);
    assert.equal(desktopCheck.overflow, false, 'Desktop landing must not horizontally overflow');
    assert.ok(desktopCheck.boardW > 300 && desktopCheck.boardH > 180, 'Hero zero-DB proof board must render cleanly');
    assert.equal(desktopCheck.sitePills, 4, 'Hero proof board must offer 4 sample websites');
    assert.equal(desktopCheck.stageTabs, 4, 'Pipeline inspector must have 4 stage tabs');
    assert.equal(desktopCheck.pw.length, 20, 'Hero derived password must be 20 characters');
    assert.match(desktopCheck.pin, /^\d{4}\s+·\s+\d{6}$/, 'Hero derived PIN must show 4 & 6 digit PINs');

    // Test deterministic site switching + AI audit section + Pipeline Inspector tabs
    await client.evalJS(`(() => {
      document.querySelector('.site-pill[data-domain="stripe.com"]').click();
      document.querySelector('.stage-tab[data-stage="1"]').click();
    })()`);
    await new Promise((r) => setTimeout(r, 220));
    const interactiveLanding = await client.evalJS(`({
      targetLabel: document.getElementById('hero-target-label').textContent,
      stripePw: document.getElementById('hero-derived-pw').textContent,
      stageTitle: document.getElementById('stage-title').textContent,
      claudeHref: document.getElementById('verify-claude').getAttribute('href'),
      chatgptHref: document.getElementById('verify-chatgpt').getAttribute('href'),
      geminiHref: document.getElementById('verify-gemini').getAttribute('href'),
      promptText: document.getElementById('audit-prompt-preview').textContent
    })`);
    assert.match(interactiveLanding.targetLabel, /STRIPE\.COM/, 'Clicking stripe.com must update computed label');
    assert.equal(interactiveLanding.stripePw.length, 20, 'Stripe sample must compute 20 characters');
    assert.notEqual(interactiveLanding.stripePw, desktopCheck.pw, 'Different sites must derive distinct passwords');
    assert.match(interactiveLanding.stageTitle, /Hybrid Post-Quantum Vault Seal/i, 'Clicking stage tab 02 must display ML-KEM-1024 vault seal pipeline details');
    assert.match(interactiveLanding.claudeHref, /^https:\/\/claude\.ai\/new\?q=/, 'Claude audit button must include encoded query');
    assert.match(interactiveLanding.chatgptHref, /^https:\/\/chatgpt\.com\/\?q=/, 'ChatGPT audit button must include encoded query');
    assert.equal(interactiveLanding.geminiHref, 'https://gemini.google.com/app', 'Gemini audit button must link to Gemini app');
    assert.match(interactiveLanding.promptText, /https:\/\/github\.com\/0xF35\/token-v2/, 'Audit prompt must attach GitHub repository link');
    assert.match(interactiveLanding.promptText, /REQUIRED OUTPUT FORMAT/, 'Audit prompt must specify structured output format');

    // Verify determinism back to github.com produces exact initial output
    await client.evalJS('document.querySelector(\'.site-pill[data-domain="github.com"]\').click();');
    await new Promise((r) => setTimeout(r, 220));
    const ghReturnPw = await client.evalJS('document.getElementById("hero-derived-pw").textContent');
    assert.equal(ghReturnPw, desktopCheck.pw, 'Switching back to github.com must produce the exact same deterministic password');

    // 2. Mobile Landing Check (375x812 -> responsive Obsidian Ledger without overflow)
    await client.send('Emulation.setDeviceMetricsOverride', {
      width: 375,
      height: 812,
      deviceScaleFactor: 2,
      mobile: true
    });
    await client.evalJS('window.scrollTo(0, document.body.scrollHeight);');
    await new Promise((r) => setTimeout(r, 250));

    const mobileLanding = await client.evalJS(`(() => {
      const sections = Array.from(document.querySelectorAll('main > section, .ledger-footer'));
      const stuckInvisible = sections.filter(el => getComputedStyle(el).opacity === '0').length;
      const extLinkSpan = document.querySelector('#platforms a[href="https://github.com/0xF35/token-v2/releases/tag/extention_v1.0.0"] span');
      return {
        overflow: document.documentElement.scrollWidth > window.innerWidth,
        stuckInvisible,
        hasProofBoard: !!document.querySelector('.proof-board'),
        extBadgeText: extLinkSpan ? extLinkSpan.textContent.trim() : ''
      };
    })()`);
    assert.equal(mobileLanding.overflow, false, 'Mobile landing (375px) must not horizontally overflow');
    assert.equal(mobileLanding.stuckInvisible, 0, 'No landing sections may remain invisible on mobile');
    assert.equal(mobileLanding.hasProofBoard, true, 'Responsive zero-DB proof board must stay present on mobile');
    assert.match(mobileLanding.extBadgeText, /Available now/i, 'Chrome extension card must link live release extention_v1.0.0');

    // 3. Navigate to /app/ on Mobile (375x812)
    await client.send('Page.navigate', { url: `${baseUrl}/app/` });
    await waitFor(() => client.evalJS('document.readyState === "complete" && !!document.getElementById("create-form")'));

    const mobileAppLayout = await client.evalJS(`(() => {
      const card = document.getElementById('panel-create').getBoundingClientRect();
      const resultPh = document.getElementById('result-password').getAttribute('placeholder');
      return {
        overflowX: document.documentElement.scrollWidth > window.innerWidth,
        overflowY: document.documentElement.scrollHeight > window.innerHeight,
        cardLeft: card.left,
        cardRightDiff: Math.abs((window.innerWidth - card.right) - card.left),
        cardTop: card.top,
        resultPh
      };
    })()`);
    assert.equal(mobileAppLayout.overflowX, false, 'Mobile /app/ (375px) must not horizontally overflow');
    assert.equal(mobileAppLayout.overflowY, false, 'Mobile /app/ must fit viewport with no page scrollbar');
    assert.ok(mobileAppLayout.cardRightDiff < 3, `Mobile /app/ panel must be horizontally centered (diff=${mobileAppLayout.cardRightDiff})`);
    assert.ok(mobileAppLayout.cardTop > 60, `Mobile /app/ panel must be vertically centered inside wrapper (top=${mobileAppLayout.cardTop})`);
    assert.notEqual(mobileAppLayout.resultPh, 'Name a site', 'Read-only result field placeholder must not confuse users as a site input');

    const insecureHidden = await client.evalJS('document.getElementById("insecure-context-banner").classList.contains("hidden")');
    assert.equal(insecureHidden, true, '127.0.0.1 is a secure context so HTTPS warning must stay hidden');

    // Test Create Identity (spaces stripped & lowercased) + Argon2id Web Worker
    const cleanedNames = await client.evalJS(`(() => {
      const fn = document.getElementById('first-name');
      const ln = document.getElementById('last-name');
      fn.value = '  Ada ';
      ln.value = 'LoVe Lace ';
      fn.dispatchEvent(new Event('input'));
      ln.dispatchEvent(new Event('input'));
      return { first: fn.value, last: ln.value };
    })()`);
    assert.equal(cleanedNames.first, 'ada', 'First name must automatically strip spaces and lowercase');
    assert.equal(cleanedNames.last, 'lovelace', 'Last name must automatically strip spaces and lowercase');
    await client.evalJS(`(() => {
      document.getElementById('secret').value = 'Quantum Secret2026';
      document.getElementById('create-form').requestSubmit();
    })()`);

    await waitFor(() => client.evalJS('!document.getElementById("panel-protect").classList.contains("hidden")'), 20000);
    const dotCount = await client.evalJS('document.querySelectorAll("#protect-sigil-svg circle").length');
    assert.equal(dotCount, 25, '5x5 dot grid identicon should render 25 SVG circles');

    // Protect Token -> Seal Vault
    await client.evalJS(`(() => {
      document.getElementById('masterpassword').value = 'MasterPass2026!';
      document.getElementById('c-masterpassword').value = 'MasterPass2026!';
      document.getElementById('protect-form').requestSubmit();
    })()`);

    await waitFor(() => client.evalJS('!document.getElementById("panel-home").classList.contains("hidden")'), 20000);
    const chipCount = await client.evalJS('document.querySelectorAll(".chip, [data-site]").length');
    assert.equal(chipCount, 0, 'Domain suggestions must be completely removed from /app/');
    const homeSub = await client.evalJS('document.getElementById("home-sigil-sub").textContent');
    assert.ok(!homeSub.includes('Zero-DB'), 'home-sigil-sub must not contain Zero-DB');
    assert.match(homeSub, /^CRC #[0-9A-F]{8}$/, 'home-sigil-sub should display clean CRC badge');
    const storedMemKiB = await client.evalJS('JSON.parse(localStorage.getItem("token_v2_vault")).argon2MemoryKiB');
    assert.equal(storedMemKiB, 65536, 'Hardened vault must seal with 64 MiB (65536 KiB) Argon2id');

    // Derive password for full URL (auto-lowercased & no spaces) -> normalizes to github.com via isolated Worker
    const cleanedPlatform = await client.evalJS(`(() => {
      const p = document.getElementById('platform');
      p.value = ' https://GitHub.com/login ';
      p.dispatchEvent(new Event('input'));
      return p.value;
    })()`);
    assert.equal(cleanedPlatform, 'https://github.com/login', 'Site input must strip spaces and lowercase automatically');
    await waitFor(() => client.evalJS('document.getElementById("result-password").value.length === 20'));
    const urlPw = await client.evalJS('document.getElementById("result-password").value');
    const normHint = await client.evalJS('document.getElementById("platform-normalized-hint").textContent');
    assert.equal(urlPw.length, 20);
    assert.equal(normHint, 'Using: github.com');

    // Switching Password -> Alnum -> PIN must NOT reset the 5:00 idle timer back to 05:00
    await new Promise((r) => setTimeout(r, 1200));
    const badgeBeforeSwitch = await client.evalJS('document.getElementById("idle-lock-badge").textContent');
    await client.evalJS('document.querySelector(\'.mode-pill[data-mode="alnum"]\').click()');
    await waitFor(() => client.evalJS('document.getElementById("result-password").value.length === 20'));
    await client.evalJS('document.querySelector(\'.mode-pill[data-mode="pin"]\').click()');
    await waitFor(() => client.evalJS('document.getElementById("result-pin4").value.length === 4'));
    await client.evalJS('document.querySelector(\'.mode-pill[data-mode="full"]\').click()');
    await waitFor(() => client.evalJS('document.getElementById("result-password").value.length === 20'));
    const badgeAfterSwitch = await client.evalJS('document.getElementById("idle-lock-badge").textContent');
    assert.notEqual(badgeAfterSwitch, '05:00', `Mode switching must not reset countdown (was ${badgeBeforeSwitch}, got ${badgeAfterSwitch})`);

    await client.send('Browser.grantPermissions', {
      origin: baseUrl,
      permissions: ['clipboardReadWrite', 'clipboardSanitizedWrite']
    });
    await client.send('Emulation.setFocusEmulationEnabled', { enabled: true });
    await client.evalJS('document.getElementById("copy-password-btn").click()');
    await waitFor(() => client.evalJS('!document.getElementById("clipboard-clear-badge").classList.contains("hidden")'));
    const copiedText = await client.evalJS('navigator.clipboard.readText()');
    assert.equal(copiedText, urlPw, 'Copy button must copy derived password to clipboard');

    // Focused tab: timer must auto-erase clipboard cleanly at 30s
    await client.evalJS('window.__origNow = Date.now; Date.now = () => window.__origNow() + 31000;');
    await waitFor(() => client.evalJS('document.getElementById("clipboard-clear-badge").classList.contains("hidden")'));
    await client.evalJS('Date.now = window.__origNow;');
    const wipedText = await client.evalJS('navigator.clipboard.readText()');
    assert.equal(wipedText, '', 'Clipboard must be erased when countdown expires on focused tab');

    // Unfocused tab: keep clear pending until focus returns, then erase immediately
    await client.evalJS('document.getElementById("copy-password-btn").click()');
    await waitFor(() => client.evalJS('!document.getElementById("clipboard-clear-badge").classList.contains("hidden")'));
    await client.send('Emulation.setFocusEmulationEnabled', { enabled: false });
    await client.evalJS('Date.now = () => window.__origNow() + 31000;');
    await waitFor(() => client.evalJS('document.getElementById("clipboard-clear-badge").textContent.includes("Return to tab")'));
    await client.send('Emulation.setFocusEmulationEnabled', { enabled: true });
    await client.evalJS('window.dispatchEvent(new Event("focus"));');
    await waitFor(() => client.evalJS('document.getElementById("clipboard-clear-badge").classList.contains("hidden")'));
    await client.evalJS('Date.now = window.__origNow;');
    const wipedOnFocusText = await client.evalJS('navigator.clipboard.readText()');
    assert.equal(wipedOnFocusText, '', 'Pending clipboard erase must run immediately when tab regains focus');

    await client.evalJS(`(() => {
      const p = document.getElementById('platform');
      p.value = 'amazon.com';
      p.dispatchEvent(new Event('input'));
    })()`);
    await waitFor(() => client.evalJS(`document.getElementById("result-password").value.length === 20 && document.getElementById("result-password").value !== ${JSON.stringify(urlPw)}`));

    await client.evalJS(`(() => {
      const p = document.getElementById('platform');
      p.value = 'github.com';
      p.dispatchEvent(new Event('input'));
    })()`);
    await waitFor(() => client.evalJS(`document.getElementById("result-password").value === ${JSON.stringify(urlPw)}`));
    const directPw = await client.evalJS('document.getElementById("result-password").value');
    assert.equal(urlPw, directPw, 'URL normalization must yield exact same password as raw domain');

    // Check Dual PIN outputs
    await client.evalJS('document.querySelector(\'.mode-pill[data-mode="pin"]\').click()');
    await waitFor(() => client.evalJS('/^[0-9]{4}$/.test(document.getElementById("result-pin4").value) && /^[0-9]{6}$/.test(document.getElementById("result-pin6").value)'));
    const pin4 = await client.evalJS('document.getElementById("result-pin4").value');
    const pin6 = await client.evalJS('document.getElementById("result-pin6").value');
    assert.match(pin4, /^[0-9]{4}$/);
    assert.match(pin6, /^[0-9]{6}$/);

    // Change Master Password in-session
    await client.evalJS(`(() => {
      document.getElementById('toggle-settings-btn').click();
      document.getElementById('toggle-change-mp-btn').click();
      document.getElementById('new-masterpassword').value = 'NewMasterPass2026!';
      document.getElementById('c-new-masterpassword').value = 'NewMasterPass2026!';
      document.getElementById('change-mp-form').requestSubmit();
    })()`);
    await waitFor(() => client.evalJS('!document.getElementById("panel-home").classList.contains("hidden")'), 20000);

    // Lock, reject wrong password without exposing remaining tries or auto-focusing, then unlock (resets counter)
    await client.evalJS('document.getElementById("lock-vault-btn").click()');
    await waitFor(() => client.evalJS('!document.getElementById("panel-unlock").classList.contains("hidden")'));
    const unlockFocusedTag = await client.evalJS('document.activeElement?.id || document.activeElement?.tagName');
    assert.notEqual(unlockFocusedTag, 'unlock-master-password', 'Web app must not auto-focus unlock input');
    assert.equal(await client.evalJS('document.getElementById("unlock-attempts-hint")'), null, 'Remaining tries hint must not be rendered');

    await client.evalJS(`(() => {
      document.getElementById('unlock-master-password').value = 'MasterPass2026!';
      document.getElementById('unlock-form').requestSubmit();
    })()`);
    await waitFor(() => client.evalJS('!document.getElementById("panel-unlock").classList.contains("hidden")'), 20000);
    const toastAfterFail = await client.evalJS('document.getElementById("toast-span").textContent');
    assert.doesNotMatch(toastAfterFail, /tries?|remaining|auto-wipe/i, 'Unlock failure toast must not reveal remaining tries');
    assert.equal(await client.evalJS('localStorage.getItem("token_v2_unlock_attempts")'), '1');

    await client.evalJS(`(() => {
      document.getElementById('unlock-master-password').value = 'NewMasterPass2026!';
      document.getElementById('unlock-form').requestSubmit();
    })()`);
    await waitFor(() => client.evalJS('!document.getElementById("panel-home").classList.contains("hidden")'), 20000);
    const homeFocusedId = await client.evalJS('document.activeElement?.id || document.activeElement?.tagName');
    assert.notEqual(homeFocusedId, 'platform', 'Web app must not auto-focus domain input on unlock');

    await client.evalJS(`(() => {
      document.getElementById('result-password').value = '';
      document.querySelector('.mode-pill[data-mode="full"]').click();
      const p = document.getElementById('platform');
      p.value = 'github.com';
      p.dispatchEvent(new Event('input'));
    })()`);
    await waitFor(() => client.evalJS('document.getElementById("result-password").value.length === 20'));
    const afterRekeyPw = await client.evalJS('document.getElementById("result-password").value');
    assert.equal(afterRekeyPw, directPw, 'Re-keying master password must preserve identical derived passwords');

    // Enforce 3-attempt unlock limit silently: 3 consecutive wrong passwords erase the local vault
    await client.evalJS('document.getElementById("lock-vault-btn").click()');
    await waitFor(() => client.evalJS('!document.getElementById("panel-unlock").classList.contains("hidden")'));

    for (const [idx, expectedCount] of [
      ['WrongAttempt1!', '1'],
      ['WrongAttempt2!', '2']
    ]) {
      await client.evalJS(`(() => {
        document.getElementById('unlock-master-password').value = '${idx}';
        document.getElementById('unlock-form').requestSubmit();
      })()`);
      await waitFor(() => client.evalJS(`localStorage.getItem("token_v2_unlock_attempts") === '${expectedCount}'`), 20000);
      const hintToast = await client.evalJS('document.getElementById("toast-span").textContent');
      assert.doesNotMatch(hintToast, /tries?|remaining|auto-wipe/i);
    }

    await client.evalJS(`(() => {
      document.getElementById('unlock-master-password').value = 'WrongAttempt3!';
      document.getElementById('unlock-form').requestSubmit();
    })()`);
    await waitFor(() => client.evalJS('!document.getElementById("panel-create").classList.contains("hidden")'), 20000);
    const storedAfterThreeFails = await client.evalJS('localStorage.getItem("token_v2_vault")');
    const attemptsAfterThreeFails = await client.evalJS('localStorage.getItem("token_v2_unlock_attempts")');
    assert.equal(storedAfterThreeFails, null, 'Vault must erase from localStorage after 3 failed unlock attempts');
    assert.equal(attemptsAfterThreeFails, null, 'Unlock attempt counter must clear after auto-wipe');

    // 4. Fresh Mobile Load (390x844, Touch) verifying responsive WebGL canvas & #hold simulator
    await client.send('Emulation.setDeviceMetricsOverride', {
      width: 390,
      height: 844,
      deviceScaleFactor: 2,
      mobile: true
    });
    await client.send('Emulation.setTouchEmulationEnabled', { enabled: true });
    await client.send('Page.navigate', { url: `${baseUrl}/` });
    await waitFor(() => client.evalJS('document.readyState === "complete" && !!document.getElementById("hero-derived-pw")'));
    await new Promise((r) => setTimeout(r, 250));
    const mobileResponsive = await client.evalJS(`(() => {
      const b = document.querySelector('.proof-board').getBoundingClientRect();
      return {
        overflow: document.documentElement.scrollWidth > window.innerWidth,
        rectW: b.width,
        rectH: b.height
      };
    })()`);
    assert.equal(mobileResponsive.overflow, false, 'Fresh mobile view must not overflow');
    assert.ok(mobileResponsive.rectW > 260 && mobileResponsive.rectH > 180, 'Mobile proof board must fit viewport cleanly');

    await client.evalJS(`(() => {
      document.querySelector('.site-pill[data-domain="icloud.com"]').click();
    })()`);
    await new Promise((r) => setTimeout(r, 220));
    const mobileTarget = await client.evalJS('document.getElementById("hero-target-label").textContent');
    assert.match(mobileTarget, /ICLOUD\.COM/, 'Clicking icloud.com on mobile must update proof board');

    // Simulate mobile browser without Worker & without SubtleCrypto
    await client.send('Page.addScriptToEvaluateOnNewDocument', {
      source: `
        window.Worker = undefined;
        try { Object.defineProperty(window.crypto, 'subtle', { value: undefined, configurable: true }); } catch {}
      `
    });
    await client.send('Page.navigate', { url: `${baseUrl}/app/` });
    await waitFor(() => client.evalJS('document.readyState === "complete" && !!document.getElementById("create-form")'));
    await client.evalJS(`(() => {
      document.getElementById('first-name').value = 'ada';
      document.getElementById('last-name').value = 'lovelace';
      document.getElementById('secret').value = 'Quantum Secret2026';
      document.getElementById('create-form').requestSubmit();
    })()`);
    await waitFor(() => client.evalJS('!document.getElementById("panel-protect").classList.contains("hidden")'), 30000);
    await client.evalJS(`(() => {
      document.getElementById('masterpassword').value = 'FallbackPass2026!';
      document.getElementById('c-masterpassword').value = 'FallbackPass2026!';
      document.getElementById('protect-form').requestSubmit();
    })()`);
    await waitFor(() => client.evalJS('!document.getElementById("panel-home").classList.contains("hidden")'), 35000);
    await client.evalJS(`(() => {
      const p = document.getElementById('platform');
      p.value = 'github.com';
      p.dispatchEvent(new Event('input'));
    })()`);
    await waitFor(() => client.evalJS('document.getElementById("result-password").value.length === 20'));
    const fallbackPw = await client.evalJS('document.getElementById("result-password").value');
    assert.equal(fallbackPw, directPw, 'Pure-JS fallback (no Worker / no SubtleCrypto) must derive identical password');

    // Ensure no uncaught runtime exceptions, console CSP errors, or HTTP 4xx/5xx responses
    const exceptions = client.events.filter((e) => e.method === 'Runtime.exceptionThrown');
    const consoleErrors = client.events.filter(
      (e) => e.method === 'Runtime.consoleAPICalled' && e.params?.type === 'error'
    );
    const failedHttp = client.events.filter(
      (e) => e.method === 'Network.responseReceived' && e.params?.response?.status >= 400
    );
    assert.equal(exceptions.length, 0, `Unexpected page exceptions: ${JSON.stringify(exceptions)}`);
    assert.equal(consoleErrors.length, 0, `Unexpected console errors: ${JSON.stringify(consoleErrors)}`);
    assert.equal(failedHttp.length, 0, `Unexpected HTTP errors: ${JSON.stringify(failedHttp)}`);
  } finally {
    chrome.cleanup();
    server.close();
  }
});
