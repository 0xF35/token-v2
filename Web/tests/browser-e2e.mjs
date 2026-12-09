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
    await waitFor(() => client.evalJS('document.readyState === "complete" && !!document.getElementById("gl")'));
    await new Promise((r) => setTimeout(r, 250));

    const desktopCheck = await client.evalJS(`(() => {
      const rect = document.getElementById('gl').getBoundingClientRect();
      const railLinks = document.querySelectorAll('#rail a').length;
      return {
        overflow: document.documentElement.scrollWidth > window.innerWidth,
        glW: rect.width,
        glH: rect.height,
        railLinks
      };
    })()`);
    assert.equal(desktopCheck.overflow, false, 'Desktop landing must not horizontally overflow');
    assert.ok(desktopCheck.glW > 400 && desktopCheck.glH > 400, 'WebGL background canvas must fill viewport');
    assert.equal(desktopCheck.railLinks, 9, 'Chapter rail should contain 9 links');

    // Test interactive Hold to reveal simulator on studio landing
    await client.evalJS(`(() => {
      const s = document.getElementById('site');
      s.value = 'netflix.com';
      document.getElementById('hold').dispatchEvent(new PointerEvent('pointerdown', { button: 0, bubbles: true }));
    })()`);
    const simResult = await client.evalJS('document.getElementById("result").textContent');
    assert.equal(simResult.replace(/\n/g, '').length, 20, 'Interactive simulation must reveal 20 characters');
    await client.evalJS('window.dispatchEvent(new PointerEvent("pointerup", { bubbles: true }))');

    // 2. Mobile Landing Check (375x812 -> same responsive acid UI without separate mobile app shell)
    await client.send('Emulation.setDeviceMetricsOverride', {
      width: 375,
      height: 812,
      deviceScaleFactor: 2,
      mobile: true
    });
    await client.evalJS('window.scrollTo(0, document.body.scrollHeight);');
    await new Promise((r) => setTimeout(r, 350));

    const mobileLanding = await client.evalJS(`(() => {
      const blocks = Array.from(document.querySelectorAll('.sheet .block'));
      const stuckInvisible = blocks.filter(el => getComputedStyle(el).opacity === '0').length;
      const endEl = document.getElementById('end');
      const endContent = endEl.querySelector('div');
      return {
        overflow: document.documentElement.scrollWidth > window.innerWidth,
        stuckInvisible,
        hasGl: !!document.getElementById('gl'),
        hasMobileAppShell: !!document.getElementById('m-app'),
        finaleBg: getComputedStyle(endEl).backgroundColor,
        finaleContentTop: endContent.getBoundingClientRect().top,
        bodyTheme: document.body.dataset.theme
      };
    })()`);
    assert.equal(mobileLanding.overflow, false, 'Mobile landing (375px) must not horizontally overflow');
    assert.equal(mobileLanding.stuckInvisible, 0, 'No landing sections may remain invisible on mobile');
    assert.equal(mobileLanding.hasGl, true, 'Responsive WebGL canvas must stay present on mobile');
    assert.equal(mobileLanding.hasMobileAppShell, false, 'Separate #m-app mobile shell must be removed');
    assert.equal(mobileLanding.finaleBg, 'rgba(0, 0, 0, 0)', 'Footer section (#end) must stay transparent so #gl particle logo stays visible');
    assert.equal(mobileLanding.bodyTheme, 'acid', 'Body must switch to acid theme at footer');
    assert.ok(mobileLanding.finaleContentTop >= 180, `Footer headline must leave top room for TOKEN particles (got top=${mobileLanding.finaleContentTop})`);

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

    // Lock, reject wrong password (check remaining counter), unlock with new password (resets counter)
    await client.evalJS('document.getElementById("lock-vault-btn").click()');
    await waitFor(() => client.evalJS('!document.getElementById("panel-unlock").classList.contains("hidden")'));
    const initialTriesHint = await client.evalJS('document.getElementById("unlock-attempts-hint").textContent');
    assert.match(initialTriesHint, /3 tries remaining/);

    await client.evalJS(`(() => {
      document.getElementById('unlock-master-password').value = 'MasterPass2026!';
      document.getElementById('unlock-form').requestSubmit();
    })()`);
    await waitFor(() => client.evalJS('!document.getElementById("panel-unlock").classList.contains("hidden")'), 20000);
    const afterOneFailHint = await client.evalJS('document.getElementById("unlock-attempts-hint").textContent');
    assert.match(afterOneFailHint, /2 tries remaining/);

    await client.evalJS(`(() => {
      document.getElementById('unlock-master-password').value = 'NewMasterPass2026!';
      document.getElementById('unlock-form').requestSubmit();
    })()`);
    await waitFor(() => client.evalJS('!document.getElementById("panel-home").classList.contains("hidden")'), 20000);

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

    // Enforce 3-attempt unlock limit: 3 consecutive wrong passwords erase the local vault
    await client.evalJS('document.getElementById("lock-vault-btn").click()');
    await waitFor(() => client.evalJS('!document.getElementById("panel-unlock").classList.contains("hidden")'));

    for (const [idx, expectedHint] of [
      ['WrongAttempt1!', /2 tries remaining/],
      ['WrongAttempt2!', /1 try remaining/]
    ]) {
      await client.evalJS(`(() => {
        document.getElementById('unlock-master-password').value = '${idx}';
        document.getElementById('unlock-form').requestSubmit();
      })()`);
      await waitFor(() => client.evalJS('!document.getElementById("panel-unlock").classList.contains("hidden")'), 20000);
      const hint = await client.evalJS('document.getElementById("unlock-attempts-hint").textContent');
      assert.match(hint, expectedHint);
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
    await waitFor(() => client.evalJS('document.readyState === "complete" && !!document.getElementById("gl")'));
    await new Promise((r) => setTimeout(r, 250));
    const mobileResponsive = await client.evalJS(`(() => {
      const c = document.getElementById('gl');
      return {
        overflow: document.documentElement.scrollWidth > window.innerWidth,
        rectW: c.getBoundingClientRect().width,
        rectH: c.getBoundingClientRect().height,
        cw: c.width,
        ch: c.height
      };
    })()`);
    assert.equal(mobileResponsive.overflow, false, 'Fresh mobile view must not overflow');
    assert.ok(mobileResponsive.rectW > 300 && mobileResponsive.rectH > 600, 'Mobile WebGL canvas must fill viewport');
    assert.ok(mobileResponsive.cw > 0 && mobileResponsive.ch > 0, 'Mobile WebGL drawing buffer must be sized');

    await client.evalJS(`(() => {
      document.getElementById('hold').dispatchEvent(new PointerEvent('pointerdown', { button: 0, bubbles: true }));
    })()`);
    const mobileHoldOut = await client.evalJS('document.getElementById("result").textContent');
    assert.equal(mobileHoldOut.replace(/\n/g, '').length, 20, 'Mobile Hold to reveal must generate 20 chars');
    await client.evalJS('window.dispatchEvent(new PointerEvent("pointerup", { bubbles: true }))');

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
