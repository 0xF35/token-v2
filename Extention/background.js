/**
 * Token v2 Chrome Extension — MV3 Service Worker Coordinator.
 * Enforces TRUSTED_CONTEXTS session custody, always derives against normalized root domain,
 * preserves 5-minute idle countdown cleanly across popup close/open, handles OS screen locks,
 * manages background 30s clipboard wipe, context menus, and inline password-field fills.
 */
import { normalizePlatformInput, extractRootDomain } from './scripts/utils.js';
import { injectDerivedSecret } from './scripts/autofill.js';

const STORAGE_VAULT = 'token_v2_vault';
const STORAGE_ATTEMPTS = 'token_v2_unlock_attempts';
const STORAGE_PASSKEY = 'token_v2_passkey';
const MAX_UNLOCK_ATTEMPTS = 3;
const IDLE_LOCK_MINUTES = 5;
const CLIPBOARD_WIPE_MINUTES = 0.5;
const REQUIRED_VAULT_FIELDS = ['version', 'salt', 'crcChunk', 'ek', 'ctKem', 'ivDk', 'wrappedDk', 'ivRoot', 'wrappedRoot'];

let offscreenPromise = null;

export { extractRootDomain };

function validateVaultObject(obj) {
  if (!obj || typeof obj !== 'object' || obj.version !== 2) return false;
  return REQUIRED_VAULT_FIELDS.every((k) => obj[k] !== undefined && obj[k] !== null && obj[k] !== '');
}

async function configureTrustedSessionAccess() {
  try {
    await chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
  } catch {
    // Supported in Chrome 102+
  }
}

async function hasOffscreenDocument() {
  if (typeof chrome.runtime.getContexts === 'function') {
    const contexts = await chrome.runtime.getContexts({
      contextTypes: ['OFFSCREEN_DOCUMENT'],
      documentUrls: [chrome.runtime.getURL('offscreen.html')]
    });
    return contexts.length > 0;
  }
  return false;
}

async function ensureOffscreen() {
  if (await hasOffscreenDocument()) return;
  if (!offscreenPromise) {
    offscreenPromise = chrome.offscreen
      .createDocument({
        url: 'offscreen.html',
        reasons: ['WORKERS', 'CLIPBOARD'],
        justification: 'Run 64 MiB Argon2id + ML-KEM-1024 off-thread with SessionKeyBox custody and clear clipboard after 30s.'
      })
      .finally(() => {
        offscreenPromise = null;
      });
  }
  await offscreenPromise;
}

async function closeOffscreenIfOpen() {
  try {
    if (await hasOffscreenDocument()) {
      await chrome.offscreen.closeDocument();
    }
  } catch {
    // Ignore close errors
  }
}

async function callOffscreenWorker(action, payload = {}) {
  await ensureOffscreen();
  const res = await chrome.runtime.sendMessage({
    target: 'offscreen',
    op: 'worker',
    action,
    payload
  });
  if (!res?.ok) {
    const err = new Error(res?.error || 'Cryptographic operation failed');
    err.code = res?.code || null;
    if (err.code === 'NO_SESSION') {
      await clearSessionState();
    }
    throw err;
  }
  return res.result;
}

async function getSessionState() {
  await configureTrustedSessionAccess();
  const data = await chrome.storage.session.get(['unlocked', 'sigil', 'lockDeadline', 'clipboardDeadline']);
  if (!data.unlocked) {
    return { unlocked: false, sigil: null, lockDeadline: 0, clipboardDeadline: data.clipboardDeadline || 0 };
  }
  // Enforce exact deadline even if Chrome throttled the alarm
  if (data.lockDeadline && Date.now() >= data.lockDeadline) {
    await lockVaultNow('Auto-locked after 5 min inactivity');
    return { unlocked: false, sigil: null, lockDeadline: 0, clipboardDeadline: data.clipboardDeadline || 0 };
  }
  const exists = await hasOffscreenDocument();
  if (!exists) {
    await clearSessionState();
    return { unlocked: false, sigil: null, lockDeadline: 0, clipboardDeadline: data.clipboardDeadline || 0 };
  }
  const status = await chrome.runtime.sendMessage({ target: 'offscreen', op: 'status' }).catch(() => null);
  if (!status?.hasSession) {
    await clearSessionState();
    return { unlocked: false, sigil: null, lockDeadline: 0, clipboardDeadline: data.clipboardDeadline || 0 };
  }
  return {
    unlocked: true,
    sigil: data.sigil || null,
    lockDeadline: data.lockDeadline || 0,
    clipboardDeadline: data.clipboardDeadline || 0
  };
}

async function setSessionUnlocked(sigil) {
  await configureTrustedSessionAccess();
  const unlockedAt = Date.now();
  const lockDeadline = unlockedAt + IDLE_LOCK_MINUTES * 60 * 1000;
  await chrome.storage.session.set({ unlocked: true, sigil, unlockedAt, lockDeadline });
  await chrome.alarms.create('idle-lock', { when: lockDeadline });
  await syncContextMenus(true);
  return lockDeadline;
}

async function touchIdleTimer() {
  const sess = await chrome.storage.session.get(['unlocked']);
  if (!sess.unlocked) return 0;
  const lockDeadline = Date.now() + IDLE_LOCK_MINUTES * 60 * 1000;
  await chrome.storage.session.set({ lockDeadline });
  await chrome.alarms.create('idle-lock', { when: lockDeadline });
  return lockDeadline;
}

async function clearSessionState() {
  await chrome.alarms.clear('idle-lock');
  await chrome.storage.session.remove(['unlocked', 'sigil', 'lockDeadline']);
  await syncContextMenus(false);
}

async function lockVaultNow(reason = 'Vault locked') {
  try {
    if (await hasOffscreenDocument()) {
      await callOffscreenWorker('lockSession', {}).catch(() => {});
    }
  } finally {
    await clearSessionState();
    const sess = await chrome.storage.session.get(['clipboardDeadline']);
    if (!sess.clipboardDeadline) {
      await closeOffscreenIfOpen();
    }
    notifyUIBroadcast('locked', { reason });
  }
}

function notifyUIBroadcast(event, extra = {}) {
  chrome.runtime.sendMessage({ target: 'ui', event, ...extra }).catch(() => {});
}

async function getStoredVaultAndMeta() {
  const local = await chrome.storage.local.get([STORAGE_VAULT, STORAGE_ATTEMPTS, STORAGE_PASSKEY]);
  const vault = validateVaultObject(local[STORAGE_VAULT]) ? local[STORAGE_VAULT] : null;
  const rawAttempts = Number.parseInt(String(local[STORAGE_ATTEMPTS] || '0'), 10);
  const attempts = Number.isFinite(rawAttempts) && rawAttempts >= 0 ? rawAttempts : 0;
  return {
    vault,
    attempts,
    remainingAttempts: Math.max(1, MAX_UNLOCK_ATTEMPTS - attempts),
    hasPasskey: Boolean(local[STORAGE_PASSKEY])
  };
}

async function scheduleClipboardClear(seconds = 30) {
  await ensureOffscreen();
  const clipboardDeadline = Date.now() + seconds * 1000;
  await chrome.storage.session.set({ clipboardDeadline });
  await chrome.alarms.create('clip-wipe', { when: clipboardDeadline });
  return clipboardDeadline;
}

async function clearClipboardNow() {
  await chrome.alarms.clear('clip-wipe');
  await ensureOffscreen();
  const res = await chrome.runtime.sendMessage({ target: 'offscreen', op: 'clearClipboard' }).catch(() => ({ ok: false }));
  await chrome.storage.session.remove('clipboardDeadline');
  const sess = await chrome.storage.session.get(['unlocked']);
  if (!sess.unlocked) {
    await closeOffscreenIfOpen();
  }
  notifyUIBroadcast('clipboardCleared', { cleared: Boolean(res?.ok) });
  return Boolean(res?.ok);
}

async function getActiveTabInfo() {
  const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const tab = tabs?.[0];
  if (!tab?.url) {
    return { tabId: tab?.id ?? null, hostname: '', rootDomain: '', isHttpWarning: false, restricted: true };
  }
  let url;
  try {
    url = new URL(tab.url);
  } catch {
    return { tabId: tab.id ?? null, hostname: '', rootDomain: '', isHttpWarning: false, restricted: true };
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    return { tabId: tab.id ?? null, hostname: '', rootDomain: '', isHttpWarning: false, restricted: true };
  }
  const hostname = url.hostname.toLowerCase();
  const rootDomain = extractRootDomain(hostname);
  const isLocal = hostname === 'localhost' || hostname === '127.0.0.1';
  return {
    tabId: tab.id ?? null,
    hostname,
    rootDomain,
    isHttpWarning: url.protocol === 'http:' && !isLocal,
    restricted: false
  };
}

async function fillTabWithMode(tabId, { mode = 'full', length = 20, platformOverride = '', allowInsecureHttp = false, fillConfirm = true } = {}) {
  const sess = await getSessionState();
  if (!sess.unlocked) {
    return { ok: false, code: 'LOCKED', message: 'Unlock vault first' };
  }
  let targetTabId = tabId;
  let actualHost = '';
  let rootHost = '';
  if (!targetTabId) {
    const info = await getActiveTabInfo();
    targetTabId = info.tabId;
    actualHost = info.hostname;
    rootHost = info.rootDomain;
  } else {
    const tab = await chrome.tabs.get(targetTabId).catch(() => null);
    if (tab?.url) {
      actualHost = normalizePlatformInput(tab.url);
      rootHost = extractRootDomain(actualHost);
    }
  }
  if (!targetTabId || !actualHost) {
    return { ok: false, code: 'NO_TAB', message: 'Open a website tab before filling' };
  }

  const platformForKey = extractRootDomain(platformOverride || rootHost);
  if (!platformForKey) {
    return { ok: false, code: 'NO_PLATFORM', message: 'Site name cannot be empty' };
  }

  const derived = await callOffscreenWorker('derivePassword', {
    options: { platform: platformForKey, version: 1, mode, length }
  });
  await touchIdleTimer();

  const secret = derived.password;
  try {
    const execResults = await chrome.scripting.executeScript({
      target: { tabId: targetTabId, allFrames: false },
      func: injectDerivedSecret,
      args: [{ secret, mode, expectedHost: rootHost, allowInsecureHttp, fillConfirm }]
    });
    const result = execResults?.[0]?.result;
    return result || { ok: false, code: 'INJECT_FAILED', message: 'Could not access active tab' };
  } catch (err) {
    return { ok: false, code: 'INJECT_ERROR', message: err?.message || 'Cannot fill protected browser page' };
  }
}

async function syncContextMenus(unlocked) {
  try {
    await chrome.contextMenus.removeAll();
    chrome.contextMenus.create({
      id: 'tok-root',
      title: unlocked ? 'Token v2 — Fill Tab' : 'Token v2 — Locked (Open Vault)',
      contexts: ['editable', 'page']
    });
    if (unlocked) {
      chrome.contextMenus.create({ id: 'tok-fill-full', parentId: 'tok-root', title: 'Fill 20-char Password', contexts: ['editable', 'page'] });
      chrome.contextMenus.create({ id: 'tok-fill-alnum', parentId: 'tok-root', title: 'Fill Alphanumeric Password', contexts: ['editable', 'page'] });
      chrome.contextMenus.create({ id: 'tok-fill-pin4', parentId: 'tok-root', title: 'Fill 4-digit PIN', contexts: ['editable', 'page'] });
      chrome.contextMenus.create({ id: 'tok-fill-pin6', parentId: 'tok-root', title: 'Fill 6-digit PIN', contexts: ['editable', 'page'] });
      chrome.contextMenus.create({ id: 'tok-lock', parentId: 'tok-root', title: 'Lock Vault Now', contexts: ['editable', 'page'] });
    }
  } catch {
    // Ignore duplicate setup races
  }
}

chrome.runtime.onInstalled.addListener(async () => {
  await configureTrustedSessionAccess();
  const sess = await getSessionState();
  await syncContextMenus(sess.unlocked);
});

chrome.runtime.onStartup.addListener(async () => {
  await configureTrustedSessionAccess();
  await clearSessionState();
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === 'idle-lock') {
    await lockVaultNow('Auto-locked after 5 min inactivity');
  } else if (alarm.name === 'clip-wipe') {
    await clearClipboardNow();
  }
});

if (chrome.idle?.onStateChanged) {
  chrome.idle.setDetectionInterval(60);
  chrome.idle.onStateChanged.addListener(async (newState) => {
    if (newState === 'locked') {
      await lockVaultNow('Locked automatically on OS screen lock');
    }
  });
}

chrome.tabs?.onActivated?.addListener(async () => {
  const activeTab = await getActiveTabInfo();
  notifyUIBroadcast('tabChanged', { activeTab });
});

chrome.tabs?.onUpdated?.addListener(async (_tabId, changeInfo, tab) => {
  if (tab?.active && (changeInfo.url || changeInfo.status === 'complete')) {
    const activeTab = await getActiveTabInfo();
    notifyUIBroadcast('tabChanged', { activeTab });
  }
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId === 'tok-lock') {
    await lockVaultNow('Vault locked');
    return;
  }
  const modeMap = {
    'tok-fill-full': { mode: 'full', length: 20 },
    'tok-fill-alnum': { mode: 'alnum', length: 20 },
    'tok-fill-pin4': { mode: 'pin', length: 4 },
    'tok-fill-pin6': { mode: 'pin', length: 6 }
  };
  const cfg = modeMap[info.menuItemId];
  if (cfg) {
    const res = await fillTabWithMode(tab?.id, cfg);
    if (!res.ok) chrome.action?.openPopup?.().catch(() => {});
  } else {
    chrome.action?.openPopup?.().catch(() => {});
  }
});

chrome.commands.onCommand.addListener(async (command) => {
  if (command === 'fill-active-tab') {
    const res = await fillTabWithMode(null, { mode: 'full', length: 20 });
    if (!res.ok) chrome.action?.openPopup?.().catch(() => {});
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || msg?.target !== 'background') return false;

  (async () => {
    const { action, payload = {} } = msg;

    if (action === 'getState') {
      const [meta, session, activeTab] = await Promise.all([getStoredVaultAndMeta(), getSessionState(), getActiveTabInfo()]);
      return { ok: true, meta, session, activeTab };
    }

    if (action === 'deriveIdentity') {
      const res = await callOffscreenWorker('deriveIdentity', {
        firstName: payload.firstName,
        lastName: payload.lastName,
        secret: payload.secret
      });
      const lockDeadline = await setSessionUnlocked(res.sigil);
      return { ok: true, ...res, lockDeadline };
    }

    if (action === 'protectSession') {
      const { vault, elapsedMs } = await callOffscreenWorker('protectSession', {
        masterPassword: payload.masterPassword
      });
      await chrome.storage.local.set({ [STORAGE_VAULT]: vault });
      await chrome.storage.local.remove(STORAGE_ATTEMPTS);
      const sess = await getSessionState();
      const lockDeadline = await touchIdleTimer();
      return { ok: true, vault, elapsedMs, lockDeadline, sigil: sess.sigil };
    }

    if (action === 'unlockVault') {
      const { vault } = await getStoredVaultAndMeta();
      if (!vault) return { ok: false, error: 'No vault stored' };
      try {
        const res = await callOffscreenWorker('unlockVault', {
          vault,
          masterPassword: payload.masterPassword
        });
        await chrome.storage.local.remove(STORAGE_ATTEMPTS);
        const lockDeadline = await setSessionUnlocked(res.sigil);
        return { ok: true, ...res, lockDeadline };
      } catch (err) {
        const meta = await getStoredVaultAndMeta();
        const nextAttempts = meta.attempts + 1;
        if (nextAttempts >= MAX_UNLOCK_ATTEMPTS) {
          await chrome.storage.local.remove([STORAGE_VAULT, STORAGE_ATTEMPTS, STORAGE_PASSKEY]);
          await lockVaultNow('Vault erased after 3 failed master password attempts');
          return {
            ok: false,
            wiped: true,
            remaining: 0,
            error: 'Vault erased after 3 failed master password attempts'
          };
        }
        await chrome.storage.local.set({ [STORAGE_ATTEMPTS]: nextAttempts });
        const remaining = MAX_UNLOCK_ATTEMPTS - nextAttempts;
        return {
          ok: false,
          wiped: false,
          remaining,
          error: err?.message || 'Incorrect master password'
        };
      }
    }

    if (action === 'derivePassword') {
      const res = await callOffscreenWorker('derivePassword', { options: payload.options });
      // Do NOT reset idle countdown on passive UI initialization; only on active interaction
      let lockDeadline = 0;
      if (payload.touchTimer) {
        lockDeadline = await touchIdleTimer();
      } else {
        const sess = await getSessionState();
        lockDeadline = sess.lockDeadline;
      }
      return { ok: true, ...res, lockDeadline };
    }

    if (action === 'copySecret') {
      const text = String(payload.text ?? '');
      if (!text) return { ok: false, error: 'Nothing to copy' };
      await ensureOffscreen();
      const writeRes = await chrome.runtime.sendMessage({
        target: 'offscreen',
        op: 'writeClipboard',
        text
      });
      if (!writeRes?.ok) return { ok: false, error: 'Clipboard write blocked' };
      const clipboardDeadline = await scheduleClipboardClear(30);
      const lockDeadline = await touchIdleTimer();
      return { ok: true, clipboardDeadline, lockDeadline };
    }

    if (action === 'scheduleClipboardClearOnly') {
      const clipboardDeadline = await scheduleClipboardClear(30);
      const lockDeadline = await touchIdleTimer();
      return { ok: true, clipboardDeadline, lockDeadline };
    }

    if (action === 'clearClipboardNow') {
      const cleared = await clearClipboardNow();
      return { ok: cleared };
    }

    if (action === 'fillActiveTab') {
      return await fillTabWithMode(payload.tabId || null, payload);
    }

    if (action === 'getInlineStatus') {
      if (sender.frameId !== 0 || !sender.tab?.url) {
        return { unlocked: false, rootDomain: '' };
      }
      const sess = await getSessionState();
      return {
        unlocked: sess.unlocked,
        rootDomain: extractRootDomain(sender.tab.url)
      };
    }

    if (action === 'openUnlockPopup') {
      try {
        await chrome.action.openPopup();
      } catch {
        await chrome.tabs.create({ url: chrome.runtime.getURL('vault.html') });
      }
      return { ok: true };
    }

    if (action === 'fillFromInlineBadge') {
      if (sender.frameId !== 0 || !sender.tab?.id) {
        return { ok: false, message: 'Top-frame trigger required' };
      }
      return await fillTabWithMode(sender.tab.id, {
        mode: payload.mode || 'full',
        length: Number(payload.length) || 20,
        allowInsecureHttp: true
      });
    }

    if (action === 'lockVault') {
      await lockVaultNow(payload.reason || 'Vault locked');
      return { ok: true };
    }

    if (action === 'exportVault') {
      const sess = await getSessionState();
      if (!sess.unlocked) return { ok: false, error: 'Unlock vault before exporting' };
      const { vault } = await getStoredVaultAndMeta();
      if (!vault) return { ok: false, error: 'No sealed vault found' };
      return { ok: true, vault };
    }

    if (action === 'importVault') {
      if (!validateVaultObject(payload.vault)) {
        return { ok: false, error: 'Invalid Token v2 backup file' };
      }
      await lockVaultNow();
      await chrome.storage.local.set({ [STORAGE_VAULT]: payload.vault });
      await chrome.storage.local.remove([STORAGE_ATTEMPTS, STORAGE_PASSKEY]);
      return { ok: true };
    }

    if (action === 'wipeVault') {
      await chrome.storage.local.remove([STORAGE_VAULT, STORAGE_ATTEMPTS, STORAGE_PASSKEY]);
      await lockVaultNow('Vault removed from extension');
      return { ok: true };
    }

    if (action === 'wrapPasskeySession') {
      const res = await callOffscreenWorker('wrapPasskeySession', payload);
      return { ok: true, ...res };
    }

    if (action === 'savePasskeyEnvelope') {
      await chrome.storage.local.set({ [STORAGE_PASSKEY]: payload.envelope });
      return { ok: true };
    }

    if (action === 'clearPasskeyEnvelope') {
      await chrome.storage.local.remove(STORAGE_PASSKEY);
      return { ok: true };
    }

    if (action === 'getPasskeyEnvelope') {
      const res = await chrome.storage.local.get(STORAGE_PASSKEY);
      return { ok: true, envelope: res[STORAGE_PASSKEY] || null };
    }

    if (action === 'unlockWithPasskey') {
      const res = await callOffscreenWorker('unlockPasskeySession', payload);
      await chrome.storage.local.remove(STORAGE_ATTEMPTS);
      const lockDeadline = await setSessionUnlocked(res.sigil);
      return { ok: true, ...res, lockDeadline };
    }

    if (action === 'benchmarkPQ') {
      const res = await callOffscreenWorker('benchmarkPQ', {});
      return { ok: true, ...res };
    }

    return { ok: false, error: `Unknown action: ${action}` };
  })()
    .then(sendResponse)
    .catch((err) => sendResponse({ ok: false, error: err?.message || 'Extension error', code: err?.code || null }));

  return true;
});
