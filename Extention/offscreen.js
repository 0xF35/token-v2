/**
 * Offscreen Worker & Clipboard Host for Token v2 Chrome Extension.
 * Runs Web Worker (SessionKeyBox + 64 MiB Argon2id + ML-KEM-1024) and reliable
 * background clipboard wipes even when popup.html is closed.
 */
let worker = null;
let nextId = 1;
let hasSession = false;
const pending = new Map();

function notifyUI(event, extra = {}) {
  chrome.runtime.sendMessage({ target: 'ui', event, ...extra }).catch(() => {
    // Ignore when popup/sidepanel UI is closed
  });
}

function initWorker() {
  if (worker) return worker;
  worker = new Worker(new URL('./crypto/worker.js', import.meta.url), { type: 'module' });
  worker.onmessage = (event) => {
    const data = event.data;
    if (!data || data.type === 'ready') return;
    const { id, type, percent, stage, result, error } = data;
    const job = pending.get(id);
    if (!job) return;
    if (type === 'progress') {
      notifyUI('progress', { percent, stage });
      return;
    }
    pending.delete(id);
    if (type === 'result') {
      if ((job.action === 'deriveIdentity' || job.action === 'unlockVault' || job.action === 'unlockPasskeySession') && result?.unlocked) {
        hasSession = true;
      } else if (job.action === 'lockSession') {
        hasSession = false;
      }
      job.resolve(result);
    } else if (type === 'error') {
      if (error?.code === 'NO_SESSION') {
        hasSession = false;
      }
      const err = new Error(error?.message || 'Cryptographic operation failed');
      err.code = error?.code || null;
      job.reject(err);
    }
  };
  worker.onerror = () => {
    hasSession = false;
    for (const [, job] of pending) {
      job.reject(new Error('Background worker encountered an unexpected error'));
    }
    pending.clear();
    worker = null;
  };
  return worker;
}

function runWorker(action, payload) {
  const w = initWorker();
  const id = nextId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { action, resolve, reject });
    w.postMessage({ id, action, payload });
  });
}

function writeViaTextarea(text) {
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    document.body.appendChild(ta);
    ta.select();
    ta.setSelectionRange(0, text.length);
    const ok = Boolean(document.execCommand('copy'));
    ta.value = '';
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

async function handleClipboardWrite(text) {
  if (writeViaTextarea(text)) return true;
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      return false;
    }
  }
  return false;
}

async function handleClipboardClear() {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText('');
      return true;
    } catch {
      // Fall back to execCommand space overwrite in offscreen CLIPBOARD host
    }
  }
  return writeViaTextarea(' ');
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || msg?.target !== 'offscreen') return false;

  (async () => {
    try {
      if (msg.op === 'worker') {
        const result = await runWorker(msg.action, msg.payload || {});
        return { ok: true, result, hasSession };
      }
      if (msg.op === 'status') {
        return { ok: true, hasSession };
      }
      if (msg.op === 'writeClipboard') {
        const ok = await handleClipboardWrite(String(msg.text ?? ''));
        return { ok };
      }
      if (msg.op === 'clearClipboard') {
        const ok = await handleClipboardClear();
        return { ok };
      }
      return { ok: false, error: 'Unknown offscreen operation' };
    } catch (err) {
      return { ok: false, error: err?.message || 'Offscreen error', code: err?.code || null };
    }
  })().then(sendResponse);

  return true;
});
