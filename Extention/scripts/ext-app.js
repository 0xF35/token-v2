/**
 * Token v2 Chrome Extension UI Controller
 * Zero raw keys kept in popup/sidepanel DOM; communicates solely with background.js
 * and Offscreen Worker SessionKeyBox. Pure DOM node APIs.
 */
import { evaluateInputStrength, extractRootDomain, bytesToBase64Url, secureWipe } from './utils.js';

const FIXED_PASSWORD_LENGTH = 20;

const surface = document.body.dataset.surface || 'popup';
const state = {
  panel: 'create',
  view: 'passwords',
  unlocked: false,
  sigil: null,
  pwMode: 'full',
  deriveSeq: 0,
  lockDeadline: 0,
  clipboardDeadline: 0,
  activeTab: {
    tabId: null,
    hostname: '',
    rootDomain: '',
    isHttpWarning: false,
    restricted: false
  },
  revealed: { result: false, pin4: false, pin6: false },
  timers: null
};

const $ = (id) => document.getElementById(id);

function bgCall(action, payload = {}) {
  return chrome.runtime.sendMessage({ target: 'background', action, payload });
}

function setEyeIcon(btn, isOff) {
  if (!btn) return;
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', '16');
  svg.setAttribute('height', '16');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');

  const add = (tag, attrs) => {
    const el = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    svg.appendChild(el);
  };

  if (isOff) {
    add('path', { d: 'M9.88 9.88a3 3 0 1 0 4.24 4.24' });
    add('path', { d: 'M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68' });
    add('path', { d: 'M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61' });
    add('line', { x1: '2', x2: '22', y1: '2', y2: '22' });
  } else {
    add('path', { d: 'M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z' });
    add('circle', { cx: '12', cy: '12', r: '3' });
  }
  btn.textContent = '';
  btn.appendChild(svg);
}

function dismissToast() {
  const toast = $('toast');
  if (!toast) return;
  clearTimeout(showToast._tid);
  toast.classList.remove('show');
}

function showToast(message, type = 'info') {
  const toast = $('toast');
  const span = $('toast-span');
  if (!toast || !span) return;
  span.textContent = message;
  toast.classList.remove('error', 'success', 'show');
  if (type === 'error') toast.classList.add('error');
  if (type === 'success') toast.classList.add('success');
  void toast.offsetWidth;
  toast.classList.add('show');
  clearTimeout(showToast._tid);
  showToast._tid = setTimeout(() => toast.classList.remove('show'), type === 'error' ? 3800 : 2400);
}

function showPanel(panel) {
  state.panel = panel;
  for (const p of ['create', 'progress', 'protect', 'unlock', 'home']) {
    $(`panel-${p}`)?.classList.toggle('hidden', p !== panel);
  }
}

function updateProgress(percent, stage) {
  const fill = $('progress-fill');
  const pct = $('progress-pct');
  const lbl = $('progress-stage');
  if (fill) fill.style.width = `${Math.min(100, Math.max(0, Number(percent) || 0))}%`;
  if (pct) pct.textContent = `${Math.round(Number(percent) || 0)}%`;
  if (lbl && stage) lbl.textContent = stage;
}

function renderSigilSvg(containerId, sigil) {
  const host = $(containerId);
  if (!host || !sigil) return;
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 30 30');
  svg.setAttribute('width', '100%');
  svg.setAttribute('height', '100%');
  const grid = sigil.grid || [];
  const color = sigil.color || '#c6ff00';
  for (let y = 0; y < 5; y++) {
    for (let x = 0; x < 5; x++) {
      const c = document.createElementNS(ns, 'circle');
      c.setAttribute('cx', String(3 + x * 6));
      c.setAttribute('cy', String(3 + y * 6));
      c.setAttribute('r', grid[y]?.[x] ? '2.2' : '0.85');
      c.setAttribute('fill', grid[y]?.[x] ? color : 'rgba(238,245,230,0.16)');
      svg.appendChild(c);
    }
  }
  host.textContent = '';
  host.appendChild(svg);
}

function clearInputs(ids) {
  for (const id of ids) {
    const el = $(id);
    if (el) el.value = '';
  }
}

function updateStrengthUI(inputId, fillId, labelId) {
  const val = $(inputId)?.value || '';
  const { score, label } = evaluateInputStrength(val);
  const fill = $(fillId);
  const lbl = $(labelId);
  const widths = ['0%', '25%', '50%', '78%', '100%'];
  const colors = ['transparent', '#fb7185', '#facc15', '#a3e635', '#c6ff00'];
  if (fill) {
    fill.style.width = widths[score];
    fill.style.backgroundColor = colors[score];
  }
  if (lbl) lbl.textContent = val ? label : '';
}

function enforceNoSpaceLowercase(inputEl, onClean) {
  if (!inputEl) return;
  inputEl.addEventListener('keydown', (e) => {
    if (e.key === ' ' || e.key === 'Spacebar') e.preventDefault();
  });
  inputEl.addEventListener('input', () => {
    const raw = inputEl.value;
    const cleaned = raw.replace(/\s+/g, '').toLowerCase();
    if (cleaned !== raw) {
      const caret = inputEl.selectionStart ?? raw.length;
      const removed = (raw.slice(0, caret).match(/\s+/g) || []).join('').length;
      inputEl.value = cleaned;
      const next = Math.max(0, caret - removed);
      try {
        inputEl.setSelectionRange(next, next);
      } catch {
        // Ignore unsupported input types
      }
    }
    onClean?.();
  });
}

function updateCountdownBadges() {
  const now = Date.now();
  const idleEl = $('idle-lock-badge');
  if (idleEl && state.lockDeadline) {
    const remMs = state.lockDeadline - now;
    if (remMs <= 0) {
      idleEl.textContent = '00:00';
      if (state.unlocked && !updateCountdownBadges._locking) {
        updateCountdownBadges._locking = true;
        bgCall('lockVault', { reason: 'Auto-locked after 5 min inactivity' }).finally(() => {
          updateCountdownBadges._locking = false;
        });
      }
    } else {
      const rem = Math.ceil(remMs / 1000);
      const m = String(Math.floor(rem / 60)).padStart(2, '0');
      const s = String(rem % 60).padStart(2, '0');
      idleEl.textContent = `${m}:${s}`;
    }
  }
  const clipBadge = $('clipboard-clear-badge');
  if (clipBadge) {
    if (state.clipboardDeadline > now) {
      const rem = Math.ceil((state.clipboardDeadline - now) / 1000);
      clipBadge.classList.remove('hidden');
      clipBadge.textContent = `Clipboard clears in ${rem}s`;
    } else if (state.clipboardDeadline > 0) {
      state.clipboardDeadline = 0;
      clipBadge.classList.add('hidden');
      bgCall('clearClipboardNow').catch(() => {});
    } else {
      clipBadge.classList.add('hidden');
    }
  }
}

function setHomeTab(view) {
  state.view = view;
  $('home-passwords-view')?.classList.toggle('hidden', view !== 'passwords');
  $('home-settings-view')?.classList.toggle('hidden', view !== 'settings');
  $('tab-generate')?.setAttribute('aria-current', view === 'passwords' ? 'page' : 'false');
  $('tab-settings')?.setAttribute('aria-current', view === 'settings' ? 'page' : 'false');
  if (view === 'settings') {
    refreshStateAndInspector();
  }
}

function renderActiveTabMeta() {
  const tab = state.activeTab;
  const pEl = $('platform');
  const root = tab.rootDomain || extractRootDomain(tab.hostname);
  if (root && pEl && !pEl.value) {
    pEl.value = root;
  }
  $('clear-site')?.classList.toggle('hidden', !pEl?.value);
  $('http-warning-banner')?.classList.toggle('hidden', !tab.isHttpWarning);
}

function renderUnlockPanel(meta) {
  const crc = $('unlock-crc-badge');
  if (crc && meta.vault) {
    crc.textContent = `CRC Gate #${meta.vault.crcChunk.toUpperCase()}`;
  }
  const triesEl = $('unlock-attempts-hint');
  if (triesEl) {
    const r = meta.remainingAttempts ?? 3;
    triesEl.textContent = `${r} ${r === 1 ? 'try' : 'tries'} remaining before auto-wipe`;
  }
  const pkBtn = $('passkey-unlock-btn');
  if (pkBtn) {
    const supported = Boolean(window.PublicKeyCredential);
    pkBtn.classList.toggle('hidden', !(supported && meta.hasPasskey));
  }
}

function renderHomeHeader(meta, sigil) {
  renderSigilSvg('home-sigil-svg', sigil);
  const idEl = $('home-sigil-id');
  const subEl = $('home-sigil-sub');
  if (idEl && sigil) idEl.textContent = `ID #${sigil.id}`;
  if (subEl) {
    subEl.textContent = meta?.vault ? `CRC #${meta.vault.crcChunk.toUpperCase()}` : 'Unsealed session';
  }
}

async function refreshStateAndInspector() {
  const res = await bgCall('getState');
  if (!res?.ok) return null;
  const { meta, session, activeTab } = res;
  state.unlocked = Boolean(session.unlocked);
  state.sigil = session.sigil;
  state.lockDeadline = session.lockDeadline || 0;
  state.clipboardDeadline = session.clipboardDeadline || 0;
  state.activeTab = activeTab || state.activeTab;

  const pkToggle = $('passkey-toggle-btn');
  if (pkToggle) {
    pkToggle.textContent = meta.hasPasskey ? 'Disable Passkey Unlock' : 'Enable Passkey Unlock';
  }
  const inspectorPre = $('vault-inspector-pre');
  if (inspectorPre) {
    inspectorPre.textContent = JSON.stringify(
      meta.vault
        ? {
            version: meta.vault.version,
            kdfIterations: meta.vault.kdfIterations,
            argon2MemoryKiB: meta.vault.argon2MemoryKiB,
            crcChunk: meta.vault.crcChunk,
            storedPasswords: 0,
            storedSiteNames: 0
          }
        : { status: 'No sealed vault stored locally' },
      null,
      2
    );
  }
  return res;
}

async function syncInitialScreen() {
  const params = new URLSearchParams(location.search);
  const requestedAction = params.get('action');

  // Fast-path directly from chrome.storage (~2 ms) without waiting on background SW wake when locked!
  const [localData, sessionData] = await Promise.all([
    chrome.storage.local.get(['token_v2_vault', 'token_v2_unlock_attempts', 'token_v2_passkey']),
    chrome.storage.session.get(['unlocked', 'sigil', 'lockDeadline', 'clipboardDeadline'])
  ]);

  const rawAttempts = Number.parseInt(String(localData.token_v2_unlock_attempts || '0'), 10);
  const attempts = Number.isFinite(rawAttempts) && rawAttempts >= 0 ? rawAttempts : 0;
  const vault = localData.token_v2_vault?.version === 2 ? localData.token_v2_vault : null;
  const fastMeta = {
    vault,
    attempts,
    remainingAttempts: Math.max(1, 3 - attempts),
    hasPasskey: Boolean(localData.token_v2_passkey)
  };

  if (!sessionData.unlocked || (sessionData.lockDeadline && Date.now() >= sessionData.lockDeadline)) {
    if (sessionData.unlocked) {
      bgCall('lockVault', { reason: 'Auto-locked after 5 min inactivity' }).catch(() => {});
    }
    if (vault) {
      renderUnlockPanel(fastMeta);
      showPanel('unlock');
      $('unlock-master-password')?.focus();
      if (requestedAction === 'import' && surface !== 'popup') {
        showToast('Select your .tok2 backup file', 'info');
      } else if (requestedAction === 'passkey' && surface !== 'popup') {
        await handlePasskeyUnlock();
      }
    } else {
      showPanel('create');
      $('first-name')?.focus();
      if (requestedAction === 'import' && surface !== 'popup') {
        showToast('Select your .tok2 backup file', 'info');
      }
    }
    return;
  }

  // Paint unlocked UI immediately from storage.session, then sync activeTab & Offscreen custody
  state.unlocked = true;
  state.sigil = sessionData.sigil || null;
  state.lockDeadline = sessionData.lockDeadline || 0;
  state.clipboardDeadline = sessionData.clipboardDeadline || 0;
  renderHomeHeader(fastMeta, state.sigil);
  showPanel('home');
  setHomeTab('passwords');
  updateCountdownBadges();

  const res = await refreshStateAndInspector();
  if (!res) return;
  if (!res.session.unlocked) {
    renderUnlockPanel(res.meta);
    showPanel('unlock');
    $('unlock-master-password')?.focus();
    return;
  }
  renderHomeHeader(res.meta, res.session.sigil);
  renderActiveTabMeta();
  updateCountdownBadges();
  await handleDerivePassword(false, { touchTimer: false });
}

async function handleCreateIdentity(e) {
  e?.preventDefault();
  const firstName = $('first-name').value.replace(/\s+/g, '').toLowerCase();
  const lastName = $('last-name').value.replace(/\s+/g, '').toLowerCase();
  $('first-name').value = firstName;
  $('last-name').value = lastName;
  const secret = $('secret').value.trim();

  if (!firstName) return showToast('Enter your first name', 'error');
  if (!lastName) return showToast('Enter your last name', 'error');
  if (!secret) return showToast('Enter your personal secret', 'error');

  updateProgress(5, 'Deriving 512-bit identity');
  showPanel('progress');

  const res = await bgCall('deriveIdentity', { firstName, lastName, secret });
  if (!res?.ok) {
    showPanel('create');
    return showToast(res?.error || 'Derivation failed', 'error');
  }
  clearInputs(['first-name', 'last-name', 'secret']);
  updateStrengthUI('secret', 'secret-strength-fill', 'secret-strength-label');

  state.unlocked = true;
  state.sigil = res.sigil;
  state.lockDeadline = res.lockDeadline;

  renderSigilSvg('protect-sigil-svg', res.sigil);
  $('protect-sigil-id').textContent = `ID #${res.sigil.id}`;
  $('protect-sigil-sub').textContent = `Ready in ${res.elapsedMs} ms`;
  showPanel('protect');
  $('masterpassword')?.focus();
}

async function handleProtectVault(e) {
  e?.preventDefault();
  const mp = $('masterpassword').value;
  const cmp = $('c-masterpassword').value;
  if (!mp || !cmp) return showToast('Enter and confirm master password', 'error');
  if (mp !== cmp) return showToast('Master passwords do not match', 'error');

  updateProgress(10, 'Sealing ML-KEM-1024 vault');
  showPanel('progress');

  const res = await bgCall('protectSession', { masterPassword: mp });
  if (!res?.ok) {
    showPanel('protect');
    return showToast(res?.error || 'Failed to seal vault', 'error');
  }
  clearInputs(['masterpassword', 'c-masterpassword']);
  updateStrengthUI('masterpassword', 'mp-strength-fill', 'mp-strength-label');
  $('match-hint').textContent = '';

  state.lockDeadline = res.lockDeadline;
  renderHomeHeader({ vault: res.vault }, res.sigil || state.sigil);
  showPanel('home');
  setHomeTab('passwords');
  renderActiveTabMeta();
  updateCountdownBadges();
  await handleDerivePassword(false, { touchTimer: false });
  showToast(`Vault sealed in ${res.elapsedMs} ms`, 'success');
}

async function handleUnlockVault(e) {
  e?.preventDefault();
  const mp = $('unlock-master-password').value;
  if (!mp) return showToast('Enter your master password', 'error');
  clearInputs(['unlock-master-password']);

  updateProgress(10, 'Checking CRC gatekeeper');
  showPanel('progress');

  const res = await bgCall('unlockVault', { masterPassword: mp });
  if (res?.ok) {
    state.unlocked = true;
    state.sigil = res.sigil;
    state.lockDeadline = res.lockDeadline;
    const stateRes = await refreshStateAndInspector();
    renderHomeHeader(stateRes?.meta, res.sigil);
    showPanel('home');
    setHomeTab('passwords');
    renderActiveTabMeta();
    updateCountdownBadges();
    await handleDerivePassword(false, { touchTimer: false });
    showToast(`Unlocked in ${res.elapsedMs} ms`, 'success');
    return;
  }

  if (res?.wiped) {
    state.unlocked = false;
    state.sigil = null;
    showPanel('create');
    showToast(res.error || 'Vault erased after 3 failed attempts', 'error');
    return;
  }

  const stateRes = await refreshStateAndInspector();
  if (stateRes?.meta) renderUnlockPanel(stateRes.meta);
  showPanel('unlock');
  $('unlock-master-password')?.focus();
  const rem = res?.remaining ?? stateRes?.meta?.remainingAttempts ?? 1;
  showToast(`${res?.error || 'Incorrect master password'} (${rem} ${rem === 1 ? 'try' : 'tries'} left)`, 'error');
}

async function handleDerivePassword(showEmptyError = false, { touchTimer = false } = {}) {
  if (!state.unlocked) return;
  const seq = ++state.deriveSeq;
  const pEl = $('platform');
  const raw = pEl?.value || '';
  const platform = raw.replace(/\s+/g, '').toLowerCase();
  $('clear-site')?.classList.toggle('hidden', !platform);

  const hintEl = $('platform-normalized-hint');
  if (!platform) {
    clearInputs(['result-password', 'result-pin4', 'result-pin6']);
    if (hintEl) hintEl.textContent = 'root domain';
    if (showEmptyError) showToast('Enter a site or app name', 'error');
    return;
  }

  const rootPlatform = extractRootDomain(platform);
  if (hintEl) {
    hintEl.textContent = rootPlatform !== platform ? `Root: ${rootPlatform}` : 'root domain';
  }

  if (state.pwMode === 'pin') {
    const [p4, p6] = await Promise.all([
      bgCall('derivePassword', { options: { platform: rootPlatform, version: 1, mode: 'pin', length: 4 }, touchTimer }),
      bgCall('derivePassword', { options: { platform: rootPlatform, version: 1, mode: 'pin', length: 6 }, touchTimer: false })
    ]);
    if (seq !== state.deriveSeq || !state.unlocked) return;
    if (p4?.ok && $('result-pin4')) $('result-pin4').value = p4.password;
    if (p6?.ok && $('result-pin6')) $('result-pin6').value = p6.password;
    state.lockDeadline = p6?.lockDeadline || p4?.lockDeadline || state.lockDeadline;
  } else {
    const res = await bgCall('derivePassword', {
      options: { platform: rootPlatform, version: 1, mode: state.pwMode, length: FIXED_PASSWORD_LENGTH },
      touchTimer
    });
    if (seq !== state.deriveSeq || !state.unlocked) return;
    if (!res?.ok) {
      if (res?.code === 'NO_SESSION') {
        await syncInitialScreen();
      }
      return showToast(res?.error || 'Could not derive password', 'error');
    }
    if ($('result-password')) $('result-password').value = res.password;
    state.lockDeadline = res.lockDeadline || state.lockDeadline;
  }
  updateCountdownBadges();
}

async function handleCopyField(inputId, btnId) {
  const val = $(inputId)?.value;
  if (!val) return showToast('Enter a site first', 'error');
  let copied = false;
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(val);
      const r = await bgCall('scheduleClipboardClearOnly');
      if (r?.ok) state.clipboardDeadline = r.clipboardDeadline;
      copied = true;
    } catch {
      // Fallback to offscreen clipboard writer
    }
  }
  if (!copied) {
    const res = await bgCall('copySecret', { text: val });
    if (!res?.ok) return showToast(res?.error || 'Clipboard copy failed', 'error');
    state.clipboardDeadline = res.clipboardDeadline;
  }
  const btn = $(btnId);
  if (btn) {
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = 'Copy'; }, 1400);
  }
  updateCountdownBadges();
}

async function handleFillTab(modeOverride = null, lengthOverride = null, allowHttp = false) {
  const mode = modeOverride || state.pwMode;
  const length = lengthOverride || (mode === 'pin' ? 4 : FIXED_PASSWORD_LENGTH);
  const platformOverride = $('platform')?.value || '';
  const fillConfirm = $('confirm-fill-toggle') ? $('confirm-fill-toggle').checked : true;
  const res = await bgCall('fillActiveTab', {
    mode,
    length,
    platformOverride,
    allowInsecureHttp: allowHttp,
    fillConfirm
  });
  if (res?.ok) {
    showToast(`Filled ${res.count === 2 ? 'both password fields' : 'active tab'}`, 'success');
    return;
  }
  if (res?.code === 'INSECURE_HTTP') {
    showToast('Unencrypted HTTP page — click "Fill anyway" to confirm', 'error');
    $('http-warning-banner')?.classList.remove('hidden');
    return;
  }
  showToast(res?.message || res?.error || 'Could not fill tab', 'error');
}

async function handleExportVault() {
  const res = await bgCall('exportVault');
  if (!res?.ok) return showToast(res?.error || 'Unlock vault before exporting', 'error');
  const blob = new Blob([JSON.stringify(res.vault, null, 2)], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `token-v2-${res.vault.crcChunk}.tok2`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  showToast('Backup exported', 'success');
}

function triggerImportFlow() {
  if (surface === 'popup') {
    chrome.tabs.create({ url: chrome.runtime.getURL('vault.html?action=import') });
    window.close();
    return;
  }
  $('import-file-input')?.click();
}

function handleImportFile(e) {
  const file = e.target.files?.[0];
  e.target.value = '';
  if (!file) return;
  const reader = new FileReader();
  reader.onload = async () => {
    try {
      const parsed = JSON.parse(String(reader.result));
      const res = await bgCall('importVault', { vault: parsed });
      if (!res?.ok) throw new Error(res?.error || 'Invalid backup file');
      await syncInitialScreen();
      showToast('Backup imported — enter master password', 'success');
    } catch (err) {
      showToast(err.message || 'Import failed', 'error');
    }
  };
  reader.readAsText(file);
}

async function handleChangeMasterPassword(e) {
  e?.preventDefault();
  const mp = $('new-masterpassword').value;
  const cmp = $('c-new-masterpassword').value;
  if (!mp || !cmp) return showToast('Enter and confirm new password', 'error');
  if (mp !== cmp) return showToast('New master passwords do not match', 'error');

  clearInputs(['new-masterpassword', 'c-new-masterpassword']);
  updateStrengthUI('new-masterpassword', 'new-mp-strength-fill', 'new-mp-strength-label');

  updateProgress(10, 'Re-sealing vault');
  showPanel('progress');
  const res = await bgCall('protectSession', { masterPassword: mp });
  if (!res?.ok) {
    showPanel('home');
    return showToast(res?.error || 'Update failed', 'error');
  }
  $('change-mp-drawer')?.classList.add('hidden');
  renderHomeHeader({ vault: res.vault }, res.sigil || state.sigil);
  showPanel('home');
  showToast(`Master password updated in ${res.elapsedMs} ms`, 'success');
}

function createPasskeyChallenge() {
  const c = new Uint8Array(32);
  crypto.getRandomValues(c);
  return c;
}

async function handlePasskeyToggle() {
  if (surface === 'popup') {
    chrome.tabs.create({ url: chrome.runtime.getURL('vault.html?action=passkey') });
    window.close();
    return;
  }
  const existing = await bgCall('getPasskeyEnvelope');
  if (existing?.envelope) {
    await bgCall('clearPasskeyEnvelope');
    await refreshStateAndInspector();
    return showToast('Passkey unlock disabled', 'info');
  }
  if (!window.PublicKeyCredential) return showToast('Passkeys unsupported here', 'error');
  try {
    const userId = new Uint8Array(16);
    crypto.getRandomValues(userId);
    const prfSalt = new Uint8Array(32);
    crypto.getRandomValues(prfSalt);
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: createPasskeyChallenge(),
        rp: { name: 'Token v2 Extension' },
        user: { id: userId, name: `ID #${state.sigil?.id || 'TOKENV2'}`, displayName: `Token v2 (${state.sigil?.id || 'Vault'})` },
        pubKeyCredParams: [{ alg: -7, type: 'public-key' }, { alg: -257, type: 'public-key' }],
        authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' },
        extensions: { prf: { eval: { first: prfSalt } } }
      }
    });
    const prfRes = cred?.getClientExtensionResults()?.prf?.results?.first;
    if (!prfRes) throw new Error('Authenticator did not return PRF output');
    const credIdB64 = bytesToBase64Url(new Uint8Array(cred.rawId));
    const prfBytes = new Uint8Array(prfRes);
    const wrapped = await bgCall('wrapPasskeySession', {
      credIdB64,
      prfBytes: Array.from(prfBytes),
      prfSalt: Array.from(prfSalt)
    });
    secureWipe(prfBytes);
    if (!wrapped?.ok) throw new Error(wrapped?.error || 'Could not seal passkey');
    await bgCall('savePasskeyEnvelope', {
      envelope: {
        version: 1,
        credentialId: credIdB64,
        prfSalt: bytesToBase64Url(prfSalt),
        iv: bytesToBase64Url(new Uint8Array(Object.values(wrapped.iv))),
        wrappedRoot: bytesToBase64Url(new Uint8Array(Object.values(wrapped.ct)))
      }
    });
    await refreshStateAndInspector();
    showToast('Passkey unlock enabled', 'success');
  } catch (err) {
    showToast(err.message || 'Passkey setup failed', 'error');
  }
}

async function handlePasskeyUnlock() {
  if (surface === 'popup') {
    chrome.tabs.create({ url: chrome.runtime.getURL('vault.html?action=passkey') });
    window.close();
    return;
  }
  const { envelope } = await bgCall('getPasskeyEnvelope');
  if (!envelope) return;
  try {
    const rawId = Uint8Array.from(atob(envelope.credentialId.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
    const prfSalt = Uint8Array.from(atob(envelope.prfSalt.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: createPasskeyChallenge(),
        allowCredentials: [{ id: rawId, type: 'public-key' }],
        userVerification: 'required',
        extensions: { prf: { eval: { first: prfSalt } } }
      }
    });
    const prfFirst = assertion?.getClientExtensionResults()?.prf?.results?.first;
    if (!prfFirst) throw new Error('Authenticator did not return PRF output');
    const prfBytes = new Uint8Array(prfFirst);
    const res = await bgCall('unlockWithPasskey', { envelope, prfBytes: Array.from(prfBytes) });
    secureWipe(prfBytes);
    if (!res?.ok) throw new Error(res?.error || 'Passkey unlock failed');
    await syncInitialScreen();
    showToast('Unlocked via Passkey', 'success');
  } catch (err) {
    showToast(err.message || 'Passkey unlock failed', 'error');
  }
}

function wirePasswordToggles() {
  document.querySelectorAll('[data-toggle-target]').forEach((btn) => {
    setEyeIcon(btn, false);
    btn.addEventListener('click', () => {
      const target = $(btn.dataset.toggleTarget);
      if (!target) return;
      const show = target.type === 'password';
      target.type = show ? 'text' : 'password';
      setEyeIcon(btn, show);
    });
  });

  for (const [btnId, inputId, key] of [
    ['toggle-result-mask', 'result-password', 'result'],
    ['toggle-pin4-mask', 'result-pin4', 'pin4'],
    ['toggle-pin6-mask', 'result-pin6', 'pin6']
  ]) {
    const btn = $(btnId);
    setEyeIcon(btn, false);
    btn?.addEventListener('click', () => {
      const el = $(inputId);
      if (!el) return;
      state.revealed[key] = !state.revealed[key];
      el.type = state.revealed[key] ? 'text' : 'password';
      setEyeIcon(btn, state.revealed[key]);
    });
  }
}

function init() {
  wirePasswordToggles();

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg?.target !== 'ui') return;
    if (msg.event === 'progress') {
      updateProgress(msg.percent, msg.stage);
    } else if (msg.event === 'locked') {
      state.unlocked = false;
      state.sigil = null;
      clearInputs(['result-password', 'result-pin4', 'result-pin6']);
      syncInitialScreen();
      if (msg.reason) showToast(msg.reason, 'info');
    } else if (msg.event === 'clipboardCleared') {
      state.clipboardDeadline = 0;
      updateCountdownBadges();
      showToast('Clipboard cleared', 'info');
    } else if (msg.event === 'tabChanged' && state.unlocked && state.panel === 'home' && surface === 'sidepanel') {
      state.activeTab = msg.activeTab || state.activeTab;
      if (state.activeTab.rootDomain) {
        $('platform').value = state.activeTab.rootDomain;
      }
      renderActiveTabMeta();
      handleDerivePassword(false, { touchTimer: false });
    }
  });

  $('open-sidepanel-btn')?.addEventListener('click', async () => {
    try {
      const win = await chrome.windows.getCurrent();
      await chrome.sidePanel.open({ windowId: win.id });
      window.close();
    } catch {
      chrome.tabs.create({ url: chrome.runtime.getURL('vault.html') });
      window.close();
    }
  });

  enforceNoSpaceLowercase($('first-name'));
  enforceNoSpaceLowercase($('last-name'));
  enforceNoSpaceLowercase($('platform'), () => handleDerivePassword(false, { touchTimer: true }));

  const secretEl = $('secret');
  secretEl?.addEventListener('keydown', (e) => {
    if (e.key === ' ' && secretEl.selectionStart === secretEl.value.length && secretEl.selectionEnd === secretEl.value.length) {
      e.preventDefault();
    }
  });
  secretEl?.addEventListener('input', () => {
    if (secretEl.selectionStart === secretEl.value.length && /\s$/.test(secretEl.value)) {
      secretEl.value = secretEl.value.replace(/\s+$/, '');
    }
    updateStrengthUI('secret', 'secret-strength-fill', 'secret-strength-label');
  });

  $('masterpassword')?.addEventListener('input', () => {
    updateStrengthUI('masterpassword', 'mp-strength-fill', 'mp-strength-label');
    const b = $('c-masterpassword').value;
    const match = $('match-hint');
    if (match) {
      match.textContent = !b ? '' : b === $('masterpassword').value ? 'Matches' : 'Does not match';
      match.classList.toggle('ok', Boolean(b) && b === $('masterpassword').value);
    }
  });
  $('c-masterpassword')?.addEventListener('input', () => {
    const b = $('c-masterpassword').value;
    const match = $('match-hint');
    if (match) {
      match.textContent = !b ? '' : b === $('masterpassword').value ? 'Matches' : 'Does not match';
      match.classList.toggle('ok', Boolean(b) && b === $('masterpassword').value);
    }
  });
  $('new-masterpassword')?.addEventListener('input', () => {
    updateStrengthUI('new-masterpassword', 'new-mp-strength-fill', 'new-mp-strength-label');
  });

  $('create-form')?.addEventListener('submit', handleCreateIdentity);
  $('protect-form')?.addEventListener('submit', handleProtectVault);
  $('unlock-form')?.addEventListener('submit', handleUnlockVault);
  $('change-mp-form')?.addEventListener('submit', handleChangeMasterPassword);
  $('home-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    handleFillTab();
  });

  $('protect-back-btn')?.addEventListener('click', async () => {
    await bgCall('lockVault', { reason: '' });
    showPanel('create');
  });

  $('tab-generate')?.addEventListener('click', () => setHomeTab('passwords'));
  $('tab-settings')?.addEventListener('click', () => setHomeTab('settings'));
  $('lock-vault-btn')?.addEventListener('click', () => bgCall('lockVault', { reason: 'Vault locked' }));

  $('clear-site')?.addEventListener('click', () => {
    $('platform').value = '';
    handleDerivePassword(false, { touchTimer: true });
    $('platform').focus();
  });

  document.querySelectorAll('.mode-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.pwMode = btn.dataset.mode;
      document.querySelectorAll('.mode-pill').forEach((b) => b.classList.toggle('active', b === btn));
      const isPin = state.pwMode === 'pin';
      $('single-output-group')?.classList.toggle('hidden', isPin);
      $('pin-outputs-group')?.classList.toggle('hidden', !isPin);
      handleDerivePassword(false, { touchTimer: true });
    });
  });

  $('copy-password-btn')?.addEventListener('click', () => handleCopyField('result-password', 'copy-password-btn'));
  $('copy-pin4-btn')?.addEventListener('click', () => handleCopyField('result-pin4', 'copy-pin4-btn'));
  $('copy-pin6-btn')?.addEventListener('click', () => handleCopyField('result-pin6', 'copy-pin6-btn'));
  $('fill-password-btn')?.addEventListener('click', () => handleFillTab(state.pwMode, FIXED_PASSWORD_LENGTH));
  $('fill-pin4-btn')?.addEventListener('click', () => handleFillTab('pin', 4));
  $('fill-pin6-btn')?.addEventListener('click', () => handleFillTab('pin', 6));
  $('fill-http-anyway-btn')?.addEventListener('click', () => handleFillTab(null, null, true));

  $('trigger-import-create')?.addEventListener('click', triggerImportFlow);
  $('trigger-import-unlock')?.addEventListener('click', triggerImportFlow);
  $('trigger-import-settings')?.addEventListener('click', triggerImportFlow);
  $('import-file-input')?.addEventListener('change', handleImportFile);
  $('export-vault-btn')?.addEventListener('click', handleExportVault);

  $('toggle-change-mp-btn')?.addEventListener('click', () => $('change-mp-drawer')?.classList.toggle('hidden'));
  $('toggle-inspector-btn')?.addEventListener('click', () => $('vault-inspector-drawer')?.classList.toggle('hidden'));
  $('benchmark-pq-btn')?.addEventListener('click', async () => {
    const res = await bgCall('benchmarkPQ');
    if (res?.ok) {
      showToast(`ML-KEM-1024 verified in ${res.totalMs} ms`, 'success');
    } else {
      showToast('Self-test failed', 'error');
    }
  });

  $('passkey-toggle-btn')?.addEventListener('click', handlePasskeyToggle);
  $('passkey-unlock-btn')?.addEventListener('click', handlePasskeyUnlock);

  $('unlock-wipe-btn')?.addEventListener('click', () => $('wipe-modal')?.classList.remove('hidden'));
  $('home-wipe-btn')?.addEventListener('click', () => $('wipe-modal')?.classList.remove('hidden'));
  $('cancel-wipe-btn')?.addEventListener('click', () => $('wipe-modal')?.classList.add('hidden'));
  $('confirm-wipe-btn')?.addEventListener('click', async () => {
    $('wipe-modal')?.classList.add('hidden');
    await bgCall('wipeVault');
    await syncInitialScreen();
    showToast('Vault removed from extension', 'info');
  });

  $('toast')?.addEventListener('click', dismissToast);

  chrome.storage.onChanged?.addListener((changes, areaName) => {
    if (areaName !== 'session') return;
    if (changes.lockDeadline) {
      state.lockDeadline = changes.lockDeadline.newValue || 0;
    }
    if (changes.clipboardDeadline) {
      state.clipboardDeadline = changes.clipboardDeadline.newValue || 0;
    }
    if (changes.unlocked && changes.unlocked.newValue === false && state.unlocked) {
      syncInitialScreen();
    }
    updateCountdownBadges();
  });

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
      chrome.storage.session?.get(['lockDeadline', 'clipboardDeadline']).then((d) => {
        if (d.lockDeadline !== undefined) state.lockDeadline = d.lockDeadline || 0;
        if (d.clipboardDeadline !== undefined) state.clipboardDeadline = d.clipboardDeadline || 0;
        updateCountdownBadges();
      }).catch(() => {});
    }
  });

  window.addEventListener('focus', () => updateCountdownBadges());

  clearInterval(state.timers);
  state.timers = setInterval(updateCountdownBadges, 250);

  syncInitialScreen();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  init();
}
