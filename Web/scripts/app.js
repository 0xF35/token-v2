import {
  deriveIdentity,
  protectIdentityToken,
  unlockStoredVault,
  deriveSitePassword,
  lockSessionKeys,
  loadVault,
  saveVault,
  clearVault,
  validateVaultObject,
  hasLegacyV1Token,
  MAX_UNLOCK_ATTEMPTS,
  getUnlockAttempts,
  incrementUnlockAttempts,
  resetUnlockAttempts
} from './vault-client.js';
import { evaluateInputStrength, normalizePlatformInput } from './crypto/vault.js';
import {
  isPasskeySupported,
  loadPasskeyEnvelope,
  clearPasskeyEnvelope,
  registerPasskeyUnlock,
  unlockWithPasskey
} from './passkey.js';

const FIXED_PASSWORD_LENGTH = 20;

const state = {
  view: 'landing',
  panel: 'create',
  unlocked: false,
  sigil: null,
  pwMode: 'full', // 'full' | 'alnum' | 'pin'
  deriveSeq: 0,
  revealed: {
    result: false,
    pin4: false,
    pin6: false
  },
  clipboardTimer: null,
  clipboardDeadline: 0,
  clipboardPendingClear: false,
  clipboardClearing: false,
  idleTimer: null,
  idleDeadline: 0
};

const $ = (id) => document.getElementById(id);

function setEyeIcon(btn, isOff) {
  if (!btn) return;
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', '17');
  svg.setAttribute('height', '17');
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

function wipeSessionToken() {
  state.unlocked = false;
  state.sigil = null;
  state.deriveSeq++;
  lockSessionKeys();
  clearInputs(['result-password', 'result-pin4', 'result-pin6']);
  clearInterval(state.idleTimer);
  state.idleTimer = null;
}

function clearInputs(ids) {
  for (const id of ids) {
    const el = $(id);
    if (el) el.value = '';
  }
}

function showVaultPanel(panelName) {
  state.panel = panelName;
  const panels = ['create', 'progress', 'protect', 'unlock', 'home'];
  for (const p of panels) {
    $(`panel-${p}`)?.classList.toggle('hidden', p !== panelName);
  }
}

function updateProgress(percent, stage) {
  const fill = $('progress-fill');
  const label = $('progress-stage');
  const pct = $('progress-pct');
  if (fill) fill.style.width = `${Math.min(100, Math.max(0, percent))}%`;
  if (label && stage) label.textContent = stage;
  if (pct) pct.textContent = `${Math.round(percent)}%`;
}

function syncVaultEntryPanel() {
  const vault = loadVault();
  updateNavVaultButtons(vault);

  if (state.unlocked) {
    renderHomeHeader(vault);
    showVaultPanel('home');
    return;
  }
  if (vault) {
    renderUnlockMeta(vault);
    showVaultPanel('unlock');
    $('unlock-master-password')?.focus();
  } else {
    showVaultPanel('create');
    $('first-name')?.focus();
  }
}

function updateNavVaultButtons(vault) {
  const legacyBanner = $('legacy-v1-notice');
  if (legacyBanner) {
    legacyBanner.classList.toggle('hidden', !hasLegacyV1Token() || Boolean(vault));
  }
}

function renderSigilSvg(containerId, sigil) {
  const host = $(containerId);
  if (!host || !sigil) return;
  const svgNS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(svgNS, 'svg');
  svg.setAttribute('viewBox', '0 0 30 30');
  svg.setAttribute('width', '100%');
  svg.setAttribute('height', '100%');

  const dotColor = '#C8A96E';
  const grid = sigil.grid || sigil.asciiRows.map((r) => [...r].map((c) => c !== ' '));

  for (let y = 0; y < 5; y++) {
    for (let x = 0; x < 5; x++) {
      const active = Boolean(grid[y]?.[x]);
      const circle = document.createElementNS(svgNS, 'circle');
      circle.setAttribute('cx', String(5 + x * 5));
      circle.setAttribute('cy', String(5 + y * 5));
      circle.setAttribute('r', active ? '2.05' : '0.65');
      circle.setAttribute('fill', active ? dotColor : '#1E2229');
      svg.appendChild(circle);
    }
  }

  host.textContent = '';
  host.appendChild(svg);
}

function renderSigilInto(svgId, textId, subId, sigil, subtitleText) {
  renderSigilSvg(svgId, sigil);
  const idEl = $(textId);
  const subEl = $(subId);
  if (idEl && sigil) idEl.textContent = `ID #${sigil.id}`;
  if (subEl && subtitleText) subEl.textContent = subtitleText;
}

function renderUnlockMeta(vault) {
  const crcEl = $('unlock-crc-badge');
  if (crcEl && vault) {
    crcEl.textContent = `CRC Gate #${vault.crcChunk.toUpperCase()}`;
  }
  const attemptsEl = $('unlock-attempts-hint');
  if (attemptsEl) {
    const remaining = Math.max(1, MAX_UNLOCK_ATTEMPTS - getUnlockAttempts());
    attemptsEl.textContent = `${remaining} ${remaining === 1 ? 'try' : 'tries'} remaining before auto-wipe`;
  }
  const passkeyBtn = $('passkey-unlock-btn');
  if (passkeyBtn) {
    const showPk = Boolean(vault && isPasskeySupported() && loadPasskeyEnvelope());
    passkeyBtn.classList.toggle('hidden', !showPk);
  }
}

function syncPasskeyButton() {
  const btn = $('passkey-toggle-btn');
  if (!btn) return;
  if (!isPasskeySupported()) {
    btn.classList.add('hidden');
    return;
  }
  btn.classList.remove('hidden');
  btn.textContent = loadPasskeyEnvelope() ? 'Disable Passkey Unlock' : 'Enable Passkey Unlock';
}

function renderHomeHeader(vault) {
  renderSigilInto(
    'home-sigil-svg',
    'home-sigil-id',
    'home-sigil-sub',
    state.sigil,
    vault ? `CRC #${vault.crcChunk.toUpperCase()}` : 'Unlocked'
  );
  renderVaultInspector(vault);
  syncPasskeyButton();
  resetIdleTimer();
}

function renderVaultInspector(vault) {
  const box = $('vault-inspector-pre');
  if (!box) return;
  if (!vault) {
    box.textContent = '// No sealed vault in localStorage.';
    return;
  }
  const preview = {
    storageMode: 'ZERO_DATABASE_LOCAL_ONLY',
    storedPasswordsCount: 0,
    version: vault.version,
    algorithm: vault.alg,
    kdfIterations: vault.kdfIterations,
    crcChunk_32bit_SHA3_512: vault.crcChunk,
    salt: `${vault.salt.slice(0, 14)}...`,
    mlkem1024_ek: `${vault.ek.slice(0, 18)}... (1568 B)`,
    mlkem1024_ct: `${vault.ctKem.slice(0, 18)}... (1568 B)`,
    aes256gcm_wrappedDk: `${vault.wrappedDk.slice(0, 18)}...`,
    aes256gcm_wrappedRoot: `${vault.wrappedRoot.slice(0, 18)}...`
  };
  box.textContent = JSON.stringify(preview, null, 2);
}

// --- Idle Auto-Lock ---

function resetIdleTimer() {
  clearInterval(state.idleTimer);
  if (!state.unlocked) return;
  state.idleDeadline = Date.now() + 300 * 1000;
  updateIdleBadge();
  state.idleTimer = setInterval(updateIdleBadge, 250);
}

function updateIdleBadge() {
  if (!state.unlocked || !state.idleDeadline) return;
  const remMs = state.idleDeadline - Date.now();
  const rem = Math.max(0, Math.ceil(remMs / 1000));
  const el = $('idle-lock-badge');
  if (el) {
    const m = String(Math.floor(rem / 60)).padStart(2, '0');
    const s = String(rem % 60).padStart(2, '0');
    el.textContent = `${m}:${s}`;
  }
  if (remMs <= 0) {
    clearInterval(state.idleTimer);
    state.idleTimer = null;
    lockVaultNow('Auto-locked after 5 min inactivity');
  }
}

function lockVaultNow(msg = 'Vault locked') {
  wipeSessionToken();
  const vault = loadVault();
  if (vault) {
    renderUnlockMeta(vault);
    showVaultPanel('unlock');
  } else {
    showVaultPanel('create');
  }
  showToast(msg, 'info');
}

// --- Cryptographic Actions ---

async function handleCreateToken(e) {
  e?.preventDefault();
  const firstName = $('first-name').value.replace(/\s+/g, '').toLowerCase();
  const lastName = $('last-name').value.replace(/\s+/g, '').toLowerCase();
  $('first-name').value = firstName;
  $('last-name').value = lastName;
  const secret = $('secret').value.trim();

  if (!firstName) return showToast('Enter your first name', 'error');
  if (!lastName) return showToast('Enter your last name', 'error');
  if (!secret) return showToast('Enter your personal secret', 'error');

  updateProgress(5, 'Deriving your identity key');
  showVaultPanel('progress');

  try {
    const res = await deriveIdentity(firstName, lastName, secret, updateProgress);
    if (!res?.unlocked) {
      throw new Error('Session custody verification failed; refresh the page and retry');
    }
    clearInputs(['first-name', 'last-name', 'secret']);
    updateStrengthUI('secret', 'secret-strength-fill', 'secret-strength-label');

    state.unlocked = true;
    state.sigil = res.sigil;

    renderSigilInto(
      'protect-sigil-svg',
      'protect-sigil-id',
      'protect-sigil-sub',
      state.sigil,
      `Ready in ${res.elapsedMs} ms`
    );
    showVaultPanel('protect');
    $('masterpassword')?.focus();
  } catch (err) {
    showVaultPanel('create');
    showToast(err.message || 'Derivation failed', 'error');
  }
}

async function handleProtectToken(e) {
  e?.preventDefault();
  const mp = $('masterpassword').value;
  const cmp = $('c-masterpassword').value;

  if (!mp || !cmp) return showToast('Enter and confirm a master password', 'error');
  if (mp !== cmp) return showToast('Master passwords do not match', 'error');
  if (!state.unlocked) {
    showVaultPanel('create');
    return showToast('Session expired; please start again', 'error');
  }

  updateProgress(10, 'Locking vault locally');
  showVaultPanel('progress');

  try {
    const { vault, elapsedMs } = await protectIdentityToken(
      mp,
      updateProgress
    );
    clearInputs(['masterpassword', 'c-masterpassword']);
    updateStrengthUI('masterpassword', 'mp-strength-fill', 'mp-strength-label');
    saveVault(vault);
    resetUnlockAttempts();
    updateNavVaultButtons(vault);
    renderHomeHeader(vault);
    showVaultPanel('home');
    $('platform')?.focus();
    showToast(`Vault sealed in ${elapsedMs} ms`, 'success');
  } catch (err) {
    showVaultPanel('protect');
    showToast(err.message || 'Failed to seal vault', 'error');
  }
}

async function handleUnlockVault(e) {
  e?.preventDefault();
  const mp = $('unlock-master-password').value;
  if (!mp) return showToast('Enter your master password', 'error');

  const vault = loadVault();
  if (!vault) {
    showVaultPanel('create');
    return showToast('No vault found', 'error');
  }

  clearInputs(['unlock-master-password']);
  updateProgress(10, 'Checking CRC gatekeeper');
  showVaultPanel('progress');

  try {
    const res = await unlockStoredVault(vault, mp, updateProgress);
    if (!res?.unlocked) {
      throw new Error('Session custody verification failed; refresh the page and retry');
    }
    resetUnlockAttempts();
    state.unlocked = true;
    state.sigil = res.sigil;
    renderHomeHeader(vault);
    showVaultPanel('home');
    $('platform')?.focus();
    showToast(`Unlocked in ${res.elapsedMs} ms`, 'success');
  } catch (err) {
    const { remaining } = incrementUnlockAttempts();
    if (remaining <= 0) {
      wipeSessionToken();
      clearVault();
      clearPasskeyEnvelope();
      resetUnlockAttempts();
      updateNavVaultButtons(null);
      showVaultPanel('create');
      showToast('Vault erased after 3 failed master password attempts', 'error');
      return;
    }
    renderUnlockMeta(vault);
    showVaultPanel('unlock');
    $('unlock-master-password')?.focus();
    const triesLabel = `${remaining} ${remaining === 1 ? 'try' : 'tries'} remaining before auto-wipe`;
    showToast(`${err.message || 'Incorrect master password'} (${triesLabel})`, 'error');
  }
}

async function handleDerivePassword(showEmptyError = false, { touchTimer = true } = {}) {
  if (!state.unlocked) return;
  if (touchTimer) resetIdleTimer();
  const seq = ++state.deriveSeq;
  const rawPlatform = $('platform')?.value || '';
  const platform = rawPlatform.replace(/\s+/g, '').toLowerCase();
  const hintEl = $('platform-normalized-hint');

  if (!platform) {
    clearInputs(['result-password', 'result-pin4', 'result-pin6']);
    if (hintEl) hintEl.textContent = '';
    if (showEmptyError) showToast('Enter a site or platform name', 'error');
    return;
  }

  const normalized = normalizePlatformInput(platform);
  if (hintEl) {
    hintEl.textContent = normalized !== platform.toLowerCase() ? `Using: ${normalized}` : '';
  }

  try {
    if (state.pwMode === 'pin') {
      const [p4, p6] = await Promise.all([
        deriveSitePassword({ platform, version: 1, mode: 'pin', length: 4 }),
        deriveSitePassword({ platform, version: 1, mode: 'pin', length: 6 })
      ]);
      if (seq !== state.deriveSeq || !state.unlocked) return;
      if ($('result-pin4')) $('result-pin4').value = p4.password;
      if ($('result-pin6')) $('result-pin6').value = p6.password;
    } else {
      const res = await deriveSitePassword({
        platform,
        version: 1,
        mode: state.pwMode,
        length: FIXED_PASSWORD_LENGTH
      });
      if (seq !== state.deriveSeq || !state.unlocked) return;
      if ($('result-password')) $('result-password').value = res.password;
    }
  } catch (err) {
    showToast(err.message, 'error');
  }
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
      const removedBefore = (raw.slice(0, caret).match(/\s+/g) || []).join('').length;
      inputEl.value = cleaned;
      const nextCaret = Math.max(0, caret - removedBefore);
      try {
        inputEl.setSelectionRange(nextCaret, nextCaret);
      } catch {
        // Ignore selection errors on unsupported input types
      }
    }
    onClean?.();
  });
}

function writeClipboardViaExec(text) {
  if (typeof document.execCommand !== 'function') return false;
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.className = 'sr-clip';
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

async function performClipboardWipe() {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText('');
      return true;
    } catch {
      // Fall through to execCommand wipe if unfocused or gesture required
    }
  }
  // Empty selection fails in some execCommand implementations; a single space replaces the secret.
  return writeClipboardViaExec(' ');
}

function updateClipboardBadge() {
  const badge = $('clipboard-clear-badge');
  if (!badge) return;
  if (!state.clipboardPendingClear) {
    badge.classList.add('hidden');
    return;
  }
  const secs = Math.max(0, Math.ceil((state.clipboardDeadline - Date.now()) / 1000));
  badge.classList.remove('hidden');
  if (secs > 0) {
    badge.textContent = `Clipboard clears in ${secs}s`;
  } else {
    badge.textContent = document.hasFocus()
      ? 'Tap anywhere to clear clipboard'
      : 'Return to tab to clear clipboard';
  }
}

async function flushPendingClipboardClear() {
  if (!state.clipboardPendingClear || !state.clipboardDeadline || state.clipboardClearing) {
    return false;
  }
  if (Date.now() < state.clipboardDeadline) {
    updateClipboardBadge();
    return false;
  }
  state.clipboardClearing = true;
  try {
    const cleared = await performClipboardWipe();
    if (cleared) {
      state.clipboardPendingClear = false;
      state.clipboardDeadline = 0;
      clearInterval(state.clipboardTimer);
      state.clipboardTimer = null;
      updateClipboardBadge();
      showToast('Clipboard cleared', 'info');
      return true;
    }
    updateClipboardBadge();
    return false;
  } finally {
    state.clipboardClearing = false;
  }
}

async function copyFieldValue(inputId, btnId) {
  const input = $(inputId);
  const val = input?.value;
  if (!val) return showToast('Enter a site or app first', 'error');
  resetIdleTimer();

  let copied = false;
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(val);
      copied = true;
    } catch {
      // Fall back to synchronous textarea copy below
    }
  }
  if (!copied) {
    copied = writeClipboardViaExec(val);
  }
  if (!copied) {
    input.select();
    showToast('Press Ctrl+C to copy', 'info');
    return;
  }
  const btn = $(btnId);
  if (btn) {
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
  }
  startClipboardClearCountdown(30);
}

function startClipboardClearCountdown(seconds) {
  clearInterval(state.clipboardTimer);
  state.clipboardPendingClear = true;
  state.clipboardDeadline = Date.now() + seconds * 1000;
  updateClipboardBadge();
  state.clipboardTimer = setInterval(() => {
    flushPendingClipboardClear();
  }, 500);
}

// --- Export / Import / Wipe ---

function handleExportVault() {
  if (!state.unlocked) {
    return showToast('Unlock vault before exporting', 'error');
  }
  const vault = loadVault();
  if (!vault) return showToast('No sealed vault to export', 'error');
  const blob = new Blob([JSON.stringify(vault, null, 2)], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `token-v2-${vault.crcChunk}.tok2`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  showToast('Backup exported', 'success');
}

function handleImportFile(event) {
  const file = event.target.files?.[0];
  event.target.value = '';
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const parsed = JSON.parse(String(reader.result));
      if (!validateVaultObject(parsed)) {
        throw new Error('Invalid Token v2 backup file');
      }
      wipeSessionToken();
      saveVault(parsed);
      resetUnlockAttempts();
      updateNavVaultButtons(parsed);
      renderUnlockMeta(parsed);
      showVaultPanel('unlock');
      showToast('Backup imported — enter master password', 'success');
    } catch (err) {
      showToast(err.message || 'Import failed', 'error');
    }
  };
  reader.readAsText(file);
}

function openWipeModal() {
  $('wipe-modal')?.classList.remove('hidden');
}

function closeWipeModal() {
  $('wipe-modal')?.classList.add('hidden');
}

function confirmWipeVault() {
  closeWipeModal();
  wipeSessionToken();
  clearVault();
  clearPasskeyEnvelope();
  resetUnlockAttempts();
  updateNavVaultButtons(null);
  showVaultPanel('create');
  showToast('Vault removed from browser', 'info');
}

async function handleChangeMasterPassword(e) {
  e?.preventDefault();
  if (!state.unlocked) return showToast('Unlock vault first', 'error');
  const mp = $('new-masterpassword').value;
  const cmp = $('c-new-masterpassword').value;
  if (!mp || !cmp) return showToast('Enter and confirm new master password', 'error');
  if (mp !== cmp) return showToast('New master passwords do not match', 'error');

  clearInputs(['new-masterpassword', 'c-new-masterpassword']);
  updateStrengthUI('new-masterpassword', 'new-mp-strength-fill', 'new-mp-strength-label');

  updateProgress(10, 'Re-sealing vault with new Master Password');
  showVaultPanel('progress');

  try {
    const { vault, elapsedMs } = await protectIdentityToken(
      mp,
      updateProgress
    );
    saveVault(vault);
    renderHomeHeader(vault);
    $('change-mp-drawer')?.classList.add('hidden');
    showVaultPanel('home');
    showToast(`Master password updated in ${elapsedMs} ms`, 'success');
  } catch (err) {
    showVaultPanel('home');
    showToast(err.message || 'Failed to update master password', 'error');
  }
}

async function handlePasskeyToggle() {
  if (!state.unlocked || !state.sigil) return;
  if (loadPasskeyEnvelope()) {
    clearPasskeyEnvelope();
    syncPasskeyButton();
    showToast('Passkey unlock disabled', 'info');
    return;
  }
  try {
    await registerPasskeyUnlock(state.sigil);
    syncPasskeyButton();
    showToast('Passkey biometric unlock enabled', 'success');
  } catch (err) {
    showToast(err.message || 'Could not register passkey', 'error');
  }
}

async function handlePasskeyUnlock() {
  const vault = loadVault();
  if (!vault) return;
  try {
    const res = await unlockWithPasskey();
    if (!res?.unlocked) {
      throw new Error('Session custody verification failed; refresh the page and retry');
    }
    resetUnlockAttempts();
    state.unlocked = true;
    state.sigil = res.sigil;
    renderHomeHeader(vault);
    showVaultPanel('home');
    $('platform')?.focus();
    showToast('Unlocked via Passkey', 'success');
  } catch (err) {
    showToast(err.message || 'Passkey unlock failed', 'error');
  }
}

// --- UI Helpers ---

function updateStrengthUI(inputId, fillId, labelId) {
  const val = $(inputId)?.value || '';
  const { score, label } = evaluateInputStrength(val);
  const fill = $(fillId);
  const lbl = $(labelId);
  const widths = ['0%', '25%', '50%', '78%', '100%'];
  const colors = ['transparent', '#C96464', '#888E99', '#C8A96E', '#C8A96E'];
  if (fill) {
    fill.style.width = widths[score];
    fill.style.backgroundColor = colors[score];
  }
  if (lbl) {
    lbl.textContent = val ? label : '';
  }
}

function syncModeUI(touchTimer = false) {
  document.querySelectorAll('.mode-pill').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.mode === state.pwMode);
  });

  const isPin = state.pwMode === 'pin';
  $('single-output-group')?.classList.toggle('hidden', isPin);
  $('pin-outputs-group')?.classList.toggle('hidden', !isPin);
  handleDerivePassword(false, { touchTimer });
}

function wireMaskButton(btnId, inputId, stateKey) {
  const btn = $(btnId);
  if (!btn) return;
  setEyeIcon(btn, state.revealed[stateKey]);
  btn.addEventListener('click', () => {
    const el = $(inputId);
    if (!el) return;
    state.revealed[stateKey] = !state.revealed[stateKey];
    el.type = state.revealed[stateKey] ? 'text' : 'password';
    setEyeIcon(btn, state.revealed[stateKey]);
  });
}

function wirePasswordToggles() {
  document.querySelectorAll('[data-toggle-target]').forEach((btn) => {
    setEyeIcon(btn, false);
    btn.addEventListener('click', () => {
      const target = $(btn.dataset.toggleTarget);
      if (!target) return;
      const isHidden = target.type === 'password';
      target.type = isHidden ? 'text' : 'password';
      setEyeIcon(btn, isHidden);
    });
  });

  wireMaskButton('toggle-result-mask', 'result-password', 'result');
  wireMaskButton('toggle-pin4-mask', 'result-pin4', 'pin4');
  wireMaskButton('toggle-pin6-mask', 'result-pin6', 'pin6');
}

function registerServiceWorker() {
  try {
    if ('serviceWorker' in navigator && window.isSecureContext) {
      const swPath = $('vault-view') ? '../sw.js' : './sw.js';
      navigator.serviceWorker.register(swPath).catch(() => {
        // Ignore registration failure on unsupported local previews
      });
    }
  } catch {
    // Ignore restricted WebView navigator.serviceWorker access errors
  }
}

function init() {
  registerServiceWorker();

  if (!$('vault-view')) return;

  if (!window.isSecureContext || !globalThis.crypto?.subtle) {
    $('insecure-context-banner')?.classList.remove('hidden');
  }

  wirePasswordToggles();
  syncVaultEntryPanel();

  $('protect-back-btn')?.addEventListener('click', () => {
    wipeSessionToken();
    showVaultPanel('create');
  });

  $('create-form')?.addEventListener('submit', handleCreateToken);
  $('protect-form')?.addEventListener('submit', handleProtectToken);
  $('unlock-form')?.addEventListener('submit', handleUnlockVault);
  $('home-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    handleDerivePassword(true);
  });

  enforceNoSpaceLowercase($('first-name'));
  enforceNoSpaceLowercase($('last-name'));
  enforceNoSpaceLowercase($('platform'), () => handleDerivePassword(false));

  const secretEl = $('secret');
  secretEl?.addEventListener('keydown', (e) => {
    if (e.key === ' ') {
      const start = secretEl.selectionStart;
      const end = secretEl.selectionEnd;
      if (start === secretEl.value.length && end === secretEl.value.length) {
        e.preventDefault();
      }
    }
  });
  secretEl?.addEventListener('input', () => {
    const pos = secretEl.selectionStart;
    if (pos === secretEl.value.length && /\s$/.test(secretEl.value)) {
      secretEl.value = secretEl.value.replace(/\s+$/, '');
    }
    updateStrengthUI('secret', 'secret-strength-fill', 'secret-strength-label');
  });
  $('masterpassword')?.addEventListener('input', () =>
    updateStrengthUI('masterpassword', 'mp-strength-fill', 'mp-strength-label')
  );
  $('new-masterpassword')?.addEventListener('input', () =>
    updateStrengthUI('new-masterpassword', 'new-mp-strength-fill', 'new-mp-strength-label')
  );
  $('change-mp-form')?.addEventListener('submit', handleChangeMasterPassword);
  $('passkey-toggle-btn')?.addEventListener('click', handlePasskeyToggle);
  $('passkey-unlock-btn')?.addEventListener('click', handlePasskeyUnlock);

  document.querySelectorAll('.mode-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.pwMode = btn.dataset.mode;
      syncModeUI(false);
    });
  });

  $('copy-password-btn')?.addEventListener('click', () =>
    copyFieldValue('result-password', 'copy-password-btn')
  );
  $('copy-pin4-btn')?.addEventListener('click', () =>
    copyFieldValue('result-pin4', 'copy-pin4-btn')
  );
  $('copy-pin6-btn')?.addEventListener('click', () =>
    copyFieldValue('result-pin6', 'copy-pin6-btn')
  );

  $('lock-vault-btn')?.addEventListener('click', () => lockVaultNow());
  $('export-vault-btn')?.addEventListener('click', handleExportVault);

  $('trigger-import-create')?.addEventListener('click', () => $('import-file-input')?.click());
  $('trigger-import-unlock')?.addEventListener('click', () => $('import-file-input')?.click());
  $('import-file-input')?.addEventListener('change', handleImportFile);

  $('toggle-settings-btn')?.addEventListener('click', () => {
    $('vault-settings-drawer')?.classList.toggle('hidden');
  });
  $('toggle-change-mp-btn')?.addEventListener('click', () => {
    $('change-mp-drawer')?.classList.toggle('hidden');
  });
  $('toggle-inspector-btn')?.addEventListener('click', () => {
    $('vault-inspector-drawer')?.classList.toggle('hidden');
  });

  $('unlock-wipe-btn')?.addEventListener('click', openWipeModal);
  $('home-wipe-btn')?.addEventListener('click', openWipeModal);
  $('cancel-wipe-btn')?.addEventListener('click', closeWipeModal);
  $('confirm-wipe-btn')?.addEventListener('click', confirmWipeVault);
  $('toast')?.addEventListener('click', dismissToast);

  window.addEventListener('focus', () => {
    updateIdleBadge();
    flushPendingClipboardClear();
  });
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
      updateIdleBadge();
      flushPendingClipboardClear();
    }
  });
  document.addEventListener('pointerdown', flushPendingClipboardClear, true);
  document.addEventListener('keydown', flushPendingClipboardClear, true);
  window.addEventListener('beforeunload', wipeSessionToken);
  syncModeUI();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  init();
}
