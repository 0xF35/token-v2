import {
  deriveIdentity,
  protectIdentityToken,
  unlockStoredVault,
  deriveSitePassword,
  loadVault,
  saveVault,
  clearVault,
  validateVaultObject,
  hasLegacyV1Token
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
  tokenBytes: null,
  sigil: null,
  pwMode: 'full', // 'full' | 'alnum' | 'pin'
  revealed: {
    result: false,
    pin4: false,
    pin6: false
  },
  clipboardTimer: null,
  clipboardSecondsLeft: 0,
  idleTimer: null,
  idleSecondsLeft: 300
};

const $ = (id) => document.getElementById(id);

const EYE_OPEN_SVG = `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>`;
const EYE_OFF_SVG = `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" x2="22" y1="2" y2="22"/></svg>`;

function showToast(message, type = 'info') {
  const toast = $('toast');
  const span = $('toast-span');
  if (!toast || !span) return;
  span.textContent = message;
  toast.classList.remove('error', 'success', 'show');
  if (type === 'error') toast.classList.add('error');
  if (type === 'success') toast.classList.add('success');
  requestAnimationFrame(() => toast.classList.add('show'));
  clearTimeout(showToast._tid);
  showToast._tid = setTimeout(() => toast.classList.remove('show'), 2600);
}

function wipeSessionToken() {
  if (state.tokenBytes instanceof Uint8Array) {
    state.tokenBytes.fill(0);
  }
  state.tokenBytes = null;
  state.sigil = null;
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

  if (state.tokenBytes) {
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

  const dotColor = sigil.color || '#6d28d9';
  const grid = sigil.grid || sigil.asciiRows.map((r) => [...r].map((c) => c !== ' '));

  for (let y = 0; y < 5; y++) {
    for (let x = 0; x < 5; x++) {
      const active = Boolean(grid[y]?.[x]);
      const circle = document.createElementNS(svgNS, 'circle');
      circle.setAttribute('cx', String(5 + x * 5));
      circle.setAttribute('cy', String(5 + y * 5));
      circle.setAttribute('r', active ? '2.05' : '0.65');
      circle.setAttribute('fill', active ? dotColor : '#d4d4d8');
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
    vault ? `CRC #${vault.crcChunk.toUpperCase()} • Zero-DB` : 'Unlocked'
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
  if (!state.tokenBytes) return;
  state.idleSecondsLeft = 300;
  updateIdleBadge();
  state.idleTimer = setInterval(() => {
    state.idleSecondsLeft--;
    updateIdleBadge();
    if (state.idleSecondsLeft <= 0) {
      lockVaultNow('Auto-locked after 5 min inactivity');
    }
  }, 1000);
}

function updateIdleBadge() {
  const el = $('idle-lock-badge');
  if (!el) return;
  const m = String(Math.floor(state.idleSecondsLeft / 60)).padStart(2, '0');
  const s = String(state.idleSecondsLeft % 60).padStart(2, '0');
  el.textContent = `${m}:${s}`;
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
  const firstName = $('first-name').value.trim();
  const lastName = $('last-name').value.trim();
  const secret = $('secret').value.trim();

  if (!firstName) return showToast('Enter your first name', 'error');
  if (!lastName) return showToast('Enter your last name', 'error');
  if (!secret) return showToast('Enter your personal secret', 'error');

  updateProgress(5, 'Deriving your identity key');
  showVaultPanel('progress');

  try {
    const res = await deriveIdentity(firstName, lastName, secret, updateProgress);
    clearInputs(['first-name', 'last-name', 'secret']);
    updateStrengthUI('secret', 'secret-strength-fill', 'secret-strength-label');

    state.tokenBytes = res.tokenBytes instanceof Uint8Array
      ? res.tokenBytes
      : new Uint8Array(res.tokenBytes);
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
  if (!state.tokenBytes) {
    showVaultPanel('create');
    return showToast('Session expired; please start again', 'error');
  }

  updateProgress(10, 'Locking vault locally');
  showVaultPanel('progress');

  try {
    const { vault, elapsedMs } = await protectIdentityToken(
      state.tokenBytes,
      mp,
      updateProgress
    );
    clearInputs(['masterpassword', 'c-masterpassword']);
    updateStrengthUI('masterpassword', 'mp-strength-fill', 'mp-strength-label');
    saveVault(vault);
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
    state.tokenBytes = res.tokenBytes instanceof Uint8Array
      ? res.tokenBytes
      : new Uint8Array(res.tokenBytes);
    state.sigil = res.sigil;
    renderHomeHeader(vault);
    showVaultPanel('home');
    $('platform')?.focus();
    showToast(`Unlocked in ${res.elapsedMs} ms`, 'success');
  } catch (err) {
    renderUnlockMeta(vault);
    showVaultPanel('unlock');
    $('unlock-master-password')?.focus();
    showToast(err.message || 'Incorrect master password', 'error');
  }
}

function handleDerivePassword(showEmptyError = false) {
  if (!state.tokenBytes) return;
  resetIdleTimer();
  const rawPlatform = $('platform')?.value || '';
  const platform = rawPlatform.trim();
  const hintEl = $('platform-normalized-hint');

  if (!platform) {
    clearInputs(['result-password', 'result-pin4', 'result-pin6']);
    if (hintEl) hintEl.textContent = 'lowercase';
    if (showEmptyError) showToast('Enter a site or platform name', 'error');
    return;
  }

  const normalized = normalizePlatformInput(platform);
  if (hintEl) {
    hintEl.textContent = normalized !== platform.toLowerCase() ? `Using: ${normalized}` : 'lowercase';
  }

  try {
    if (state.pwMode === 'pin') {
      const p4 = deriveSitePassword(state.tokenBytes, {
        platform,
        version: 1,
        mode: 'pin',
        length: 4
      });
      const p6 = deriveSitePassword(state.tokenBytes, {
        platform,
        version: 1,
        mode: 'pin',
        length: 6
      });
      if ($('result-pin4')) $('result-pin4').value = p4.password;
      if ($('result-pin6')) $('result-pin6').value = p6.password;
    } else {
      const res = deriveSitePassword(state.tokenBytes, {
        platform,
        version: 1,
        mode: state.pwMode,
        length: FIXED_PASSWORD_LENGTH
      });
      if ($('result-password')) $('result-password').value = res.password;
    }
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function copyFieldValue(inputId, btnId) {
  const input = $(inputId);
  const val = input?.value;
  if (!val) return showToast('Enter a platform first', 'error');
  resetIdleTimer();

  try {
    await navigator.clipboard.writeText(val);
    const btn = $(btnId);
    if (btn) {
      btn.textContent = 'Copied';
      setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
    }
    startClipboardClearCountdown(30);
  } catch {
    input.select();
    showToast('Press Ctrl+C to copy', 'info');
  }
}

function startClipboardClearCountdown(seconds) {
  clearInterval(state.clipboardTimer);
  state.clipboardSecondsLeft = seconds;
  const badge = $('clipboard-clear-badge');
  if (badge) {
    badge.classList.remove('hidden');
    badge.textContent = `Clipboard clears in ${state.clipboardSecondsLeft}s`;
  }
  state.clipboardTimer = setInterval(async () => {
    state.clipboardSecondsLeft--;
    if (state.clipboardSecondsLeft <= 0) {
      clearInterval(state.clipboardTimer);
      state.clipboardTimer = null;
      if (badge) badge.classList.add('hidden');
      try {
        await navigator.clipboard.writeText('');
      } catch {
        // Ignore if unfocused
      }
      return;
    }
    if (badge) {
      badge.textContent = `Clipboard clears in ${state.clipboardSecondsLeft}s`;
    }
  }, 1000);
}

// --- Export / Import / Wipe ---

function handleExportVault() {
  if (!state.tokenBytes) {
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
  updateNavVaultButtons(null);
  showVaultPanel('create');
  showToast('Vault removed from browser', 'info');
}

async function handleChangeMasterPassword(e) {
  e?.preventDefault();
  if (!state.tokenBytes) return showToast('Unlock vault first', 'error');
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
      state.tokenBytes,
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
  if (!state.tokenBytes || !state.sigil) return;
  if (loadPasskeyEnvelope()) {
    clearPasskeyEnvelope();
    syncPasskeyButton();
    showToast('Passkey unlock disabled', 'info');
    return;
  }
  try {
    await registerPasskeyUnlock(state.tokenBytes, state.sigil);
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
    state.tokenBytes = res.tokenBytes;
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
  const colors = ['transparent', '#be123c', '#b45309', '#6d28d9', '#047857'];
  if (fill) {
    fill.style.width = widths[score];
    fill.style.backgroundColor = colors[score];
  }
  if (lbl) {
    lbl.textContent = val ? label : '';
  }
}

function syncModeUI() {
  document.querySelectorAll('.mode-pill').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.mode === state.pwMode);
  });

  const isPin = state.pwMode === 'pin';
  $('single-output-group')?.classList.toggle('hidden', isPin);
  $('pin-outputs-group')?.classList.toggle('hidden', !isPin);
  handleDerivePassword(false);
}

function wireMaskButton(btnId, inputId, stateKey) {
  const btn = $(btnId);
  if (!btn) return;
  btn.innerHTML = state.revealed[stateKey] ? EYE_OFF_SVG : EYE_OPEN_SVG;
  btn.addEventListener('click', () => {
    const el = $(inputId);
    if (!el) return;
    state.revealed[stateKey] = !state.revealed[stateKey];
    el.type = state.revealed[stateKey] ? 'text' : 'password';
    btn.innerHTML = state.revealed[stateKey] ? EYE_OFF_SVG : EYE_OPEN_SVG;
  });
}

function wirePasswordToggles() {
  document.querySelectorAll('[data-toggle-target]').forEach((btn) => {
    btn.innerHTML = EYE_OPEN_SVG;
    btn.addEventListener('click', () => {
      const target = $(btn.dataset.toggleTarget);
      if (!target) return;
      const isHidden = target.type === 'password';
      target.type = isHidden ? 'text' : 'password';
      btn.innerHTML = isHidden ? EYE_OFF_SVG : EYE_OPEN_SVG;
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

  $('platform')?.addEventListener('input', () => handleDerivePassword(false));

  document.querySelectorAll('.mode-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.pwMode = btn.dataset.mode;
      syncModeUI();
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

  window.addEventListener('beforeunload', wipeSessionToken);
  syncModeUI();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  init();
}
