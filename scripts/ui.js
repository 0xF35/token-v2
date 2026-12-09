/**
 * Presentation-only helpers for /app. Holds no keys and stores nothing;
 * all vault logic stays in app.js.
 */
const $ = (id) => document.getElementById(id);
const home = $('panel-home');
const site = $('platform');

function setView(view) {
  home.dataset.view = view;
  $('home-title').textContent = view === 'settings' ? 'Settings' : 'Passwords';
  const current = view === 'settings' ? $('toggle-settings-btn') : $('tab-generate');
  for (const tab of [$('tab-generate'), $('toggle-settings-btn')]) {
    if (tab === current) tab.setAttribute('aria-current', 'page');
    else tab.removeAttribute('aria-current');
  }
  window.scrollTo(0, 0);
}
$('tab-generate').addEventListener('click', () => setView('generate'));
$('toggle-settings-btn').addEventListener('click', () => setView('settings'));

// Return to a clean state whenever the vault locks or resets.
const watcher = new MutationObserver(() => {
  if ($('panel-unlock').classList.contains('hidden') && $('panel-create').classList.contains('hidden')) return;
  if (home.dataset.view !== 'generate') setView('generate');
  site.value = '';
  $('clear-site').classList.add('hidden');
  for (const id of ['change-mp-drawer', 'vault-inspector-drawer']) $(id).classList.add('hidden');
  for (const id of ['toggle-result-mask', 'toggle-pin4-mask', 'toggle-pin6-mask']) {
    const input = $(id).closest('.result-card').querySelector('input');
    if (input.type === 'text') $(id).click();
  }
});
for (const id of ['panel-unlock', 'panel-create']) watcher.observe($(id), { attributes: true, attributeFilter: ['class'] });

// Site field: examples and one-tap clear.
const refresh = () => site.dispatchEvent(new Event('input'));
site.addEventListener('input', () => $('clear-site').classList.toggle('hidden', !site.value));
$('clear-site').addEventListener('click', () => { site.value = ''; refresh(); site.focus(); });
for (const chip of document.querySelectorAll('[data-site]')) {
  chip.addEventListener('click', () => { site.value = chip.dataset.site; refresh(); });
}

// Enter copies the visible result.
$('home-form').addEventListener('submit', () => {
  const pin = !$('pin-outputs-group').classList.contains('hidden');
  const value = $(pin ? 'result-pin6' : 'result-password').value;
  if (value) $(pin ? 'copy-pin6-btn' : 'copy-password-btn').click();
  site.blur();
});

// Live "do they match" feedback.
const matchHint = () => {
  const a = $('masterpassword').value;
  const b = $('c-masterpassword').value;
  $('match-hint').textContent = !b ? '' : a === b ? 'Matches' : 'Does not match yet';
  $('match-hint').classList.toggle('ok', Boolean(b) && a === b);
};
$('masterpassword').addEventListener('input', matchHint);
$('c-masterpassword').addEventListener('input', matchHint);
$('protect-form').addEventListener('submit', () => queueMicrotask(() => { $('match-hint').textContent = ''; }));

// Dialog keyboard behaviour.
const modal = $('wipe-modal');
let opener = null;
new MutationObserver(() => {
  if (!modal.classList.contains('hidden')) { opener = document.activeElement; $('cancel-wipe-btn').focus(); }
  else opener?.focus?.();
}).observe(modal, { attributes: true, attributeFilter: ['class'] });
modal.addEventListener('click', (e) => { if (e.target === modal) $('cancel-wipe-btn').click(); });
modal.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') $('cancel-wipe-btn').click();
  if (e.key !== 'Tab') return;
  e.preventDefault();
  (document.activeElement === $('cancel-wipe-btn') ? $('confirm-wipe-btn') : $('cancel-wipe-btn')).focus();
});
