const CACHE_NAME = 'token-v2-offline-v33';

const PRECACHE_ASSETS = [
  '/',
  '/index.html',
  '/app/',
  '/app/index.html',
  '/styles/landing.css',
  '/styles/style.css',
  '/scripts/landing.js',
  '/scripts/app.js',
  '/scripts/ui.js',
  '/scripts/vault-client.js',
  '/scripts/passkey.js',
  '/scripts/crypto/keccak.js',
  '/scripts/crypto/argon2id.js',
  '/scripts/crypto/mlkem1024.js',
  '/scripts/crypto/fallback-webcrypto.js',
  '/scripts/crypto/vault.js',
  '/scripts/crypto/worker.js',
  '/static/fonts/geist.woff2',
  '/static/fonts/geist-mono.woff2',
  '/static/icon.svg',
  '/static/icon-full.svg',
  '/static/favicon-16x16.png',
  '/static/favicon-32x32.png',
  '/static/favicon.ico',
  '/static/apple-touch-icon.png',
  '/static/android-chrome-192x192.png',
  '/static/android-chrome-512x512.png',
  '/static/site.webmanifest',
  '/static/mark.svg',
  '/static/maskable-192x192.png',
  '/static/maskable-512x512.png',
  '/static/ico-no-vault.svg',
  '/static/ico-quantum.svg',
  '/static/ico-memory.svg',
  '/static/ico-wipe.svg',
  '/static/ico-offline.svg',
  '/static/ico-recover.svg'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE_ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;

  // Navigation requests (/ or /app or /app/) fallback cleanly to cached index when offline
  if (event.request.mode === 'navigate') {
    event.respondWith(
      fetch(event.request)
        .then((res) => {
          const copy = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy));
          return res;
        })
        .catch(async () => {
          const cached = await caches.match(event.request);
          if (cached) return cached;
          if (url.pathname.startsWith('/app')) {
            return caches.match('/app/index.html');
          }
          return caches.match('/index.html');
        })
    );
    return;
  }

  const isImmutableStatic = url.pathname.startsWith('/fonts/') || url.pathname.startsWith('/static/');
  if (isImmutableStatic) {
    event.respondWith(
      caches.match(event.request).then((cached) => {
        if (cached) return cached;
        return fetch(event.request).then((res) => {
          if (res && res.status === 200 && res.type === 'basic') {
            const copy = res.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy));
          }
          return res;
        });
      })
    );
    return;
  }

  // Network-first for scripts, styles, and pages so mobile browsers always get latest updates
  event.respondWith(
    fetch(event.request)
      .then((res) => {
        if (res && res.status === 200 && res.type === 'basic') {
          const copy = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy));
        }
        return res;
      })
      .catch(() => caches.match(event.request, { ignoreSearch: true }))
  );
});
