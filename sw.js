// Close the Deal Service Worker v2
// Enables instant repeat loads, full offline shell (including 3D scene),
// clean bypass for API/auth/APK traffic, and automatic cache updates.
const CACHE = 'ctd-shell-v2';
const PRECACHE = [
  '/',
  '/offline.html',
  '/manifest.webmanifest',
  '/scene3d.js',
  '/icon-192.png',
  '/icon-512.png',
  '/icon-maskable-512.png',
  '/apple-touch-icon.png'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) =>
      Promise.allSettled(PRECACHE.map((url) => cache.add(url)))
    )
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  // Only handle same-origin requests; let Turnstile, webhooks, and Google Sheets go straight through.
  if (url.origin !== location.origin) return;

  // Never cache API calls, admin funnel CSVs, assetlinks, or APK downloads.
  if (
    url.pathname.startsWith('/api/') ||
    url.pathname.startsWith('/.well-known/') ||
    url.pathname.endsWith('.apk')
  ) {
    return;
  }

  // HTML navigations: network-first so players always get the latest version, offline fallback if disconnected.
  if (req.mode === 'navigate' || (req.headers.get('accept') || '').includes('text/html')) {
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (res.ok) {
            const copy = res.clone();
            caches.open(CACHE).then((c) => c.put('/', copy));
          }
          return res;
        })
        .catch(() => caches.match('/').then((m) => m || caches.match('/offline.html')))
    );
    return;
  }

  // Static assets (JS, icons, manifest, images): stale-while-revalidate for snappy launches + fresh updates.
  event.respondWith(
    caches.match(req).then((cached) => {
      const fetchPromise = fetch(req)
        .then((res) => {
          if (res.ok) {
            const copy = res.clone();
            caches.open(CACHE).then((c) => c.put(req, copy));
          }
          return res;
        })
        .catch(() => cached);
      return cached || fetchPromise;
    })
  );
});
