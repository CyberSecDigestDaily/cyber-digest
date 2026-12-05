/* Cyber Digest service worker: network first, cached copy when offline.
   Network-first everywhere means a new deploy is picked up on the next load, never stuck behind the cache. */
const CACHE = 'cd-v4';
const SHELL = ['/', '/assets/app.css?v=20261205', '/assets/app.js?v=20261205', '/assets/theme.js?v=20261205', '/assets/fonts/isans-latin.woff2', '/assets/fonts/iserif-italic-latin.woff2', '/assets/fonts/jbmono-latin.woff2', '/favicon.svg', '/manifest.webmanifest'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return; // live lookups (NVD, EPSS, GitHub) are never cached here
  e.respondWith(
    fetch(req).then(res => {
      if (res.ok && (url.pathname === '/' || url.pathname.startsWith('/assets/') || url.pathname.startsWith('/data/') || url.pathname.endsWith('.svg') || url.pathname.endsWith('.webmanifest'))) {
        const copy = res.clone();
        caches.open(CACHE).then(c => c.put(req, copy));
      }
      return res;
    }).catch(() => caches.match(req).then(hit => hit || (req.mode === 'navigate' ? caches.match('/') : Response.error())))
  );
});
