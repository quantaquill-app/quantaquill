// Keeps the page itself available offline. Model files are cached separately by the AI runtime.
const C = 'shell-v7';
self.addEventListener('install', (e) => { e.waitUntil(caches.open(C).then((c) => c.addAll(['/', '/index.html', 'style.css', 'app.js', 'worker.js']))); self.skipWaiting(); });
self.addEventListener('activate', (e) => { e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k.startsWith('shell-') && k !== C).map((k) => caches.delete(k))))); self.clients.claim(); });
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  if (e.request.mode === 'navigate') { e.respondWith(fetch(e.request).catch(() => caches.match('/index.html'))); return; }
  // Everything from this site: network first, so a new release (and /build.json) shows up on the next load.
  // The cache is only used when offline. Before 0.24.1, files other than the app code were served from the cache first,
  // so /build.json could show an old version.
  e.respondWith(caches.open(C).then((c) => fetch(e.request).then((r) => { if (r.ok) c.put(e.request, r.clone()); return r; }).catch(() => c.match(e.request, { ignoreSearch: true }))));
});
