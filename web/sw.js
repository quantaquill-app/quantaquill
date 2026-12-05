// Keeps the page itself available offline. Model files are cached separately by the AI runtime.
const C = 'shell-v6';
self.addEventListener('install', (e) => { e.waitUntil(caches.open(C).then((c) => c.addAll(['/', '/index.html', 'style.css', 'app.js', 'worker.js']))); self.skipWaiting(); });
self.addEventListener('activate', (e) => { e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k.startsWith('shell-') && k !== C).map((k) => caches.delete(k))))); self.clients.claim(); });
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  if (e.request.mode === 'navigate') { e.respondWith(fetch(e.request).catch(() => caches.match('/index.html'))); return; }
  // The app's own code and styles: network first, so a new release shows up on the next load. Cache only when offline.
  if (/\/(app|worker)\.js$|\/style\.css$/.test(u.pathname)) {
    e.respondWith(caches.open(C).then((c) => fetch(e.request).then((r) => { if (r.ok) c.put(u.pathname, r.clone()); return r; }).catch(() => c.match(u.pathname))));
    return;
  }
  e.respondWith(caches.open(C).then(async (c) => {
    const hit = await c.match(e.request, { ignoreSearch: true });
    const net = fetch(e.request).then((r) => { if (r.ok) c.put(e.request, r.clone()); return r; }).catch(() => hit);
    return hit || net;
  }));
});
