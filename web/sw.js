'use strict';
// Keeps the frame of the panel on this device, so that opening it does not wait for a server far away.
// The frame holds no data: everything on it comes from the panel, after the usual check of the sign-in.
const NAME = 'panel';
const renew = async () => {
  const r = await fetch('/', { cache: 'no-cache' });
  if (r.ok && !r.redirected && (r.headers.get('content-type') || '').startsWith('text/html')) await (await caches.open(NAME)).put('/', r.clone());
  return r;
};
addEventListener('install', () => skipWaiting());
addEventListener('activate', e => e.waitUntil(clients.claim()));
addEventListener('fetch', e => {
  if (e.request.mode !== 'navigate' || new URL(e.request.url).pathname !== '/') return;
  const fresh = renew();
  e.waitUntil(fresh.catch(() => {}));
  e.respondWith(caches.open(NAME).then(c => c.match('/')).then(kept => kept || fresh));
});
addEventListener('message', e => e.waitUntil(renew().then(() => true, () => false).then(ok => e.ports[0]?.postMessage(ok))));
