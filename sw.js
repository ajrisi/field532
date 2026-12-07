// Field532 Service Worker - enables offline-capable installable PWA

const CACHE_NAME = 'field532-v1.1.0';
const ALPINE_CDN = 'https://cdn.jsdelivr.net/npm/alpinejs@3.14.8/dist/cdn.min.js';
const APP_SHELL = [
  './',
  './index.html',
  './README.md',
  './manifest.webmanifest',
  './css/studio.css',
  './js/constants.js',
  './js/logger.js',
  './js/pn532.js',
  './js/transports.js',
  './js/ndef.js',
  './js/des3.js',
  './js/crypto_extra.js',
  './js/mifare_tools.js',
  './js/desfire.js',
  './js/iso7816.js',
  './js/security_cards.js',
  './js/ciuhacks.js',
  './js/selftest.js',
  './js/labs.js',
  './js/labs_strange.js',
  './js/labs_radio.js',
  './js/tags.js',
  './js/emulator.js',
  './js/memdocs.js',
  './js/markdown.js',
  './js/ndefdocs.js',
  './js/app.js',
  './icons/icon.svg',
  './icons/icon-192.png',
  './icons/icon-512.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => Promise.all([
        cache.addAll(APP_SHELL),
        cache.add(new Request(ALPINE_CDN, { mode: 'cors' })).catch(() => {}),
      ]))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  // Never cache local Python serial bridge API calls or SSE streams
  if (url.pathname.startsWith('/bridge/') || event.request.method !== 'GET') {
    return;
  }
  event.respondWith(
    caches.match(event.request).then((cached) => {
      const networkFetch = fetch(event.request)
        .then((resp) => {
          if (resp && resp.ok && (url.origin === self.location.origin || url.hostname.includes('jsdelivr'))) {
            const copy = resp.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy));
          }
          return resp;
        })
        .catch(() => cached);
      return cached || networkFetch;
    }),
  );
});
