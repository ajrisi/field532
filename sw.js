// Field532 Service Worker - enables offline-capable installable PWA

const CACHE_NAME = 'field532-v1.3.9';
const APP_SHELL = [
  './',
  './index.html',
  './README.md',
  './manifest.webmanifest',
  './css/studio.css',
  './js/vendor/alpine.min.js',
  './js/constants.js',
  './js/logger.js',
  './js/pn532.js',
  './js/transports.js',
  './js/ndef.js',
  './js/keypair_lab.js',
  './js/des3.js',
  './js/crypto_extra.js',
  './js/amiibo_crypto.js',
  './js/mifare_tier4.js',
  './js/mifare_tools.js',
  './js/desfire.js',
  './js/ntag22x.js',
  './js/iso7816.js',
  './js/security_cards.js',
  './js/ciuhacks.js',
  './js/thru_drivers.js',
  './js/selftest.js',
  './js/labs.js',
  './js/labs_strange.js',
  './js/labs_radio.js',
  './js/gaming_forensics.js',
  './js/tags.js',
  './js/key_vault.js',
  './js/filament_tags.js',
  './js/forensics.js',
  './js/forensics_lab.js',
  './js/sequencer.js',
  './js/rf_profiler.js',
  './js/p2p_link.js',
  './js/emulator.js',
  './js/reader_honeypot.js',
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
      .then((cache) => cache.addAll(APP_SHELL))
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
  const isLocalDev = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  event.respondWith(
    caches.match(event.request).then((cached) => {
      const networkFetch = fetch(event.request)
        .then((resp) => {
          if (resp && resp.ok && url.origin === self.location.origin) {
            const copy = resp.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy));
          }
          return resp;
        })
        .catch(() => cached || (event.request.mode === 'navigate' ? caches.match('./index.html') : undefined));
      // Always prefer live network on localhost so local edits take effect immediately; cache-first offline-capable on production hosts
      return isLocalDev ? networkFetch : (cached || networkFetch);
    }),
  );
});
