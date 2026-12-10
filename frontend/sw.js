/* Minimal service worker: makes the site installable (needed for Android "Share to" target). No caching of scan data. */
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", () => {});
