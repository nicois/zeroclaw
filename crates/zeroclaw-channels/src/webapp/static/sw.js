// Service worker for the chat PWA.
//
// App shell is cache-first so the UI opens instantly offline; everything
// under /api/ always goes to the network. Push notifications are shown by
// the `push` handler at the bottom of this file.


const CACHE_NAME = "chat-shell-v1";
const SHELL = ["/", "/app.js", "/style.css", "/icon.png", "/manifest.webmanifest"];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.pathname.startsWith("/api/")) return; // network only
  if (event.request.method !== "GET") return;
  if (!SHELL.includes(url.pathname)) return;
  event.respondWith(
    caches.match(url.pathname).then((hit) => hit || fetch(event.request))
  );
});

self.addEventListener("push", (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch {
    // A push without valid JSON still shows a neutral notification.
  }
  event.waitUntil(
    self.registration.showNotification(data.title || "Chat", {
      body: data.body || "",
      tag: data.tag || "webapp",
      renotify: true,
      icon: "/icon.png",
      data: { seq: data.seq },
    })
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(
    self.clients
      .matchAll({ type: "window", includeUncontrolled: true })
      .then((clientList) => {
        for (const client of clientList) {
          if ("focus" in client) return client.focus();
        }
        return self.clients.openWindow("/");
      })
  );
});
