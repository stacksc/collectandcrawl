// Offline shell for the hub: pages load from the network when online and fall back to the last copy. API calls are never cached.
var V = "cc-shell-v3", SHELL = ["/", "/collection.html", "/hub-theme.css", "/hub-theme.js", "/fonts/fraunces-latin-wght-normal.woff2", "/fonts/source-sans-3-latin-wght-normal.woff2", "/favicon.svg", "/icon-192.png"];
self.addEventListener("install", function (e) { e.waitUntil(caches.open(V).then(function (c) { return c.addAll(SHELL); }).then(function () { return self.skipWaiting(); })); });
self.addEventListener("activate", function (e) { e.waitUntil(caches.keys().then(function (ks) { return Promise.all(ks.filter(function (k) { return k !== V; }).map(function (k) { return caches.delete(k); })); }).then(function () { return self.clients.claim(); })); });
self.addEventListener("fetch", function (e) {
  var r = e.request, u = new URL(r.url);
  if (r.method !== "GET" || u.origin !== location.origin || u.pathname.indexOf("/api/") === 0 || u.pathname.indexOf("/auth/") === 0) return;
  e.respondWith(fetch(r).then(function (res) { if (res.ok) { var copy = res.clone(); caches.open(V).then(function (c) { c.put(r, copy); }); } return res; }).catch(function () { return caches.match(r).then(function (m) { return m || caches.match("/collection.html"); }); }));
});
