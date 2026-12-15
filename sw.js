'use strict';
const VERSION='mc09-shell-rc1';
const FILES=['./','./index.html','./style.css','./app.js','./manifest.webmanifest','./icons/icon-192.png','./icons/icon-512.png','./icons/icon-maskable-512.png'];
const ALLOWED=new Set(FILES.map(f=>new URL(f,self.registration.scope).href));
self.addEventListener('install',event=>event.waitUntil(caches.open(VERSION).then(cache=>cache.addAll(FILES))));
self.addEventListener('activate',event=>event.waitUntil((async()=>{for(const key of await caches.keys())if(key.startsWith('mc09-shell-')&&key!==VERSION)await caches.delete(key);await self.clients.claim()})()));
// Never intercept or cache API, cross-origin, credential or arbitrary requests.
self.addEventListener('fetch',event=>{const r=event.request;if(r.method!=='GET'||!ALLOWED.has(r.url))return;event.respondWith((async()=>{const cache=await caches.open(VERSION);const saved=await cache.match(r);return saved||fetch(r)})())});
