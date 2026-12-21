'use strict';
const VERSION='mc09-shell-rc7-control-calendar-272';
const FILES=['./','./index.html','./style.css','./app.js','./manifest.webmanifest','./icons/icon-192.png','./icons/icon-512.png','./icons/icon-maskable-512.png'];
const ALLOWED=new Set(FILES.map(f=>new URL(f,self.registration.scope).href));
self.addEventListener('install',event=>event.waitUntil(caches.open(VERSION).then(cache=>cache.addAll([...ALLOWED].map(url=>new Request(url,{cache:'reload',credentials:'omit',redirect:'error'}))))));
self.addEventListener('activate',event=>event.waitUntil((async()=>{for(const key of await caches.keys())if(key.startsWith('mc09-shell-')&&key!==VERSION)await caches.delete(key);await self.clients.claim()})()));
// TEST only: activate a waiting update after explicit user action in this scope.
self.addEventListener('message',event=>{if(event.data?.type==='MC09_APPLY_TEST_UPDATE'&&event.source?.url?.startsWith(self.registration.scope))event.waitUntil(self.skipWaiting());});
// Cache is only for the public static shell, never arbitrary requests or authorization headers.
self.addEventListener('fetch',event=>{const r=event.request;if(r.method!=='GET'||!ALLOWED.has(r.url)||r.headers.has('Authorization'))return;event.respondWith((async()=>{const cache=await caches.open(VERSION);const saved=await cache.match(r);return saved||fetch(r)})())});
