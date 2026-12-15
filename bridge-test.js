'use strict';
// Transport feasibility probe only. This is NOT a production authentication protocol.
const $=id=>document.getElementById(id);
let pending=null;
$('launchMode').textContent='Режим запуска: '+(matchMedia('(display-mode: standalone)').matches?'отдельное окно PWA':'браузер');
function endpoint(raw){const u=new URL(raw.trim());if(u.origin!=='https://script.google.com'||u.username||u.password||u.search||u.hash||!/^\/macros\/s\/[A-Za-z0-9_-]{20,250}\/exec$/.test(u.pathname))throw Error('Нужен адрес отдельного TEST Apps Script, заканчивающийся /exec.');return u;}
function googleOrigin(origin){return origin==='https://script.google.com'||origin==='https://script.googleusercontent.com'||/^https:\/\/[a-z0-9-]+-script\.googleusercontent\.com$/.test(origin);}
function samePopup(source,popup){try{return Boolean(source&&popup&&(source===popup||source.top===popup));}catch{return false;}}
function finish(text){const p=pending;pending=null;if(p){clearTimeout(p.timer);try{p.popup?.close()}catch{}}$('start').disabled=false;$('cancel').hidden=true;$('status').textContent=text;}
function start(){if(pending)return;let u;try{u=endpoint($('endpoint').value)}catch{$('status').textContent='Неверный TEST URL. Нужен /exec без параметров.';return;}
 if(!globalThis.crypto?.getRandomValues){$('status').textContent='Защищённый генератор недоступен.';return;}
 const nonce=Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,'0')).join('');u.searchParams.set('probe',nonce);
 let popup;try{popup=window.open(u.href,'_blank','popup')}catch{}if(!popup){$('status').textContent='FAIL: браузер не открыл окно TEST-входа.';return;}
 pending={nonce,popup,timer:setTimeout(()=>finish('FAIL: ответ TEST не получен. Связь между окнами не подтверждена.'),180000)};$('endpoint').value='';$('start').disabled=true;$('cancel').hidden=false;$('status').textContent='Подтверди TEST в открывшемся окне Google.';
}
function receive(e){const p=pending;if(!p||!googleOrigin(e.origin)||!samePopup(e.source,p.popup))return;const d=e.data;if(!d||typeof d!=='object'||d.type!=='MC09_BRIDGE_PROBE_V1'||d.nonce!==p.nonce||d.result!=='SYNTHETIC_OWNER_TEST'||Object.keys(d).sort().join(',')!=='nonce,result,type')return;finish('PASS: получен синтетический ответ из TEST-окна. Это не подтверждает безопасный LIVE-доступ.');}
$('start').addEventListener('click',start);$('cancel').addEventListener('click',()=>finish('TEST отменён.'));window.addEventListener('message',receive);window.addEventListener('pagehide',()=>{if(pending)finish('TEST прерван.');});
