'use strict';
// Synthetic one-shot TEST. No storage, no fetch, no production authentication or commands.
const $=id=>document.getElementById(id), enc=new TextEncoder();
const HEX=/^[0-9a-f]{64}$/, AUD='https://bezrutini.github.io';
let pending=null, starting=false;
const random=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,'0')).join('');
function endpoint(raw){const u=new URL(raw.trim());if(u.origin!=='https://script.google.com'||u.username||u.password||u.search||u.hash||!/^\/macros\/s\/[A-Za-z0-9_-]{20,250}\/exec$/.test(u.pathname))throw Error('endpoint');return u;}
function googleOrigin(origin){return origin==='https://script.google.com'||origin==='https://script.googleusercontent.com'||/^https:\/\/[a-z0-9-]+-script\.googleusercontent\.com$/.test(origin);}
function samePopup(source,popup){try{return Boolean(source&&popup&&(source===popup||source.top===popup));}catch{return false;}}
function finish(text,result=''){const p=pending;pending=null;starting=false;if(p){clearTimeout(p.timer);try{p.popup?.close()}catch{}}$('key').value='';$('start').disabled=false;$('generate').disabled=false;$('copy').disabled=false;$('cancel').hidden=true;$('status').textContent=text;$('result').textContent=result;}
async function start(){if(pending||starting)return;let u,key;try{u=endpoint($('endpoint').value);key=$('key').value;if(!HEX.test(key))throw Error('key');if(!crypto.subtle)throw Error('crypto');}catch{$('status').textContent='Нужны корректный TEST URL и ключ 64 hex.';return;}
 const nonce=random(), ts=Date.now();u.searchParams.set('snapshot','1');u.searchParams.set('nonce',nonce);u.searchParams.set('ts',String(ts));
 // Open synchronously on user gesture; import key before navigation.
 let popup;try{popup=window.open('about:blank','_blank','popup')}catch{}if(!popup){$('status').textContent='FAIL: окно заблокировано.';return;}
 starting=true;$('start').disabled=true;$('generate').disabled=true;$('copy').disabled=true;$('key').value='';$('result').textContent='';
 const p={nonce,ts,popup,key:null,busy:false,timer:setTimeout(()=>finish('FAIL: истекло время TEST.'),180000)};pending=p;$('cancel').hidden=false;
 try{p.key=await crypto.subtle.importKey('raw',enc.encode(key),{name:'HMAC',hash:'SHA-256'},false,['verify']);key='';if(pending!==p)return;starting=false;popup.location.replace(u.href);$('status').textContent='Подтверди передачу в закрытом TEST-окне.';}catch{if(pending===p)finish('FAIL: не удалось запустить TEST.');}
}
function validPayload(a,p,now){return Array.isArray(a)&&a.length===10&&a[0]==='MC09_SNAPSHOT_TEST_V1'&&a[1]===AUD&&a[2]===p.nonce&&a[3]===p.ts&&Number.isSafeInteger(a[4])&&Number.isSafeInteger(a[5])&&a[5]-a[4]===60000&&a[4]>=p.ts-30000&&a[4]<=now+30000&&now<=a[5]&&a[6]==='TEST-A'&&a[7]==='SYNTHETIC'&&a[8]===7&&a[9]===3;}
async function receive(e){const p=pending;if(!p||!p.key||p.busy||!googleOrigin(e.origin)||!samePopup(e.source,p.popup))return;const d=e.data;
 if(!d||typeof d!=='object'||Object.keys(d).sort().join(',')!=='mac,payload,type'||d.type!=='MC09_SIGNED_TEST_V1'||typeof d.payload!=='string'||d.payload.length>512||typeof d.mac!=='string'||!HEX.test(d.mac))return;
 let a;try{a=JSON.parse(d.payload)}catch{return}if(!validPayload(a,p,Date.now()))return;
 p.busy=true;try{const ok=await crypto.subtle.verify('HMAC',p.key,Uint8Array.from(d.mac.match(/../g),x=>parseInt(x,16)),enc.encode(d.payload));if(pending!==p)return;if(!ok||!validPayload(a,p,Date.now())){finish('FAIL: подпись или срок действия ответа не подтверждены.');return;}finish('PASS: подписанный синтетический снимок проверен. Не LIVE.','Демонстрационная аудитория: MAX '+a[8]+', Telegram '+a[9]+'.');}catch{if(pending===p)finish('FAIL: проверка подписи не выполнена.');}
}
$('generate').addEventListener('click',()=>{if(pending||starting)return;try{$('key').value=random();$('status').textContent='Ключ TEST создан. Скопируй его в свойства тестового скрипта.';}catch{$('status').textContent='Генератор недоступен.';}});
$('copy').addEventListener('click',async()=>{if(!HEX.test($('key').value))return;try{await navigator.clipboard.writeText($('key').value);$('status').textContent='Ключ скопирован. Вставь только в настройки TEST.';}catch{$('status').textContent='Не удалось скопировать ключ.';}});
$('start').addEventListener('click',start);$('cancel').addEventListener('click',()=>finish('TEST отменён.'));window.addEventListener('message',receive);window.addEventListener('pagehide',()=>{if(pending)finish('TEST прерван.');else $('key').value='';});
