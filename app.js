'use strict';
const AUD='https://bezrutini.github.io',HEX=/^[a-f0-9]{64}$/,enc=new TextEncoder();
let session=null, accessToken=null, verificationKey=null, lastStamp='',statusTimer=null;
const $=id=>document.getElementById(id);
function googleOrigin(origin){return origin==='https://script.google.com'||origin==='https://script.googleusercontent.com'||/^https:\/\/[a-z0-9-]+-script\.googleusercontent\.com$/.test(origin)}
function samePopup(source,popup){try{return Boolean(source&&popup&&(source===popup||source.top===popup))}catch{return false}}
function random(){return Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,'0')).join('')}
function endpoint(raw){const u=new URL(raw.trim());if(u.origin!=='https://script.google.com'||u.username||u.password||u.search||u.hash||!/^\/macros\/s\/[A-Za-z0-9_-]{20,250}\/exec$/.test(u.pathname))throw Error('endpoint');return u}
function abortRequests(){const p=session?.pending;if(p){session.pending=null;clearTimeout(p.timer);p.reject?.(Error('CANCELLED'));}}
function disconnect(clearKey=true){const s=session;abortRequests();session=null;accessToken=null;try{s?.popup.close()}catch{}if(clearKey)verificationKey=null;clearTimeout(statusTimer);$('login').disabled=false;$('logout').hidden=true;$('key').value='';}
function endSession(){disconnect();hide('Сеанс закрыт. Данные скрыты.');lastStamp='';$('authStatus').textContent='Подключение закрыто.';}
function stale(reason){clearCover();deadline=0;if(lastStamp)msg.textContent='Последний снимок: '+lastStamp+' · '+reason;else msg.textContent=reason;}
function lost(){disconnect(false);clearTimeout(renew);busy=false;stale('Нет связи. Подключи просмотр повторно.');$('authStatus').textContent='Связь с окном Google прервана.';if(lastStamp)$('logout').hidden=false;syncChrome();}
function start(){if(session)return;let u,key;try{u=endpoint($('endpoint').value);key=$('key').value;if(key&&!HEX.test(key))throw Error('key');if(!key&&!verificationKey&&(!savedConfig||savedConfig.url!==u.href))throw Error('key');if(!navigator.onLine||!crypto.subtle||location.origin!==AUD)throw Error('unavailable');}catch{$('authOptions').open=true;$('authStatus').textContent='Проверь URL /exec, ключ и соединение.';return;}
 const nonce=random();u.searchParams.set('mcbridge','1');u.searchParams.set('nonce',nonce);let popup;try{popup=window.open('about:blank','_blank','popup')}catch{}if(!popup){$('authOptions').open=true;$('authStatus').textContent='Окно Google заблокировано браузером.';return;}
 const s={nonce,popup,seq:1,source:null,origin:null,pending:null,verifying:false};session=s;$('login').disabled=true;$('logout').hidden=false;$('key').value='';$('authStatus').textContent='Подтверди подключение в открывшемся окне Google.';
 s.pending={seq:1,method:'dashboard',timer:setTimeout(()=>{if(session===s)lost()},180000)};
 (async()=>{try{const imported=key?await crypto.subtle.importKey('raw',enc.encode(key),{name:'HMAC',hash:'SHA-256'},false,['verify']):(verificationKey||(savedConfig?.url===u.origin+u.pathname?savedConfig.key:null));if(!validVerifyKey(imported))throw Error('key');key='';if(session===s){verificationKey=imported;popup.location.replace(u.href)}}catch{if(session===s)lost()}})();
}
function rpc(name,args){return new Promise((resolve,reject)=>{const s=session;if(!s?.source||!accessToken||s.pending||!navigator.onLine||!((name==='dashboard'&&args.length===0)||(name==='coverPreview'&&args.length===2&&/^JBR-\d{3,10}$/.test(args[0])&&typeof args[1]==='string'))){reject(Error('UNAVAILABLE'));return;}
 const seq=++s.seq,p={seq,method:name,resolve,reject,timer:setTimeout(()=>{if(session===s&&s.pending===p){s.pending=null;reject(Error('TIMEOUT'));}},18000)};s.pending=p;
 try{s.source.postMessage({type:'MC09_RO_REQUEST/1',nonce:s.nonce,seq,method:name,args},s.origin)}catch{clearTimeout(p.timer);s.pending=null;reject(Error('SEND'));}
 });}
async function receive(e){const s=session;if(!s||!googleOrigin(e.origin)||!samePopup(e.source,s.popup)||(s.source&&(e.source!==s.source||e.origin!==s.origin)))return;const d=e.data;
 if(d?.type==='MC09_RO_CLOSED/1'&&d.nonce===s.nonce){if(s.source)endSession();else lost();return;}
 const p=s.pending;if(!p||s.verifying||!verificationKey||!d||d.type!=='MC09_RO_SIGNED/1'||typeof d.payload!=='string'||d.payload.length>1000000||typeof d.mac!=='string'||!HEX.test(d.mac))return;
 let a;try{a=JSON.parse(d.payload)}catch{return}if(!Array.isArray(a)||a.length!==7||a[0]!=='MC09_RO_BRIDGE/1'||a[1]!==AUD||a[2]!==s.nonce||a[3]!==p.seq||a[4]!==p.method||!Number.isSafeInteger(a[5])||Math.abs(Date.now()-a[5])>60000||!a[6]||typeof a[6]!=='object')return;
 s.verifying=true;try{const ok=await crypto.subtle.verify('HMAC',verificationKey,Uint8Array.from(d.mac.match(/../g),x=>parseInt(x,16)),enc.encode(d.payload));if(session!==s||s.pending!==p)return;if(!ok||Math.abs(Date.now()-a[5])>60000){endSession();$('authStatus').textContent='Подпись не подтверждена. Проверь ключ.';return;}
 clearTimeout(p.timer);s.pending=null;const value=a[6],age=Math.max(0,Date.now()-a[5]);if(Number.isInteger(value.ttl))value.ttl-=age;
 if(p.seq===1){s.source=e.source;s.origin=e.origin;accessToken=true;$('authStatus').textContent='Подключено · только просмотр';const accepted=applySnapshot(value);if(accepted){$('authOptions').open=false;if($('remember').checked)rememberConnection(s);syncChrome();window.scrollTo(0,0);}scheduleRefresh();}else p.resolve(value);
 }catch{if(session===s)endSession()}finally{s.verifying=false;}}
window.addEventListener('message',receive);
function initAuth(){ $('login').disabled=false;$('login').onclick=start;$('generate').onclick=()=>{if(session)return;$('key').value=random();verificationKey=null;$('authStatus').textContent='Скопируй этот ключ в свойство MC09_BRIDGE_RO_KEY в GAS. Не отправляй в чат.';};$('copyKey').onclick=async()=>{try{if(HEX.test($('key').value)){await navigator.clipboard.writeText($('key').value);$('authStatus').textContent='Ключ скопирован.';}}catch{$('authStatus').textContent='Скопируй ключ вручную.'}}; }
const view=document.querySelector('#view'),msg=document.querySelector('#msg');let epoch=0,timer,renew,requestTimer,busy=false,selected=0,deadline=0,lastPayload=null;
const labels=['Главная','Календарь','Контент','Аналитика','Финансы','Система'];
function hide(reason='Данные скрыты'){clearCover();abortRequests();epoch++;clearTimeout(timer);clearTimeout(renew);clearTimeout(requestTimer);busy=false;deadline=0;lastPayload=null;view.replaceChildren();resetNav();msg.textContent=reason;syncChrome()}
function add(parent,type,text,cls=''){const e=document.createElement(type);e.textContent=text;e.className=cls;parent.append(e);return e}
function statusLabel(s){return s==='UNKNOWN'?'Нет подтверждённых данных':s}
function platformLabel(p){return typeof p.manualAt==='string'?'Опубликовано вручную · '+p.manualAt+' МСК':p.queuePublished===true?'Опубликовано по очереди · отправка не подтверждена':statusLabel(p.status)}
function contentGroup(p){return p.status==='Готово'?'plan':(p.status==='Опубликовано'||p.status==='Отменено'||p.queuePublished===true)?'archive':'other'}
function displayText(c){
 if(!c.text||!c.title)return c.text;
 const lines=c.text.split(/\r?\n/);
 if(lines.length>1&&lines[0].trim()===c.title.trim())return lines.slice(1).join('\n').trimStart();
 return c.text;
}
let coverActive=null,coverSerial=0,coverBusy=false;
function clearCover(){
 coverSerial++;
 if(coverActive){clearTimeout(coverActive.timer);coverActive.img?.removeAttribute('src');coverActive.img?.remove();coverActive.button.disabled=false;coverActive.note.textContent='';coverActive=null;}
}
function requestCover(item,box,button,note,id,stamp){
 if(coverBusy||!item.open||item.hidden||!item.isConnected||selected!==2||document.hidden||!navigator.onLine||Date.now()>=deadline)return;
 clearCover();const serial=++coverSerial,wall=Date.now(),mono=performance.now();
 const elapsed=()=>Math.max(Date.now()-wall,performance.now()-mono);
 coverBusy=true;button.disabled=true;note.textContent='Загрузка обложки…';const active={button,note,img:null,timer:null,item};coverActive=active;
 const valid=()=>serial===coverSerial&&coverActive===active&&item.isConnected&&item.open&&!item.hidden&&selected===2&&!document.hidden&&navigator.onLine&&Date.now()<deadline;
 let completed=false;
 const finish=(r)=>{if(completed)return;completed=true;clearTimeout(timeout);coverBusy=false;if(!valid())return;
  button.disabled=false;
  if(!r||r.state!=='OK'||r.scope!=='JBR/main'||r.id!==id||r.stamp!==stamp||!Number.isInteger(r.ttl)||r.ttl>30000||r.ttl<=elapsed()||typeof r.b64!=='string'||r.b64.length>48000||!r.b64.startsWith('/9j/')||!/^[A-Za-z0-9+/]+={0,2}$/.test(r.b64)){
   note.textContent='Обложка недоступна или ещё не подготовлена';return;
  }
  const left=Math.min(r.ttl-elapsed(),deadline-Date.now());if(left<=0){clearCover();return;}
  const img=add(box,'img','','cover-preview');img.alt='Согласованная обложка '+id;active.img=img;
  img.onerror=()=>{if(valid()){img.removeAttribute('src');img.remove();active.img=null;note.textContent='Обложка не загрузилась';}};
  img.src='data:image/jpeg;base64,'+r.b64;note.textContent='Согласованная обложка · миниатюра';
  active.timer=setTimeout(()=>{if(coverActive===active)clearCover();},left);
 };
 const timeout=setTimeout(()=>finish(null),12000);
 try{rpc('coverPreview',[id,stamp]).then(finish,()=>finish(null))}catch{finish(null)}
}
function draw(x){clearCover();
 const opened=new Set(Array.from(view.querySelectorAll('details[open]')).map(e=>e.querySelector('summary')?.textContent));const y=window.scrollY;
 const filters=Object.fromEntries(['content-search','content-group','content-platform','content-status'].map(id=>[id,view.querySelector('#'+id)?.value||'']));
 const focusId=document.activeElement?.id,oldFocus=view.querySelector('#content-search');
 const selection=focusId==='content-search'&&oldFocus?[oldFocus.selectionStart,oldFocus.selectionEnd]:null;
 const f=document.createDocumentFragment(),buttons=Array.from(document.querySelectorAll('#tabs button')),panels=[];
 labels.forEach((label,i)=>{const p=add(f,'section','','panel');p.id='panel-'+i;add(p,'h1',label);panels.push(p);});
 function select(i){if(i!==2)clearCover();selected=i;panels.forEach((p,j)=>{p.hidden=j!==i;buttons[j].setAttribute('aria-current',j===i?'page':'false');});}
 buttons.forEach((b,i)=>b.onclick=()=>{select(i);syncChrome();window.scrollTo(0,0);});select(selected);
 const a=add(panels[0],'article',''),pair=add(a,'div','','pair');
 x.metrics.forEach((v,i)=>{let c=add(pair,'div','');add(c,'h2',i?'Telegram':'MAX');add(c,'strong',v.value??'—');add(c,'small',v.at||'Нет замера');if(v.stale)add(c,'small','Устарело','warn')});
 const b=add(panels[0],'article','');add(b,'h2','По очередям · '+x.days+' дн. / '+x.days*2+' мат.');add(b,'small','Резерв не подтверждён. Доступность обложек и выключатели не проверены.');
 const list=add(panels[1],'article','');add(list,'h2','Расписание · '+x.items.length);add(list,'small','Статусы на момент снимка. Выход в каналах отдельно не проверялся.');
 for(const item of x.items){const row=add(list,'div','','row');add(row,'b',item.id);const grid=add(row,'div','','pair');item.platforms.forEach((v,i)=>{let c=add(grid,'div','');add(c,'small',(i?'Telegram':'MAX')+' · '+v.plan);add(c,'div',statusLabel(v.status),['UNKNOWN','Ошибка','Просрочено'].includes(v.status)?'warn':'')})}
 const system=add(panels[5],'article','');add(system,'h2','Состояние источников');add(system,'p','Снимок от '+x.stamp);add(system,'p','Режим: только просмотр. Отправка отключена в этом интерфейсе.');add(system,'small','Резерв не подтверждён: обложки и выключатели не проверены. Состояние планировщика отдельно не подтверждено.');
 drawDetails(panels,x.details,x.metrics,filters,x.stamp);
 f.querySelectorAll('details').forEach(e=>{e.open=opened.has(e.querySelector('summary')?.textContent)});view.replaceChildren(f);
 if(['content-search','content-group','content-platform','content-status'].includes(focusId)){
  const target=view.querySelector('#'+focusId);if(target){target.focus({preventScroll:true});if(selection&&selection.every(v=>Number.isInteger(v)))target.setSelectionRange(...selection);}
 }
 window.scrollTo(0,y);msg.textContent='Снимок от '+x.stamp;
}
function drawDetails(panels,d,metrics,filters,stamp){
 const block=add(panels[2],'article','');add(block,'h2','Карточки публикаций и архив');
 if(!d){for(const i of [2,3,4])add(panels[i],'p','Расширенные данные недоступны');return}
 const control=add(block,'div','','content-filters');
 function field(id,label,opts){
  const wrap=add(control,'div',''),lab=add(wrap,'label',label);lab.htmlFor=id;
  const e=add(wrap,opts?'select':'input','');e.id=id;
  if(opts){for(const [v,t] of opts){const o=add(e,'option',t);o.value=v;}}
  else{e.type='search';e.placeholder='ID или название';e.autocomplete='off';}
  if(filters[id]!==undefined&&(!opts||opts.some(o=>o[0]===filters[id])))e.value=filters[id];
  return e;
 }
 const search=field('content-search','Поиск'),group=field('content-group','Раздел',[['','Все'],['plan','Запланированные'],['archive','Архив'],['other','Остальные']]);
 const platform=field('content-platform','Площадка',[['','Все'],['0','MAX'],['1','Telegram']]);
 const status=field('content-status','Статус',[['','Все'],['Готово','Готово'],['Опубликовано','Опубликовано — подтверждение API'],['manual','Опубликовано вручную'],['claim','По очереди — не подтверждено'],['Просрочено','Просрочено'],['Ошибка','Ошибка'],['Отменено','Отменено'],['Черновик','Черновик'],['UNKNOWN','Нет подтверждённых данных']]);
 const count=add(block,'small','');count.setAttribute('role','status');
 const sections={};
 for(const [key,title] of [['plan','Запланированные'],['archive','Архив'],['other','Остальные']]){
  const el=add(block,'section','');add(el,'h3',title,'content-group');sections[key]=el;
 }
 const rows=d.cards.map(c=>{
  const item=document.createElement('details');item.className='content-card';
  add(item,'summary',c.id+(c.title?' · '+c.title:''));const body=displayText(c);if(body)add(item,'p',body);
  c.platform.forEach((p,i)=>{add(item,'p',(i?'Telegram':'MAX')+' · '+(p.plan||'План неизвестен')+' · '+platformLabel(p)+(p.sent?' · Отправлено '+p.sent+(p.sent.length===10?' (время неизвестно)':''):''));});
  if(!c.text)add(item,'small','Согласованный текст не подтверждён');const box=add(item,'div','','cover-box'),button=add(box,'button','Показать обложку'),note=add(box,'small','');
  button.type='button';button.onclick=()=>requestCover(item,box,button,note,c.id,stamp);
  item.addEventListener('toggle',()=>{if(!item.open&&coverActive?.item===item)clearCover();});
  return {c,item};
 });
 function filter(){
  const query=search.value.trim().toLocaleLowerCase('ru');let total=0;
  const totals={plan:0,archive:0,other:0};
  for(const {c,item} of rows){
   const matching=c.platform.filter((p,i)=>(platform.value===''||String(i)===platform.value)&&
    (group.value===''||contentGroup(p)===group.value)&&
    (status.value===''||(status.value==='manual'?typeof p.manualAt==='string':status.value==='claim'?p.queuePublished===true&&!p.manualAt:status.value===p.status&&(status.value!=='UNKNOWN'||p.queuePublished!==true))));
   const show=matching.length>0&&(!query||(c.id+' '+(c.title||'')).toLocaleLowerCase('ru').includes(query));
   const key=['plan','archive','other'].find(k=>matching.some(p=>contentGroup(p)===k))||'other';
   if(item.parentNode!==sections[key])sections[key].append(item);
   item.hidden=!show;if(!show&&coverActive?.item===item)clearCover();if(show){total++;totals[key]++;}
  }
  for(const k of Object.keys(sections))sections[k].hidden=totals[k]===0;
  count.textContent=total?'Найдено: '+total+' из '+rows.length:'Нет публикаций по выбранным условиям';
 }
 search.addEventListener('input',filter);[group,platform,status].forEach(e=>e.addEventListener('change',filter));filter();
 const stats=add(panels[3],'article','');add(stats,'h2','История аудитории');
 for(const name of ['MAX','Telegram']){
  const p=add(stats,'details','');add(p,'summary',name);const list=d.history.filter(h=>h.platform===name);
  if(!list.length)add(p,'p','Нет подтверждённых замеров');
  list.forEach(h=>add(p,'p',h.at+' · '+(h.value??'Нет данных')));
  const latest=metrics[name==='MAX'?0:1];
  if(Number.isFinite(latest.value)&&!latest.stale&&latest.at){const date=latest.at.slice(0,10),[day,month,year]=date.split('.').map(Number);
   for(const n of [1,7,30]){const past=new Date(Date.UTC(year,month-1,day-n)).toISOString().slice(0,10).split('-').reverse().join('.');
    const prev=list.find(h=>h.at.slice(0,10)===past);
    add(p,'small',n+' дн.: '+(prev&&Number.isFinite(prev.value)?String(latest.value-prev.value):'Нет данных'));}
  }else add(p,'small','Динамика недоступна — нет свежего достоверного замера');
 }
 const views=add(stats,'details','');add(views,'summary','Просмотры MAX');add(views,'small','Показаны только замеры с доказанной хронологией. Отсутствие записи — нет данных, не ноль.');if(!d.views.length)add(views,'small','Нет достоверных замеров');d.views.forEach(v=>add(views,'p',v.id+' · '+v.value+' · '+v.at));
 const fin=add(panels[4],'article','');add(fin,'h2','Финансы');
 const rub=n=>!Number.isFinite(n)?'Нет данных':(n/100).toLocaleString('ru-RU',{minimumFractionDigits:2,maximumFractionDigits:2})+' ₽';
 if(!Array.isArray(d.operations))add(fin,'p','Операции: нет данных');
 else d.operations.forEach(o=>add(fin,'p',o.date+' · '+o.type+' · '+rub(o.kop)));
 add(fin,'h2','Реклама');
 if(!d.ads)add(fin,'p','Достоверные расчёты кампаний недоступны');
 else{const a=d.ads;add(fin,'p',a.id+' · '+a.target+' · '+rub(a.costKop));add(fin,'small','Историческая кампания · '+a.actual+' · Не атрибуция подписок');
 for(const [i,p] of a.platforms.entries()){add(fin,'b',i?'Telegram':'MAX');p.forEach(c=>add(fin,'p',c.hours+' ч · '+({PENDING:'Ожидается',MISSING:'Нет замера',NO_BASE:'Нет базы сравнения',EXACT:'Точный замер',LATE:'Поздний замер'}[c.state]||'Нет данных')+' · прирост '+(c.delta??'Нет данных')+(c.at?' · '+c.at:'')+(Number.isFinite(c.rubPerNet)?' · '+c.rubPerNet.toLocaleString('ru-RU')+' ₽ / чистый прирост':'')))} add(fin,'small','Остальные кампании: нет данных.');}
}
function applySnapshot(x){
 if(!x||x.mode!=='VIEW_21'||x.scope!=='JBR/main'||x.send!==false||x.reserve!=='UNKNOWN'||!Number.isInteger(x.ttl)||x.ttl<=0||x.ttl>30000||!Number.isFinite(x.end)||x.end<=Date.now()){stale('Нет свежего подтверждённого снимка');return false;}
 try{const payload=JSON.stringify({...x,ttl:undefined});if(payload!==lastPayload)draw(x);lastPayload=payload;lastStamp=x.stamp;syncChrome();deadline=x.end;msg.textContent='Снимок от '+x.stamp;clearTimeout(timer);timer=setTimeout(()=>stale('Снимок устарел'),Math.max(0,deadline-Date.now()));return true;}catch{hide('Некорректный снимок');return false;}
}
function scheduleRefresh(){clearTimeout(renew);if(accessToken)renew=setTimeout(refresh,60000);}
function refresh(){if(busy||!accessToken||document.hidden||!navigator.onLine)return;if(session?.pending){scheduleRefresh();return;}if(session?.popup.closed){lost();return;}busy=true;const token=++epoch;clearTimeout(renew);rpc('dashboard',[]).then(x=>{if(token===epoch)applySnapshot(x);},()=>{if(token===epoch)stale('Обновление не удалось');}).finally(()=>{if(token===epoch){busy=false;scheduleRefresh();}});}
window.addEventListener('offline',()=>{stale('Нет сети');clearTimeout(renew)});window.addEventListener('pagehide',endSession);window.addEventListener('online',refresh);window.addEventListener('pageshow',()=>{if(accessToken)refresh()});document.addEventListener('visibilitychange',()=>{if(!document.hidden){if(accessToken)refresh()}else clearCover()});
document.querySelector('#load').onclick=()=>{if(accessToken)refresh();else if(!session){$('authOptions').open=true;start();}};

let reg=null, applying=false, checking=false, applyTimer=null, checkText='Регистрация не подтверждена', lastCheck='—';
const install=document.querySelector('#install');let promptEvent=null;addEventListener('beforeinstallprompt',e=>{e.preventDefault();promptEvent=e;install.hidden=false});install.addEventListener('click',async()=>{if(!promptEvent)return;const e=promptEvent;promptEvent=null;install.hidden=true;try{await e.prompt();await e.userChoice}catch{$('installHelp').textContent='Установка не подтверждена. Используй меню браузера.'}});addEventListener('appinstalled',()=>{promptEvent=null;install.hidden=true;updateRunMode()});
function refreshChecks(){
 const network=document.querySelector('#networkMode'),worker=document.querySelector('#workerMode'),state=document.querySelector('#updateState'),last=document.querySelector('#lastCheck'),button=document.querySelector('#checkUpdate');
 if(network)network.textContent='Сеть: '+(navigator.onLine?'доступна по данным браузера':'нет соединения');
 if(worker)worker.textContent='Service worker: '+(navigator.serviceWorker?.controller?'управляет страницей':reg?'зарегистрирован, управление не подтверждено':'не подтверждён');
 if(state)state.textContent=reg?.waiting?'Готово обновление оболочки':checkText;
 if(last)last.textContent='Последняя проверка: '+lastCheck;
 if(button){button.textContent=reg?.waiting?'Применить обновление':'Проверить обновления';button.disabled=applying||checking||!reg||(!navigator.onLine&&!reg?.waiting);}
}
function watchInstall(worker){if(!worker)return;worker.addEventListener('statechange',()=>{if(worker.state==='installed')checkText='Новая оболочка загружена';if(worker.state==='redundant')checkText='Обновление не установлено';refreshChecks();});}
async function updateShell(){
 if(!reg||applying||checking)return;
 if(reg.waiting){applying=true;checkText='Применяем обновление';refreshChecks();try{reg.waiting.postMessage({type:'MC09_APPLY_TEST_UPDATE'});applyTimer=setTimeout(()=>{applying=false;checkText='Подтверждение обновления не получено. Закрой и открой приложение.';refreshChecks();},15000);}catch{applying=false;checkText='Не удалось применить обновление';refreshChecks();}return;}
 if(!navigator.onLine)return;
 checking=true;checkText='Проверяем обновления…';refreshChecks();
 try{await reg.update();checkText=reg.installing?'Оболочка загружается':'Запрос проверки завершён';}catch{checkText='Не удалось проверить обновления';}
 checking=false;lastCheck=new Date().toLocaleTimeString('ru-RU',{timeZone:'Europe/Moscow'})+' МСК';refreshChecks();
}
if('serviceWorker' in navigator){
 navigator.serviceWorker.addEventListener('controllerchange',()=>{endSession();if(applying){applying=false;clearTimeout(applyTimer);location.reload();}else refreshChecks();});
 navigator.serviceWorker.register('./sw.js',{scope:'./',updateViaCache:'none'}).then(r=>{reg=r;checkText='Оболочка зарегистрирована';r.addEventListener('updatefound',()=>{watchInstall(r.installing);refreshChecks();});watchInstall(r.installing);refreshChecks();}).catch(()=>{checkText='Регистрация service worker не удалась';refreshChecks();});
}else{checkText='Service worker не поддерживается';refreshChecks();}



function resetNav(){for(const [i,b] of Array.from(document.querySelectorAll('#tabs button')).entries())b.onclick=()=>{selected=i;for(const [j,t] of Array.from(document.querySelectorAll('#tabs button')).entries())t.setAttribute('aria-current',j===i?'page':'false');syncChrome();window.scrollTo(0,0);};}
function syncChrome(){
 const data=!!lastPayload;
 $('authOptions').hidden=data&&selected!==5&&!!accessToken;
 $('auth').classList.toggle('compact',data&&selected!==5&&!!accessToken);
 $('logout').classList.toggle('secondary',data&&selected!==5&&!!accessToken);
 $('updates').hidden=selected!==5&&data;
 $('emptyView').hidden=data||selected===0||selected===5;
 $('authStatus').hidden=data&&selected!==5&&!!accessToken;
 if(data&&selected!==5&&accessToken)$('login').hidden=true;else $('login').hidden=false;
}
const standaloneQuery=window.matchMedia('(display-mode: standalone)');
function updateRunMode(){
 const standalone=standaloneQuery.matches||navigator.standalone===true;
 $('runMode').textContent=standalone?'Приложение · автономное окно':'Открыто в браузере';
 $('installBox').hidden=standalone;
 $('displayMode').textContent='Режим: '+(standalone?'standalone':'браузер');
}
standaloneQuery.addEventListener?.('change',updateRunMode);
updateRunMode();
// Only a non-extractable, verify-only CryptoKey plus the owner-only URL may be
// retained on this device after explicit opt-in and a successful signed snapshot.
// No snapshots, content, raw secret, auth token or Google credentials are stored.
let savedConfig=null,dbQueue=Promise.resolve(),prefsGeneration=0;
function validVerifyKey(k){return !!k&&k.type==='secret'&&k.extractable===false&&k.algorithm?.name==='HMAC'&&k.algorithm?.hash?.name==='SHA-256'&&k.usages?.length===1&&k.usages[0]==='verify'}
function prefs(mode,value){return new Promise((resolve,reject)=>{
 const req=indexedDB.open('media-control-device-v1',1);
 req.onupgradeneeded=()=>req.result.createObjectStore('connection');
 req.onerror=()=>reject(req.error);req.onblocked=()=>reject(Error('blocked'));
 req.onsuccess=()=>{const db=req.result;let tx;try{
 tx=db.transaction('connection',mode==='read'?'readonly':'readwrite');
 const store=tx.objectStore('connection');const op=mode==='read'?store.get('ro'):mode==='put'?store.put(value,'ro'):store.delete('ro');
 tx.oncomplete=()=>{db.close();resolve(op.result)};tx.onerror=tx.onabort=()=>{db.close();reject(tx.error||Error('transaction'))};
 }catch(e){db.close();reject(e)}};
});}
function queuedPrefs(mode,value){const work=dbQueue.then(()=>prefs(mode,value));dbQueue=work.catch(()=>{});return work;}
async function rememberConnection(s){
 const generation=prefsGeneration;
 try{
 const record={url:endpoint($('endpoint').value).href,key:verificationKey};
 if(!validVerifyKey(record.key)||session!==s||!$('remember').checked)return;
 await queuedPrefs('put',record);
 if(generation!==prefsGeneration)return;
 savedConfig=record;$('forget').hidden=false;
 }catch{$('remember').checked=false;$('authStatus').textContent='Не удалось запомнить подключение. Текущий сеанс работает.';}
}
async function forgetConnection(){
 prefsGeneration++;savedConfig=null;$('remember').checked=false;$('forget').hidden=true;
 endSession();$('endpoint').value='';$('authOptions').open=true;
 try{await queuedPrefs('delete');$('authStatus').textContent='Настройки на устройстве удалены.'}
 catch{$('forget').hidden=false;$('authStatus').textContent='Не удалось удалить настройки. Повтори или очисти данные сайта.'}
}
$('forget').onclick=forgetConnection;
$('remember').onchange=()=>{if(!$('remember').checked){prefsGeneration++;savedConfig=null;$('forget').hidden=true;queuedPrefs('delete').catch(()=>{$('forget').hidden=false;$('authStatus').textContent='Не удалось удалить сохранённые настройки.';});}else if($('remember').checked&&accessToken&&lastPayload)rememberConnection(session);};
async function restoreConnection(){
 const generation=prefsGeneration;
 try{const r=await queuedPrefs('read');if(generation!==prefsGeneration||session)return;
 if(r&&validVerifyKey(r.key)){const u=endpoint(r.url);savedConfig=r;verificationKey=r.key;if(!$('endpoint').value)$('endpoint').value=u.href;$('remember').checked=true;$('forget').hidden=false;$('authStatus').textContent='Подключение запомнено. Подтверди просмотр через Google.';$('authOptions').open=false;}
 else $('authOptions').open=true;
 }catch{$('authOptions').open=true;}
}

resetNav();
document.querySelector('#logout').onclick=endSession;
document.querySelector('#checkUpdate').onclick=updateShell;
function connection(){document.querySelector('#offline').hidden=navigator.onLine;refreshChecks();}addEventListener('online',connection);addEventListener('offline',connection);connection();initAuth();syncChrome();restoreConnection();
