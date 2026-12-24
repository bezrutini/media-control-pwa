'use strict';
const AUD='https://bezrutini.github.io',HEX=/^[a-f0-9]{64}$/,enc=new TextEncoder(),REQ='MC09_DIRECT_REQ/1',RES='MC09_DIRECT_RES/1';
let mc06LiveSession=null,mc06LiveEntries=[],mc06LiveBlocked=true,mc06LiveLast=0,mc06LiveGeneration=0;
let session=null,accessToken=null,lastStamp='',snapshotEnd=0,linkState='disconnected',lastSent=0,resumeBlocked=false;
const $=id=>document.getElementById(id);
function bytesHex(bytes){return Array.from(bytes,x=>x.toString(16).padStart(2,'0')).join('')}
function random(){return bytesHex(crypto.getRandomValues(new Uint8Array(32)))}
function endpoint(raw){const u=new URL(raw.trim());if(u.origin!=='https://script.google.com'||u.username||u.password||u.search||u.hash||!/^\/macros\/s\/[A-Za-z0-9_-]{20,250}\/exec$/.test(u.pathname))throw Error('endpoint');return u}
function validDirectKey(k){return !!k&&k.type==='secret'&&k.extractable===false&&k.algorithm?.name==='HMAC'&&k.algorithm?.hash?.name==='SHA-256'&&k.usages?.length===2&&k.usages.includes('sign')&&k.usages.includes('verify')}
function abortRequests(){const p=session?.pending;if(p){p.controller.abort();session.pending=null;}}
function disconnect(){mc06CloseLive(false);$('mc06LiveUrl').value='';abortRequests();session=null;accessToken=null;linkState='disconnected';$('key').value='';}
function endSession(reason='Сеанс закрыт. Данные скрыты.'){disconnect();hide(reason);lastStamp='';$('authStatus').textContent=reason;syncChrome();}
function stale(reason){clearCover();deadline=0;linkState='offline';if(snapshotEnd&&Date.now()>=snapshotEnd){lastStamp='';hide('Снимок устарел. Данные скрыты.');scheduleRefresh();}else msg.textContent=lastStamp?'Последний снимок: '+lastStamp+' · '+reason:reason;syncChrome();}
function goSystem(){document.querySelectorAll('#tabs button')[5]?.click();}
function newSession(url,key,jump=false){
 if(!validDirectKey(key)||location.origin!==AUD)throw Error('key');
 disconnect();session={url:endpoint(url).href,key,pending:null,jump};accessToken=true;linkState='connecting';$('authOptions').open=false;
 $('authStatus').textContent='Получаем данные…';msg.textContent='Получаем данные…';syncChrome();refresh();
}
async function start(){
 if(session||loadingKey)return;loadingKey=true;syncChrome();
 try{
  const url=endpoint($('endpoint').value).href,raw=$('key').value;let key;
  if(raw){if(!HEX.test(raw))throw Error('key');key=await crypto.subtle.importKey('raw',enc.encode(raw),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);}
  else if(savedConfig?.url===url)key=savedConfig.key;
  else throw Error('key');
  $('key').value='';resumeBlocked=false;newSession(url,key,true);
 }catch{$('authOptions').open=true;$('authStatus').textContent='Проверь отдельный адрес RC7 и ключ доступа.';msg.textContent='Подключение не настроено';}
 finally{loadingKey=false;syncChrome()}
}
async function rpc(method,args){
 const s=session;
 if(!s||!accessToken||s.pending||!navigator.onLine||!((method==='dashboard'&&args.length===0)||(method==='coverPreview'&&args.length===2&&/^JBR-\d{3,10}$/.test(args[0])&&typeof args[1]==='string'&&args[1].length===19)))throw Error('UNAVAILABLE');
 const p={controller:new AbortController()};s.pending=p;
 const ts=lastSent=Math.max(Date.now(),lastSent+1),nonce=random(),part=[REQ,AUD,nonce,ts,method,args];
 const timer=setTimeout(()=>p.controller.abort(),25000);
 try{
  const mac=bytesHex(new Uint8Array(await crypto.subtle.sign('HMAC',s.key,enc.encode(JSON.stringify(part)))));
  if(session!==s||s.pending!==p)throw Error('CANCELLED');
  const response=await fetch(s.url,{method:'POST',mode:'cors',credentials:'omit',cache:'no-store',redirect:'follow',referrerPolicy:'no-referrer',headers:{'Content-Type':'text/plain;charset=UTF-8'},body:JSON.stringify([...part,mac]),signal:p.controller.signal});
  if(!response.ok||!['https://script.googleusercontent.com','https://script.google.com'].includes(new URL(response.url).origin))throw Error('NETWORK');
  const raw=await response.text();if(raw.length>1050000)throw Error('FORMAT');const d=JSON.parse(raw);
  if(session!==s||s.pending!==p)throw Error('CANCELLED');
  if(d?.state==='DENIED'&&Object.keys(d).length===1)throw Error('DENIED');
  if(d?.type!=='MC09_DIRECT_SIGNED/1'||typeof d.payload!=='string'||d.payload.length>1000000||typeof d.mac!=='string'||!HEX.test(d.mac))throw Error('FORMAT');
  const a=JSON.parse(d.payload);
  if(!Array.isArray(a)||a.length!==7||a[0]!==RES||a[1]!==AUD||a[2]!==nonce||a[3]!==ts||a[4]!==method||!Number.isSafeInteger(a[5])||Math.abs(Date.now()-a[5])>60000||!a[6]||typeof a[6]!=='object')throw Error('FORMAT');
  const valid=await crypto.subtle.verify('HMAC',s.key,Uint8Array.from(d.mac.match(/../g),x=>parseInt(x,16)),enc.encode(d.payload));
  if(session!==s||s.pending!==p)throw Error('CANCELLED');
  if(!valid||Math.abs(Date.now()-a[5])>60000)throw Error('SIGNATURE');
  const value=a[6],age=Math.max(0,Date.now()-a[5]);if(Number.isInteger(value.ttl))value.ttl-=age;
  return value;
 }finally{clearTimeout(timer);if(session===s&&s.pending===p)s.pending=null;}
}
function initAuth(){
 $('login').onclick=start;$('generate').onclick=()=>{if(session||loadingKey)return;$('key').value=random();$('authStatus').textContent='Скопируй этот новый ключ в свойство MC09_DIRECT_KEY. Не отправляй в чат.';};
 $('copyKey').onclick=async()=>{try{if(HEX.test($('key').value)){await navigator.clipboard.writeText($('key').value);$('authStatus').textContent='Ключ скопирован.';}}catch{$('authStatus').textContent='Скопируй ключ вручную.'}};
 $('goSystem').onclick=goSystem;
}
const view=document.querySelector('#view'),msg=document.querySelector('#msg');let epoch=0,timer,renew,requestTimer,busy=false,selected=0,deadline=0,lastPayload=null;
const labels=['Главная','Календарь','Контент','Аналитика','Финансы','Система'];
function hide(reason='Данные скрыты'){clearCover();abortRequests();epoch++;clearTimeout(timer);clearTimeout(renew);clearTimeout(requestTimer);busy=false;deadline=0;snapshotEnd=0;lastPayload=null;view.replaceChildren();resetNav();msg.textContent=reason;syncChrome()}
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
 try{rpc('coverPreview',[id,stamp]).then(finish,e=>{if(session&&['DENIED','SIGNATURE','FORMAT'].includes(e?.message)){resumeBlocked=true;endSession('Доступ закрыт. Данные скрыты.');}finish(null)})}catch{finish(null)}
}
// Presentation only; original projection and direct read-only transport unchanged.
function scheduleEntries(x,cards){
 const result=[];
 for(const item of x.items)for(const [i,p] of item.platforms.entries()){
  const full=cards.get(item.id)?.platform?.[i]?.plan;
  const exact=typeof full==='string'&&full.slice(0,5)+' '+full.slice(11,16)===p.plan;
  const day=exact?full.slice(0,10):p.plan==='—'?'':p.plan.slice(0,5);
  result.push({id:item.id,i,day,time:p.plan==='—'?'':p.plan.slice(-5),status:p.status,full:exact?full:null});
 }
 return result;
}
function statusChip(parent,status,label){
 return add(parent,'span',label||statusLabel(status),'tag '+(status==='Готово'||status==='Опубликовано'?'':status==='Ошибка'||status==='Просрочено'?'critical':status==='UNKNOWN'?'neutral':'warn'));
}
function actionLink(parent,label,fn){const b=add(parent,'button',label,'mc-card-link mc-action-link');b.type='button';b.onclick=fn;return b;}
let calendarFilter='all',calendarPlatform='all';
function needsAttention(e){return ['Ошибка','Просрочено','UNKNOWN'].includes(e.status);}
function issueHint(e){return e.status==='Просрочено'?'Слот прошёл. Сверь канал и очередь; не отправляй повторно без подтверждения.':e.status==='Ошибка'?'Сверь журнал отправки и канал. Причина ошибки в этом снимке недоступна.':'Нет подтверждённого статуса. Сверь канал и очередь; это не доказательство сбоя.';}
function drawHome(panel,x,entries,cards,goCalendar,openCard){
 const a=add(panel,'article','','mc-hero');add(a,'h2','Аудитория');
 const pair=add(a,'div','','pair');
 x.metrics.forEach((v,i)=>{let c=add(pair,'div','');add(c,'h3',i?'Telegram':'MAX');add(c,'strong',v.value??'—','mc-big');add(c,'small',v.at||'Нет замера');if(v.stale)add(c,'small','Замер устарел','mc-stale')});
 const b=add(panel,'article','');add(b,'h2','Публикации по очередям');
 const today=x.stamp.slice(0,10),t=entries.filter(e=>e.day===today||e.day===today.slice(0,5));
 const dayNumber=d=>Date.UTC(Number(d.slice(6)),Number(d.slice(3,5))-1,Number(d.slice(0,2)));
 const todayNumber=dayNumber(today);
 const planned=entries.filter(e=>{
  if(!e.time||!e.day||['Отменено','Опубликовано','Пауза'].includes(e.status))return false;
  if(e.day.length===10)return dayNumber(e.day)>todayNumber;
  if(e.day.length!==5)return false;
  // A short date belongs to the nearest year in this short schedule window.
  const possible=[-1,0,1].map(offset=>dayNumber(e.day+'.'+(Number(today.slice(6))+offset)));
  possible.sort((a,b)=>Math.abs(a-todayNumber)-Math.abs(b-todayNumber));
  return possible[0]>todayNumber;
 });
 const materials=new Set(planned.map(e=>e.id)).size;
 const sends=new Set(planned.map(e=>e.id+'|'+e.i)).size;
 const grid=add(b,'div','','mc-kpis');
 for(const [label,value] of [[mc06LiveSession?'Дней по снимку':'Будущих дней',x.days],['Материалов в плане',materials],['Отправок в плане',sends]]){
  const el=add(grid,'div','');add(el,'strong',value,'mc-kpi');add(el,'small',label);
 }
 const todayByPlatform=i=>{const rows=t.filter(e=>e.i===i&&e.status!=='Пауза');return rows.length?rows.filter(e=>e.status==='Опубликовано').length+' из '+rows.length:'нет записей';};
 add(b,'p','Сегодня опубликовано: MAX — '+todayByPlatform(0)+'; Telegram — '+todayByPlatform(1)+'.');
 add(b,'small','План — по будущим датам отображаемого расписания. Полный резерв не подтверждён.','mc-note');
 const paused=entries.filter(e=>e.status==='Пауза');
 if(paused.length)actionLink(b,'На паузе · '+paused.length,()=>goCalendar('paused'));
 const issues=entries.filter(e=>['Ошибка','Просрочено'].includes(e.status));
 const unknown=entries.filter(e=>e.status==='UNKNOWN');
 const c=add(panel,'article','');add(c,'h2','Требуют внимания');
 const totals=add(c,'div','','mc-attention-totals');
 add(totals,'b','Ошибки и просрочки: '+issues.length,issues.length?'mc-alert-text':'');
 add(totals,'small','Без подтверждения: '+unknown.length);
 if(!issues.length&&!unknown.length)add(c,'p','В отображаемом расписании нет проблемных записей.');
 for(const e of [...issues,...unknown].slice(0,4)){
  const row=add(c,'div','','mc-issue');const title=cards.get(e.id)?.title;
  if(cards.has(e.id))actionLink(row,e.id+' · '+(e.i?'Telegram':'MAX'),()=>openCard(e.id,e.i));
  else add(row,'b',e.id+' · '+(e.i?'Telegram':'MAX'));
  statusChip(row,e.status);if(title)add(row,'small',title);add(row,'small',(e.day||'Без даты')+' '+e.time+' · '+issueHint(e),'mc-issue-hint');
 }
 if(issues.length+unknown.length>4)add(c,'small','Ещё '+(issues.length+unknown.length-4)+' в расписании');
 const btn=add(c,'button',issues.length+unknown.length?'Все проблемные записи':'Открыть календарь','mc-secondary');btn.type='button';btn.onclick=()=>goCalendar(issues.length+unknown.length?'attention':'all');
}
function calendarDateKey(raw,stamp){
 const read=d=>{const m=/^(\d{2})\.(\d{2})\.(\d{4})$/.exec(d);if(!m)return null;
  const dt=new Date(Date.UTC(+m[3],+m[2]-1,+m[1]));
  return dt.getUTCFullYear()===+m[3]&&dt.getUTCMonth()===+m[2]-1&&dt.getUTCDate()===+m[1]?dt.toISOString().slice(0,10):null;};
 if(typeof raw!=='string')return null;
 const exact=read(raw);if(exact)return exact;
 if(!/^\d{2}\.\d{2}$/.test(raw))return null;
 const anchor=read(stamp.slice(0,10));if(!anchor)return null;
 const y=+anchor.slice(0,4);
 return [y-1,y,y+1].map(n=>read(raw+'.'+n)).filter(Boolean).sort((a,b)=>Math.abs(Date.parse(a)-Date.parse(anchor))-Math.abs(Date.parse(b)-Date.parse(anchor)))[0]||null;
}
let calendarDate='',calendarMonth='',calendarMode='grid';
function drawCalendar(panel,x,entries,cards,openCard,live){
 const today=calendarDateKey(x.stamp.slice(0,10),x.stamp);
 const tomorrow=new Date(Date.parse(today)+86400000).toISOString().slice(0,10);
 const dateLabel=k=>k.split('-').reverse().join('.');
 const base=entries;
 const dates=base.map(e=>({...e,dateKey:calendarDateKey(e.day,x.stamp)}));
 const months=[...new Set([today,...dates.map(e=>e.dateKey).filter(Boolean)].map(k=>k.slice(0,7)))].sort();
 if(!calendarDate||calendarDate.slice(0,7)<months[0]||calendarDate.slice(0,7)>months.at(-1))calendarDate=today;
 if(!calendarMonth||calendarMonth<months[0]||calendarMonth>months.at(-1))calendarMonth=calendarDate.slice(0,7);
 const controls=add(panel,'article','','mc-calendar-controls mc-calendar-panel');
 const fields=add(controls,'div','','mc-calendar-fields');
 function filterField(label,options,current,onChange){
  const wrap=add(fields,'label',label);const select=add(wrap,'select','');
  for(const [v,t] of options){let o=add(select,'option',t);o.value=v;}
  select.value=current;select.onchange=()=>{onChange(select.value);render();};return select;
 }
 const filter=filterField('Период и статус',[['all','Все записи'],['today','Сегодня'],['attention','Требуют внимания'],['paused','На паузе']],calendarFilter,v=>{calendarFilter=v;if(v==='today'){calendarDate=today;calendarMonth=today.slice(0,7);}if(v==='attention'||v==='paused')calendarMode='list';});
 const platform=filterField('Площадка',[['all','Все'],['0','MAX'],['1','Telegram']],calendarPlatform,v=>calendarPlatform=v);
 const modes=add(controls,'div','','mc-cal-mode');
 const modeButton=(label,value)=>{const b=add(modes,'button',label);b.type='button';b.onclick=()=>{calendarMode=value;render();};return b;};
 const gridButton=modeButton('Календарь','grid'),listButton=modeButton('Список','list');
 const calendar=add(controls,'div','','mc-cal-calendar');
 const count=add(controls,'small','','mc-cal-count');
 if(mc06LiveSession)add(controls,'small',mc06LiveSession.listOnly?'Рабочие очереди · только просмотр':mc06LiveBlocked?'Управление заблокировано: необходима сверка.':'Управление подключено · доступные записи из рабочих очередей','mc-note');
 else if(session)actionLink(controls,'Настроить управление',()=>{
  goSystem();
  const panel=$('mc06LiveSettings').querySelector('details');
  panel.open=true;panel.querySelector('summary').focus({preventScroll:true});panel.scrollIntoView({block:'start'});
 });count.setAttribute('role','status');
 const list=add(panel,'div','');
 const monthsRu=['Январь','Февраль','Март','Апрель','Май','Июнь','Июль','Август','Сентябрь','Октябрь','Ноябрь','Декабрь'];
 const kinds=[['published','Опубликовано'],['ready','Готово'],['problem','Требует внимания'],['other','Другой статус']];
 const kind=e=>needsAttention(e)?'problem':e.status==='Опубликовано'?'published':e.status==='Готово'?'ready':'other';
 function render(){
  list.replaceChildren();calendar.replaceChildren();filter.value=calendarFilter;platform.value=calendarPlatform;
  if(calendarFilter==='today'){calendarDate=today;calendarMonth=today.slice(0,7);}
  gridButton.setAttribute('aria-pressed',String(calendarMode==='grid'));listButton.setAttribute('aria-pressed',String(calendarMode==='list'));
  const shown=dates.filter(e=>(calendarPlatform==='all'||String(e.i)===calendarPlatform)&&(calendarFilter==='all'||(calendarFilter==='today'&&e.dateKey===today)||(calendarFilter==='paused'&&e.status==='Пауза')||(calendarFilter==='attention'&&needsAttention(e))));
  const days=new Map();
  for(const e of shown){const d=e.dateKey||'';if(!days.has(d))days.set(d,new Map());const group=days.get(d),key=e.id+'|'+e.time;if(!group.has(key))group.set(key,[]);group.get(key).push(e);}
  count.textContent='Материалов: '+new Set(shown.map(e=>e.id)).size+' · Записей площадок: '+shown.length+' из '+dates.length;
  calendar.hidden=calendarMode!=='grid';
  if(calendarMode==='grid'){
   const [y,m]=calendarMonth.split('-').map(Number);
   const shift=n=>new Date(Date.UTC(y,m-1+n,1)).toISOString().slice(0,7);
   const header=add(calendar,'div','','mc-cal-header');
   function move(label,dir,aria){const b=add(header,'button',label,'mc-cal-arrow');b.type='button';b.setAttribute('aria-label',aria);const target=shift(dir);b.disabled=target<months[0]||target>months.at(-1)||calendarFilter==='today';b.onclick=()=>{calendarMonth=target;calendarDate=[...days.keys()].filter(k=>k.startsWith(target)).sort()[0]||target+'-01';render();};}
   move('‹',-1,'Предыдущий месяц');add(header,'b',monthsRu[m-1]+' '+y);move('›',1,'Следующий месяц');
   const g=add(calendar,'div','','mc-cal-grid');
   for(const weekDay of ['Пн','Вт','Ср','Чт','Пт','Сб','Вс'])add(g,'span',weekDay,'mc-cal-weekday');
   const offset=(new Date(Date.UTC(y,m-1,1)).getUTCDay()+6)%7,total=new Date(Date.UTC(y,m,0)).getUTCDate();
   for(let j=0;j<offset;j++){const empty=add(g,'span','','mc-cal-blank');empty.setAttribute('aria-hidden','true');}
   for(let n=1;n<=total;n++){
    const key=calendarMonth+'-'+String(n).padStart(2,'0'),rows=[...(days.get(key)?.values()||[])].flat();
    const unique=new Set(rows.map(e=>e.id)).size, hasIssue=rows.some(needsAttention);
    const b=add(g,'button','','mc-cal-date'+(key===today?' mc-cal-today':'')+(hasIssue?' mc-cal-problem':''));
    b.type='button';b.setAttribute('aria-pressed',String(key===calendarDate));
    b.setAttribute('aria-label',dateLabel(key)+', '+(unique?unique+' материалов, '+rows.length+' записей'+(hasIssue?', требует внимания':''):'нет записей в снимке'));
    add(b,'span',String(n),'mc-cal-number');add(b,'small',unique?String(unique):'—','mc-cal-materials');
    const dots=add(b,'span','','mc-cal-dots');dots.setAttribute('aria-hidden','true');
    for(const [k] of kinds)if(rows.some(e=>kind(e)===k))add(dots,'i','','mc-cal-dot '+k);
    b.onclick=()=>{if(calendarFilter==='today'&&key!==today)calendarFilter='all';calendarDate=key;render();};
   }
   const legend=add(calendar,'div','','mc-cal-legend');
   for(const [k,name] of kinds){const el=add(legend,'span','');add(el,'i','','mc-cal-dot '+k);add(el,'span',name);}
   if(days.has('')){const b=add(calendar,'button','Записи без даты: '+[...days.get('').values()].flat().length+' · показать список','mc-cal-undated');b.type='button';b.onclick=()=>{calendarMode='list';render();};}
  }
  add(list,'small','Расписание по данным очередей · МСК. Пустая дата — нет записей в снимке.','mc-note');
  const ordered=calendarMode==='grid'?[[calendarDate,days.get(calendarDate)||new Map()]]:[...days.entries()].sort(([a],[b])=>(a||'9999').localeCompare(b||'9999'));
  if(!ordered.length)add(list,'article','Нет записей по выбранным условиям.');
  for(const [day,slots] of ordered){
   const block=add(list,'article','','mc-day');
   const label=!day?'Без даты':day===today?'Сегодня · '+dateLabel(day):day===tomorrow?'Завтра · '+dateLabel(day):dateLabel(day);
   add(block,'h2',label);
   const records=[...slots.values()].flat();
   if(!records.length){add(block,'p','Нет записей в снимке по выбранным условиям.');continue;}
   add(block,'small',new Set(records.map(e=>e.id)).size+' материалов · '+records.length+' записей площадок','mc-cal-daycount');
   for(const group of [...slots.values()].sort((a,b)=>(a[0].time||'99:99').localeCompare(b[0].time||'99:99'))){
    const e=group[0],row=add(block,'div','','mc-slot');
    add(row,'b',e.time||'—','mc-time');
    const body=add(row,'div','','mc-slot-body'),card=cards.get(e.id);
    if(card){const link=add(body,'button',card.title||e.id,'mc-card-link');link.type='button';link.onclick=()=>openCard(e.id);add(body,'small',e.id);}
    else add(body,'b',e.id);
    const tags=add(body,'div','','mc-tags');
    for(const p of group){statusChip(tags,p.status,(p.i?'Telegram':'MAX')+' · '+statusLabel(p.status));if(needsAttention(p))add(body,'small',(p.i?'Telegram: ':'MAX: ')+issueHint(p),'mc-issue-hint');const actual=live.get(p.id+'|'+p.i);if(actual&&!mc06LiveBlocked)mc06MountQueueControls(body,actual,mc06LiveTransport,mc06ReloadLive);}
   }
  }
 }
 render();return render;
}
// Audience chart uses confirmed daily measurements only; no synthetic zeroes.
let audiencePeriod='7',audienceDay='';
function audienceSeries(history,stamp,period){
 const end=calendarDateKey(stamp.slice(0,10),stamp),endMs=Date.parse(end),dayMs=86400000;
 const byPlatform={MAX:new Map(),Telegram:new Map()};
 for(const h of history){
  if(!byPlatform[h.platform]||!Number.isFinite(h.value)||h.value<0)continue;
  const key=calendarDateKey(h.at?.slice(0,10),stamp);
  if(!key||key>end)continue;
  const map=byPlatform[h.platform],previous=map.get(key);
  if(!previous||viewDateKey(h.at)>viewDateKey(previous.at))map.set(key,h);
 }
 const earliest=[...byPlatform.MAX.keys(),...byPlatform.Telegram.keys()].sort()[0]||end;
 const start=period==='all'?earliest:new Date(endMs-Number(period)*dayMs).toISOString().slice(0,10);
 const dates=[...new Set([...byPlatform.MAX.keys(),...byPlatform.Telegram.keys()])].filter(k=>k>=start&&k<=end).sort();
 return {start,end,dates,byPlatform};
}
function drawAudiencePlot(canvas,series,active){
 const ctx=canvas.getContext('2d');if(!ctx)return;
 const W=canvas.width,H=canvas.height,L=53,R=20,T=18,B=43;
 const from=Date.parse(series.start),to=Date.parse(series.end),day=86400000;
 const span=Math.max(day,to-from),x=k=>L+(W-L-R)*(Date.parse(k)-from)/span;
 const vals=series.dates.flatMap(k=>['MAX','Telegram'].map(p=>series.byPlatform[p].get(k)?.value).filter(Number.isFinite));
 const maximum=Math.max(1,...vals),step=Math.max(1,Math.ceil(maximum/4)),top=step*4;
 const y=v=>T+(H-T-B)*(1-v/top);
 const palette=getComputedStyle(document.documentElement);
 const themeColor=(key,fallback)=>palette.getPropertyValue(key).trim()||fallback;
 ctx.clearRect(0,0,W,H);ctx.font='20px system-ui, sans-serif';ctx.textBaseline='middle';
 for(let i=0;i<=4;i++){const value=i*step,yy=y(value);ctx.strokeStyle=themeColor('--line','#dce6e9');ctx.lineWidth=1;ctx.beginPath();ctx.moveTo(L,yy);ctx.lineTo(W-R,yy);ctx.stroke();ctx.fillStyle=themeColor('--muted','#586878');ctx.textAlign='right';ctx.fillText(String(value),L-9,yy);}
 const labels=new Set();for(let i=0;i<=3;i++)labels.add(new Date(from+Math.round((to-from)/day*i/3)*day).toISOString().slice(0,10));
 [...labels].forEach((k,i)=>{ctx.fillStyle=themeColor('--muted','#586878');ctx.textAlign=i===0?'left':i===labels.size-1?'right':'center';ctx.fillText(k.slice(5).split('-').reverse().join('.'),x(k),H-17);});
 if(active){ctx.strokeStyle=themeColor('--muted','#8494a2');ctx.lineWidth=1.5;ctx.setLineDash([5,5]);ctx.beginPath();ctx.moveTo(x(active),T);ctx.lineTo(x(active),H-B);ctx.stroke();ctx.setLineDash([]);}
 for(const [name,color] of [['MAX',themeColor('--graph-max','#007b6d')],['Telegram',themeColor('--graph-tg','#376bb1')]]){
  let last=null;ctx.strokeStyle=color;ctx.lineWidth=3.5;ctx.lineJoin='round';ctx.beginPath();
  for(const key of series.dates){const h=series.byPlatform[name].get(key);if(!h){last=null;continue;}const px=x(key),py=y(h.value);if(last&&Date.parse(key)-Date.parse(last)===day)ctx.lineTo(px,py);else ctx.moveTo(px,py);last=key;}
  ctx.stroke();
  for(const key of series.dates){const h=series.byPlatform[name].get(key);if(!h)continue;ctx.fillStyle=color;ctx.beginPath();ctx.arc(x(key),y(h.value),key===active?6:3.5,0,Math.PI*2);ctx.fill();}
 }
}
function drawAudience(parent,history,metrics,stamp){
 const block=add(parent,'article','','mc-analytics-audience');add(block,'h2','Аудитория');
 const modes=add(block,'div','','mc-an-period');
 const buttons=[['7','7 дней'],['30','30 дней'],['all','Всё время']].map(([value,label])=>{const b=add(modes,'button',label);b.type='button';b.onclick=()=>{audiencePeriod=value;audienceDay='';render();};return [value,b];});
 const body=add(block,'div','');
 const fmt=n=>n.toLocaleString('ru-RU');const display=k=>k.split('-').reverse().join('.');
 function render(){
  body.replaceChildren();for(const [v,b] of buttons)b.setAttribute('aria-pressed',String(v===audiencePeriod));
  const series=audienceSeries(history,stamp,audiencePeriod);
  add(body,'small',display(series.start)+' — '+display(series.end)+' · МСК','mc-an-range');
  const kpis=add(body,'div','','mc-an-audience-pair');
  for(const [i,name] of ['MAX','Telegram'].entries()){
   const metric=metrics[i],tile=add(kpis,'div','','mc-an-audience-tile '+(i?'telegram':'max'));
   add(tile,'h3',name);add(tile,'strong',Number.isFinite(metric?.value)?fmt(metric.value):'—','mc-an-number');
   const first=series.byPlatform[name].get(series.start),last=series.byPlatform[name].get(series.end);
   if(first&&last&&series.start!==series.end){const diff=last.value-first.value;add(tile,'b',(diff>0?'+':'')+fmt(diff)+' за период','mc-an-delta '+(diff>0?'positive':diff<0?'negative':'neutral'));}
   else add(tile,'small','Нет замера на обе границы периода');
   add(tile,'small',metric?.at?'Замер: '+metric.at:'Нет замера');
   if(metric?.stale)add(tile,'small','Замер устарел','mc-stale');
  }
  if(!series.dates.length){add(body,'p','Нет подтверждённых замеров за период.');return;}
  if(!series.dates.includes(audienceDay))audienceDay=series.dates.at(-1);
  const legend=add(body,'div','','mc-an-legend');
  for(const [name,cls] of [['MAX','max'],['Telegram','telegram']]){const e=add(legend,'span','');add(e,'i','','mc-an-dot '+cls);add(e,'span',name);}
  const plot=add(body,'canvas','','mc-an-plot');plot.width=640;plot.height=280;plot.setAttribute('role','img');plot.setAttribute('aria-label','Динамика аудитории MAX и Telegram; точные значения доступны в выборе даты ниже.');
  const dates=add(body,'div','','mc-an-date');const lab=add(dates,'label','Замер на дату');lab.htmlFor='audience-date';
  const select=add(dates,'select','');select.id='audience-date';
  for(const k of [...series.dates].reverse()){const opt=add(select,'option',display(k));opt.value=k;}
  select.value=audienceDay;
  const detail=add(body,'div','','mc-an-detail');detail.setAttribute('role','status');
  function point(){detail.replaceChildren();drawAudiencePlot(plot,series,audienceDay);for(const name of ['MAX','Telegram']){const h=series.byPlatform[name].get(audienceDay),cell=add(detail,'div','');add(cell,'b',name+' · '+(h?fmt(h.value):'—'));add(cell,'small',h?'Замер '+h.at.slice(11)+' МСК':'Нет замера');}}
  select.onchange=()=>{audienceDay=select.value;point();};
  plot.onclick=ev=>{const r=plot.getBoundingClientRect();const ratio=Math.max(0,Math.min(1,((ev.clientX-r.left)/r.width*640-53)/(640-53-20)));const target=Date.parse(series.start)+ratio*Math.max(86400000,Date.parse(series.end)-Date.parse(series.start));audienceDay=[...series.dates].sort((a,b)=>Math.abs(Date.parse(a)-target)-Math.abs(Date.parse(b)-target))[0];select.value=audienceDay;point();};
  plot.mcRedraw=point;point();
  add(body,'small','Подписчики по последнему замеру каждого дня. Пропущенные дни не соединяются; прирост — разница фактических замеров на границах периода.','mc-note');
  const table=add(body,'details','');add(table,'summary','Все замеры за период · '+series.dates.length+' дн.');
  for(const k of [...series.dates].reverse()){const row=add(table,'div','','mc-an-history-row');add(row,'b',display(k));for(const name of ['MAX','Telegram']){const h=series.byPlatform[name].get(k);add(row,'span',name+' '+(h?fmt(h.value):'—'));}}
 }
 render();
}
// Read-only views display: the source already admits one confirmed chronological
// MAX measurement per publication. No new source or measurement is introduced.
let viewsOrder='recent',viewsLimit=10;

function viewsMedian(values){
 const sorted=[...values].sort((a,b)=>a-b),mid=Math.floor(sorted.length/2);
 return sorted.length?(sorted.length%2?sorted[mid]:(sorted[mid-1]+sorted[mid])/2):null;
}
let viewsAge=24,viewsDays=7;
function drawViewsHistory(parent,analytics,details,openCard){
 const box=add(parent,'article','','mc-post-views mc-views-history');add(box,'h2','Динамика просмотров · MAX');
 const fmt=n=>n.toLocaleString('ru-RU',{maximumFractionDigits:1});
 const cards=new Map(details.cards.map(c=>[c.id,c]));
 const daily=Array.isArray(analytics?.daily)?analytics.daily.filter(a=>Array.isArray(a)&&a.length===3&&typeof a[0]==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(a[0])&&Number.isSafeInteger(a[1])&&a[1]>=0&&Number.isSafeInteger(a[2])&&a[2]>0):[];
 daily.sort((a,b)=>a[0].localeCompare(b[0]));
 if(!daily.length){add(box,'p','История просмотров пока недоступна. Последние замеры показаны выше.');}
 else{
  const filters=add(box,'div','','mc-view-periods'),chart=add(box,'div','','mc-history-chart');
  const controls=[7,30].map(n=>{const b=add(filters,'button',n+' дней','mc-secondary');b.type='button';b.onclick=()=>{viewsDays=n;renderDays();};return [n,b]});
  function renderDays(){
   for(const [n,b] of controls)b.setAttribute('aria-pressed',String(n===viewsDays));
   chart.replaceChildren();const end=Date.parse(daily.at(-1)[0]),rows=daily.filter(a=>Date.parse(a[0])>=end-(viewsDays-1)*86400000);
   const max=Math.max(1,...rows.map(a=>a[1]));
   rows.forEach(([date,v,count])=>{
    const row=add(chart,'div','','mc-history-view-row'),line=add(row,'div','','mc-history-view-label');
    add(line,'b',date.slice(8,10)+'.'+date.slice(5,7));add(line,'small','Постов: '+count);add(line,'strong',fmt(v));
    const bar=add(row,'meter','','mc-view-bar');bar.min=0;bar.max=max;bar.value=v;bar.setAttribute('aria-label',date+': '+fmt(v)+' просмотров, '+count+' постов');
   });
  }
  renderDays();add(box,'small','Сумма накопленных счётчиков по постам, замеренным в этот день. Это не число просмотров за день; состав постов может меняться. Дни без замеров пропущены.','mc-note');
 }
 const agebox=add(parent,'article','','mc-post-views mc-views-history');add(agebox,'h2','Сравнение постов по возрасту');
 const options=add(agebox,'div','','mc-view-periods'),body=add(agebox,'div','');
 const controls=[24,72,168].map(h=>{const b=add(options,'button',h===168?'7 дней':h+' ч','mc-secondary');b.type='button';b.onclick=()=>{viewsAge=h;renderAge();};return [h,b]});
 function renderAge(){
  for(const [h,b] of controls)b.setAttribute('aria-pressed',String(h===viewsAge));
  body.replaceChildren();const samples=[];
  for(const a of Array.isArray(analytics?.ages)?analytics.ages:[]){
   if(!Array.isArray(a)||!cards.has(a[0])||!Array.isArray(a[1]))continue;
   const card=cards.get(a[0]),sent=card.platform?.[0]?.sent;
   const time=s=>typeof s==='string'&&s.length===19?Date.parse(s.slice(6,10)+'-'+s.slice(3,5)+'-'+s.slice(0,2)+'T'+s.slice(11)+'+03:00'):NaN;
   const p=a[1].find(p=>Array.isArray(p)&&p[0]===viewsAge&&Number.isSafeInteger(p[2])&&p[2]>=0);
   if(!p)continue;const age=(time(p[1])-time(sent))/3600000;
   if(age>=viewsAge&&age<viewsAge+24)samples.push({card,age,value:p[2]});
  }
  const eligible=Number.isSafeInteger(analytics?.eligible)&&analytics.eligible>=0?analytics.eligible:null;
  if(!samples.length){add(body,'p','Нет подтверждённых замеров в этом интервале.');}
  else{
   const total=samples.reduce((s,r)=>s+r.value,0),k=add(body,'div','','mc-kpis mc-view-age-kpis');
   for(const [label,v] of [['Постов',samples.length],['Среднее',total/samples.length],['Медиана',viewsMedian(samples.map(r=>r.value))]]){const c=add(k,'div','');add(c,'strong',fmt(v),'mc-kpi');add(c,'small',label);}
   add(body,'h3','Лучшие посты');const max=Math.max(1,...samples.map(r=>r.value));
   for(const s of samples.sort((a,b)=>b.value-a.value||a.card.id.localeCompare(b.card.id)).slice(0,5)){
    const row=add(body,'div','','mc-view-row'),top=add(row,'div','','mc-view-top'),left=add(top,'div','','mc-view-title');
    const link=add(left,'button',s.card.title||s.card.id,'mc-card-link mc-view-link');link.type='button';link.onclick=()=>openCard(s.card.id,0);
    const mins=Math.round(s.age*60);add(left,'small',s.card.id+' · '+Math.floor(mins/60)+' ч '+mins%60+' мин');
    const right=add(top,'div','','mc-view-number');add(right,'strong',fmt(s.value));add(right,'small','просм.');
    const bar=add(row,'meter','','mc-view-bar');bar.min=0;bar.max=max;bar.value=s.value;bar.setAttribute('aria-label',fmt(s.value)+' просмотров');
   }
  }
  if(eligible!==null)add(body,'small','Постов с точным временем выхода: '+eligible,'mc-note');
 }
 renderAge();add(agebox,'small','Первый достоверный замер в течение 24 часов после выбранного срока. Указан фактический возраст; поздний замер не считается точным. Нет данных ≠ 0.','mc-note');
}

function viewDateKey(s){return typeof s==='string'&&/^\d{2}\.\d{2}\.\d{4}/.test(s)?s.slice(6,10)+s.slice(3,5)+s.slice(0,2)+s.slice(11):'';}
function drawPostViews(parent,d,openCard){
 const box=add(parent,'article','','mc-post-views');add(box,'h2','Просмотры публикаций · MAX');
 const cards=new Map(d.cards.map(c=>[c.id,c]));
 const rows=d.views.map(v=>({id:v.id,value:v.value,at:v.at,card:cards.get(v.id)}));
 if(!rows.length){add(box,'p','Подтверждённых замеров пока нет.');return;}
 const fmt=n=>n.toLocaleString('ru-RU',{maximumFractionDigits:1});
 const total=rows.reduce((s,r)=>s+r.value,0),max=Math.max(...rows.map(r=>r.value)),avg=total/rows.length;
 const totalBox=add(box,'div','','mc-view-total');add(totalBox,'small','Всего просмотров');add(totalBox,'strong',fmt(total));add(totalBox,'small','По всем постам с замерами · не уникальные зрители');
 const kpis=add(box,'div','','mc-kpis mc-view-kpis');
 for(const [label,val] of [['Постов с замером',rows.length],['В среднем на пост',avg],['Медиана',viewsMedian(rows.map(r=>r.value))],['Максимум',max]]){
  const cell=add(kpis,'div','');add(cell,'strong',fmt(val),'mc-kpi');add(cell,'small',label);
 }
 const stamps=new Set(rows.map(r=>r.at)),common=stamps.size===1;
 if(common)add(box,'small','Замер: '+rows[0].at+' МСК','mc-note');
 else add(box,'small','Замеры сделаны в разное время; дата указана у каждого поста.','mc-note');
 const control=add(box,'div','','mc-views-control'),label=add(control,'label','Сортировка');label.htmlFor='views-sort';
 const sort=add(control,'select','');sort.id='views-sort';
 for(const [key,title] of [['recent','Последние публикации'],['top','Больше просмотров'],['top5','Топ-5'],['low','Меньше просмотров']]){const opt=add(sort,'option',title);opt.value=key;}
 sort.value=viewsOrder;
 const list=add(box,'div','','mc-view-list');
 const more=add(box,'button','','mc-secondary mc-views-more');more.type='button';
 const count=add(box,'small','','mc-note');count.setAttribute('role','status');
 function render(){
  const order=(x,y)=>viewDateKey(y.card?.platform?.[0]?.sent).localeCompare(viewDateKey(x.card?.platform?.[0]?.sent))||y.id.localeCompare(x.id,'ru',{numeric:true});
  const sorted=[...rows].sort((x,y)=>(['top','top5'].includes(viewsOrder)?y.value-x.value:viewsOrder==='low'?x.value-y.value:0)||order(x,y));
  list.replaceChildren();
  for(const r of sorted.slice(0,viewsOrder==='top5'?5:viewsLimit)){
   const row=add(list,'div','','mc-view-row'),top=add(row,'div','','mc-view-top'),left=add(top,'div','','mc-view-title');
   const title=r.card?.title||r.id;
   if(r.card){const link=add(left,'button',title,'mc-card-link mc-view-link');link.type='button';link.onclick=()=>openCard(r.id,0);}
   else add(left,'b',title);
   const sent=r.card?.platform?.[0]?.sent;add(left,'small',r.id+(sent?' · '+sent.slice(0,10):''));
   const right=add(top,'div','','mc-view-number');add(right,'strong',fmt(r.value));add(right,'small','просм.');
   const bar=add(row,'meter','','mc-view-bar');bar.min=0;bar.max=Math.max(1,max);bar.value=r.value;bar.setAttribute('aria-label',title+': '+fmt(r.value)+' просмотров');
   if(!common)add(row,'small','Замер: '+r.at+' МСК','mc-view-date');
  }
  more.hidden=viewsOrder==='top5'||viewsLimit>=rows.length;more.textContent='Показать ещё '+Math.min(10,Math.max(0,rows.length-viewsLimit));
  count.textContent='Показано '+Math.min(viewsOrder==='top5'?5:viewsLimit,rows.length)+' из '+rows.length;
 }
 sort.onchange=()=>{viewsOrder=sort.value;viewsLimit=10;render();};more.onclick=()=>{viewsLimit+=10;render();};render();
 add(box,'small','Последний достоверный замер каждого поста. Посты разного возраста: сравнение не показывает скорость набора просмотров. Нет замера ≠ 0.','mc-note');
}
function drawSystem(panel,x,entries,goCalendar){
 const state=add(panel,'article','','mc-sys-hero');add(state,'h2','Подключение');
 const badge=add(state,'b','Получение данных…','mc-sys-state neutral');badge.id='mc-system-state';
 add(state,'small','Последний подтверждённый снимок: '+x.stamp+' МСК');
 const row=add(state,'div','','mc-sys-hero-row');
 const net=add(row,'span','','mc-sys-network');net.id='mc-system-network';
 add(row,'span','Только чтение','mc-sys-network');
 const queue=add(panel,'article','','mc-sys-queue');add(queue,'h2','Очереди публикаций');
 const errors=entries.filter(e=>['Ошибка','Просрочено'].includes(e.status)),unknown=entries.filter(e=>e.status==='UNKNOWN');
 const grid=add(queue,'div','','mc-sys-grid');
 for(const [label,value,cls] of [['Ошибки и просрочки',errors.length,'critical'],['Нет подтверждения',unknown.length,'neutral']]){
  const cell=add(grid,'div','','mc-sys-tile');add(cell,'strong',String(value),value?'mc-sys-num '+cls:'mc-sys-num');add(cell,'small',label);
 }
 for(const [i,name] of ['MAX','Telegram'].entries()){
  const records=entries.filter(e=>e.i===i),bad=records.filter(e=>['Ошибка','Просрочено'].includes(e.status)).length,un=records.filter(e=>e.status==='UNKNOWN').length;
  const r=add(queue,'div','','mc-sys-row');add(r,'b',name);add(r,'span',records.length?bad+' ошибок/просрочек · '+un+' без подтверждения':'Нет записей в снимке');
 }
 if(errors.length+unknown.length===0)add(queue,'small','В отображаемом расписании проблемных записей нет.','mc-note');
 else{const b=add(queue,'button','Открыть проблемные записи','mc-secondary mc-sys-action');b.type='button';b.onclick=()=>goCalendar('attention');}
 add(queue,'small','Состояние только по записям текущего снимка, не проверка фактического выхода в каналах.','mc-note');
 const sources=add(panel,'article','','mc-sys-sources');add(sources,'h2','Источники данных');
 for(const [i,name] of ['MAX','Telegram'].entries()){
  const metric=x.metrics[i],r=add(sources,'div','','mc-sys-source');
  const label=add(r,'div','');add(label,'b','Аудитория · '+name);add(label,'small',metric?.at?metric.at+' МСК':'Нет замера');
  const value=Number.isFinite(metric?.value);
  add(r,'span',!value?'Нет данных':metric.stale?'Устарел':'Есть замер','tag '+(!value?'neutral':metric.stale?'warn':''));
 }
 for(const name of ['Планировщик и резерв публикаций','Выключатели площадок и обложки']){
  const r=add(sources,'div','','mc-sys-source');add(r,'b',name);add(r,'span','Не проверено','tag neutral');
 }
 add(sources,'small',mc06LiveSession&&!mc06LiveBlocked?'Можно изменить план одной площадки. Отправка вручную отключена.':'Доступен просмотр. Отправка вручную отключена.','mc-note');
}
function syncSystemStatus(){
 const badge=$('mc-system-state'),net=$('mc-system-network');if(!badge||!net)return;
 net.textContent=navigator.onLine?'Сеть доступна':'Нет сети';
 let label='Подключение не подтверждено',cls='neutral';
 if(!session){label='Подключение отключено';}
 else if(linkState==='offline'){label='Обновление не удалось';cls='warn';}
 else if(linkState==='connected'&&snapshotEnd>Date.now()){label=busy?'Обновление данных…':'Снимок получен';cls='ok';}
 else if(busy||linkState==='connecting'){label='Получение данных…';}
 badge.textContent=label;badge.className='mc-sys-state '+cls;
}
function draw(x){clearCover();
 const detailKey=e=>e.dataset.controlId|| (e.dataset.contentId?'content:'+e.dataset.contentId:e.querySelector('summary')?.textContent);
 const opened=new Set(Array.from(view.querySelectorAll('details[open]')).map(detailKey));const y=window.scrollY;
 const filters=Object.fromEntries(['content-search','content-group','content-platform','content-status'].map(id=>[id,view.querySelector('#'+id)?.value||'']));
 const focusId=document.activeElement?.id,oldFocus=view.querySelector('#content-search');
 const selection=focusId==='content-search'&&oldFocus?[oldFocus.selectionStart,oldFocus.selectionEnd]:null;
 const f=document.createDocumentFragment(),buttons=Array.from(document.querySelectorAll('#tabs button')),panels=[];
 labels.forEach((label,i)=>{const p=add(f,'section','','panel');p.id='panel-'+i;add(p,'h1',label);panels.push(p);});
 function select(i){if(i!==2)clearCover();selected=i;panels.forEach((p,j)=>{p.hidden=j!==i;buttons[j].setAttribute('aria-current',j===i?'page':'false');});}
 buttons.forEach((b,i)=>b.onclick=()=>{select(i);syncChrome();window.scrollTo(0,0);mc06RenewVisible();});select(selected);
 const live=new Map();
 if(mc06LiveSession&&(!mc06LiveBlocked||mc06LiveSession.listOnly)&&Date.now()<mc06LiveSession.validUntil){
  for(const row of mc06LiveEntries)live.set(row.id+'|'+(row.platform==='MAX'?0:1),row);
  for(const item of x.items) item.platforms.forEach((v,i)=>{if(v.status==='Опубликовано')live.delete(item.id+'|'+i)});
  for(const card of x.details?.cards||[])card.platform.forEach((v,i)=>{if(v.sent||v.manualAt||v.queuePublished||v.status==='Опубликовано')live.delete(card.id+'|'+i)});
  if(x.details)x={...x,details:{...x.details,cards:x.details.cards.map(c=>({...c,platform:c.platform.map((p,i)=>{
   const row=live.get(c.id+'|'+i);return row?{...p,plan:mc06LivePlan(row.plan)+':00',status:row.status,fromQueue:true}:p;
  })}))}};
 }
 const cards=new Map((x.details?.cards||[]).map(c=>[c.id,c]));
 const original=scheduleEntries(x,cards);
 const base=original.filter(e=>!live.has(e.id+'|'+e.i));
 for(const row of live.values()){const f=mc06LivePlan(row.plan);base.push({id:row.id,i:row.platform==='MAX'?0:1,day:f.slice(0,10),time:f.slice(11,16),status:row.status,full:f});}
 const entries=base;
 const openCard=(id,platformIndex)=>{
  const field=view.querySelector('#content-search');if(!field)return;
  select(2);syncChrome();
  for(const name of ['content-group','content-platform','content-status']){const el=view.querySelector('#'+name);if(el)el.value='';}
  const platformField=view.querySelector('#content-platform');if(platformField&&Number.isInteger(platformIndex))platformField.value=String(platformIndex);
  field.value=id;field.dispatchEvent(new Event('input'));
  const detail=Array.from(view.querySelectorAll('.content-card')).find(el=>!el.hidden&&el.dataset.contentId===id);
  if(detail){detail.open=true;detail.scrollIntoView({block:'start'});}
 };
 drawHome(panels[0],x,entries,cards,filter=>{calendarFilter=filter;calendarPlatform='all';calendarMode=['attention','paused'].includes(filter)?'list':'grid';calendarDate=calendarDateKey(x.stamp.slice(0,10),x.stamp);calendarMonth=calendarDate.slice(0,7);renderCalendar();select(1);syncChrome();window.scrollTo(0,0)},openCard);
 const renderCalendar=drawCalendar(panels[1],x,entries,cards,openCard,live);
 drawSystem(panels[5],x,entries,()=>{calendarFilter='attention';calendarPlatform='all';calendarMode='list';renderCalendar();select(1);syncChrome();window.scrollTo(0,0)});
 drawDetails(panels,x.details,x.metrics,filters,x.stamp,openCard,x.viewAnalytics);
 f.querySelectorAll('details').forEach(e=>{e.open=opened.has(detailKey(e))});view.replaceChildren(f);
 if(['content-search','content-group','content-platform','content-status'].includes(focusId)){
  const target=view.querySelector('#'+focusId);if(target){target.focus({preventScroll:true});if(selection&&selection.every(v=>Number.isInteger(v)))target.setSelectionRange(...selection);}
 }
 window.scrollTo(0,y);msg.textContent='Снимок от '+x.stamp;
}
const contentLimits={plan:Infinity,archive:10,other:10};
function contentDate(p,stamp,archive=false){
 const raw=archive?(p.sent||p.manualAt||p.plan):p.plan;
 const day=calendarDateKey(typeof raw==='string'?raw.slice(0,10):'',stamp);
 return day?day+' '+(raw.length>=16?raw.slice(11,16):'00:00'):'';
}
function contentShortStatus(p){
 if(typeof p.manualAt==='string')return ['Вручную',''];
 if(p.queuePublished===true)return ['Без подтверждения','neutral'];
 if(p.status==='UNKNOWN')return ['Нет данных','neutral'];
 return [p.status,p.status==='Готово'?'planned':p.status==='Опубликовано'?'':needsAttention(p)?'critical':'warn'];
}
function drawDetails(panels,d,metrics,filters,stamp,openCard,viewAnalytics){
 const block=add(panels[2],'article','','mc-content');
 if(!d){for(const i of [2,3,4])add(panels[i],'p','Расширенные данные недоступны');return}
 const control=add(block,'div','','content-filters mc-content-filters');
 function field(id,label,opts){
  const wrap=add(control,'div','','mc-content-field'),lab=add(wrap,'label',label);lab.htmlFor=id;
  const e=add(wrap,opts?'select':'input','');e.id=id;
  if(opts){for(const [v,t] of opts){const o=add(e,'option',t);o.value=v;}}
  else{wrap.classList.add('mc-content-search');e.type='search';e.placeholder='ID или название';e.autocomplete='off';}
  if(filters[id]!==undefined&&(!opts||opts.some(o=>o[0]===filters[id])))e.value=filters[id];
  return e;
 }
 const search=field('content-search','Поиск'),group=field('content-group','Раздел',[['','Все'],['plan','Запланированные'],['archive','Архив'],['other','Остальные']]);
 const platform=field('content-platform','Площадка',[['','Все'],['0','MAX'],['1','Telegram']]);
 const status=field('content-status','Статус',[['','Все'],['Готово','Готово'],['Пауза','На паузе'],['Опубликовано','Опубликовано — подтверждение API'],['manual','Опубликовано вручную'],['claim','По очереди — не подтверждено'],['Просрочено','Просрочено'],['Ошибка','Ошибка'],['Отменено','Отменено'],['Черновик','Черновик'],['UNKNOWN','Нет подтверждённых данных']]);
 const reset=add(control,'button','Сбросить фильтры','mc-content-reset');reset.type='button';
 const count=add(block,'small','','mc-content-count');count.setAttribute('role','status');
 const sections={};
 for(const [key,title] of [['plan','Запланированные'],['archive','Архив'],['other','Остальные']]){
  const el=add(block,'section','','mc-content-section');
  const heading=add(el,'h3',title,'content-group'),list=add(el,'div','','mc-content-list');
  const more=add(el,'button','','mc-content-more');more.type='button';more.onclick=()=>{contentLimits[key]+=10;filter();};
  sections[key]={el,heading,list,more,title};
 }
 const rows=d.cards.map(c=>{
  const item=document.createElement('details');item.className='content-card mc-content-card';item.dataset.contentId=c.id;
  const summary=add(item,'summary','','mc-content-summary');
  const head=add(summary,'span','','mc-content-head');
  add(head,'span',c.title||c.id,'mc-content-title');
  add(head,'span',c.id,'mc-content-id');
  const badges=add(head,'span','','mc-content-badges');
  c.platform.forEach((p,i)=>{
   const [label,cls]=contentShortStatus(p);
   const tag=add(badges,'span',(i?'Telegram':'MAX')+' · '+label,'tag '+cls);
   tag.title=platformLabel(p);
  });
  const dateLine=add(head,'span','','mc-content-date');
  const expanded=add(item,'div','','mc-content-expanded');
  const platforms=add(expanded,'div','','mc-content-platforms');
  c.platform.forEach((p,i)=>{
   const card=add(platforms,'div','','mc-content-platform');
   add(card,'b',i?'Telegram':'MAX');
   add(card,'small',platformLabel(p));
   add(card,'small',(p.fromQueue?'План в очереди · ':'План по снимку · ')+(p.plan||'неизвестен'));
   const actual=mc06LiveEntries.find(r=>r.id===c.id&&r.platform===(i?'Telegram':'MAX'));
   if(p.fromQueue&&mc06LiveSession&&actual){if(!mc06LiveBlocked)mc06MountQueueControls(card,actual,mc06LiveTransport,mc06ReloadLive);}
   if(p.sent)add(card,'small','Отправлено: '+p.sent+(p.sent.length===10?' (время неизвестно)':''));
  });
  const box=add(expanded,'div','','cover-box'),button=add(box,'button','Показать обложку','mc-content-cover'),note=add(box,'small','');
  button.type='button';button.onclick=()=>requestCover(item,box,button,note,c.id,stamp);
  const body=displayText(c);if(body){add(expanded,'h3','Текст публикации','mc-content-text-title');add(expanded,'p',body,'mc-content-text');}
  if(!c.text)add(expanded,'small','Согласованный текст не подтверждён');
  item.addEventListener('toggle',()=>{if(!item.open&&coverActive?.item===item)clearCover();});
  return {c,item,dateLine};
 });
 function filter(){
  const query=search.value.trim().toLocaleLowerCase('ru');let total=0;
  const grouped={plan:[],archive:[],other:[]};
  for(const row of rows){
   const {c,item,dateLine}=row;
   const matching=c.platform.filter((p,i)=>(platform.value===''||String(i)===platform.value)&&
    (group.value===''||contentGroup(p)===group.value)&&
    (status.value===''||(status.value==='manual'?typeof p.manualAt==='string':status.value==='claim'?p.queuePublished===true&&!p.manualAt:status.value===p.status&&(status.value!=='UNKNOWN'||p.queuePublished!==true))));
   const show=matching.length>0&&(!query||(c.id+' '+(c.title||'')).toLocaleLowerCase('ru').includes(query));
   const key=['plan','archive','other'].find(k=>matching.some(p=>contentGroup(p)===k))||'other';
   const dates=matching.filter(p=>contentGroup(p)===key).map(p=>contentDate(p,stamp,key==='archive')).filter(Boolean).sort();
   const date=key==='archive'?dates.at(-1):dates[0];
   dateLine.textContent=date?(key==='archive'?'Дата: ':'План: ')+date.slice(0,10).split('-').reverse().join('.')+(date.slice(11)==='00:00'?'':' · '+date.slice(11)+' МСК'):'';
   dateLine.hidden=!date;
   item.hidden=!show;if(!show&&coverActive?.item===item)clearCover();if(show){total++;grouped[key].push({...row,date:date||''});}
  }
  for(const [k,s] of Object.entries(sections)){
   const list=grouped[k];list.sort((a,b)=>a.date&&b.date?(k==='archive'?b.date.localeCompare(a.date):a.date.localeCompare(b.date))||a.c.id.localeCompare(b.c.id):a.date?-1:b.date?1:k==='archive'?b.c.id.localeCompare(a.c.id):a.c.id.localeCompare(b.c.id));
   const limit=query?Infinity:contentLimits[k];
   list.forEach((row,i)=>{const {item}=row;s.list.append(item);item.hidden=i>=limit;if(item.hidden&&coverActive?.item===item)clearCover();});
   s.el.hidden=!list.length;s.heading.textContent=s.title+' · '+list.length;
   s.more.hidden=list.length<=limit;s.more.textContent='Показать ещё '+Math.min(10,Math.max(0,list.length-limit));
  }
  count.textContent=total?'Найдено: '+total+' из '+rows.length:'Нет публикаций по выбранным условиям';
  reset.disabled=!search.value&&!group.value&&!platform.value&&!status.value;
 }
 reset.onclick=()=>{search.value='';group.value='';platform.value='';status.value='';filter();};
 search.addEventListener('input',filter);[group,platform,status].forEach(e=>e.addEventListener('change',filter));filter();
 drawAudience(panels[3],d.history,metrics,stamp);
 drawPostViews(panels[3],d,openCard);
 try{drawViewsHistory(panels[3],viewAnalytics,d,openCard);}catch{add(panels[3],'p','История просмотров временно недоступна.');}
 const fin=add(panels[4],'article','');add(fin,'h2','Финансы');
 const rub=n=>!Number.isFinite(n)?'Нет данных':(n/100).toLocaleString('ru-RU',{minimumFractionDigits:2,maximumFractionDigits:2})+' ₽';
 if(!Array.isArray(d.operations))add(fin,'p','Операции: нет данных');
 else{
  const sum=type=>{const rows=d.operations.filter(o=>o.type===type);return rows.length?rows.reduce((n,o)=>n+o.kop,0):null;};
  const totals=add(fin,'div','','mc-kpis');for(const type of ['Расход','Доход','Пополнение']){const tile=add(totals,'div','');add(tile,'strong',sum(type)===null?'Нет записей':rub(sum(type)),'mc-fin-value');add(tile,'small',type);}
  add(fin,'small','Суммы только по записям витрины. Пополнения не входят в доход.','mc-note');
  const ops=add(fin,'details','');add(ops,'summary','Операции · '+d.operations.length);d.operations.forEach(o=>add(ops,'p',o.date+' · '+o.type+' · '+rub(o.kop)));
 }
 add(fin,'h2','Реклама');
 if(!d.ads)add(fin,'p','Достоверные расчёты кампаний недоступны');
 else{const a=d.ads;add(fin,'p',a.id+' · '+a.target+' · '+rub(a.costKop));add(fin,'small','Историческая кампания · '+a.actual+' · Не атрибуция подписок');
 for(const [i,p] of a.platforms.entries()){add(fin,'b',i?'Telegram':'MAX');p.forEach(c=>add(fin,'p',c.hours+' ч · '+({PENDING:'Ожидается',MISSING:'Нет замера',NO_BASE:'Нет базы сравнения',EXACT:'Точный замер',LATE:'Поздний замер'}[c.state]||'Нет данных')+' · прирост '+(c.delta??'Нет данных')+(c.at?' · '+c.at:'')+(Number.isFinite(c.rubPerNet)?' · '+c.rubPerNet.toLocaleString('ru-RU')+' ₽ / чистый прирост':'')))} add(fin,'small','Остальные кампании: нет данных.');}
}
function applySnapshot(x){
 if(!x||x.mode!=='VIEW_21'||x.scope!=='JBR/main'||x.send!==false||x.reserve!=='UNKNOWN'||!Number.isInteger(x.ttl)||x.ttl<=0||x.ttl>30000||!Number.isFinite(x.end)||x.end<=Date.now()){stale('Нет свежего подтверждённого снимка');return false;}
 try{const payload=JSON.stringify({...x,ttl:undefined});if(payload!==lastPayload)draw(x);lastPayload=payload;lastStamp=x.stamp;deadline=snapshotEnd=Math.min(x.end,Date.now()+300000);linkState='connected';msg.textContent='Снимок от '+x.stamp;$('authStatus').textContent=session?.remembered?'Подключено · сохранено на устройстве':'Подключено · только просмотр';syncChrome();clearTimeout(timer);timer=setTimeout(()=>{if(Date.now()>=snapshotEnd&&snapshotEnd){lastStamp='';hide('Снимок устарел. Данные скрыты.');scheduleRefresh();}},Math.max(0,deadline-Date.now()));return true;}catch{hide('Некорректный снимок');return false;}
}
function scheduleRefresh(){clearTimeout(renew);if(session)renew=setTimeout(refresh,60000);}
function refresh(){
 if(busy||!session||document.hidden)return;
 if(snapshotEnd&&Date.now()>=snapshotEnd){lastStamp='';hide('Снимок устарел. Данные скрыты.');}
 if(!navigator.onLine){stale('Нет сети');return;}
 if(session.pending){scheduleRefresh();return;}
 const s=session,token=++epoch;busy=true;clearTimeout(renew);syncChrome();
 if(!lastPayload)msg.textContent='Получаем данные…';
 rpc('dashboard',[]).then(x=>{if(session!==s||token!==epoch)return;if(applySnapshot(x)){mc06AfterSnapshot(s);if($('remember').checked&&!s.remembered)rememberConnection(s);if(s.jump){s.jump=false;document.querySelectorAll('#tabs button')[0]?.click();}}},e=>{
 if(session!==s||token!==epoch)return;
 if(e?.message==='DENIED'){resumeBlocked=true;endSession('Сервер отклонил запрос (DENIED). Данные скрыты.');return;}
 if(['SIGNATURE','FORMAT'].includes(e?.message)){resumeBlocked=true;endSession('Ответ сервера не подтверждён. Данные скрыты.');return;}
 stale('Не удалось обновить. Повторим автоматически.');
 }).finally(()=>{if(session===s&&token===epoch){busy=false;scheduleRefresh();syncChrome();}});
}
window.addEventListener('offline',()=>{stale('Нет сети');clearTimeout(renew)});
window.addEventListener('pagehide',()=>{endSession('Данные скрыты до возвращения в приложение.');});
function resumeVisible(){if(document.hidden)return;if(session)refresh();else if(savedConfig&&!resumeBlocked)resumeSaved();}
window.addEventListener('online',resumeVisible);window.addEventListener('pageshow',resumeVisible);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)resumeVisible();else clearCover()});
$('load').onclick=()=>{if(session){
  refresh();
  if(mc06LiveSession)mc06ReloadLive(false).catch(()=>{});
  else if(lastPayload&&Date.now()<snapshotEnd)mc06RestoreLive(session,true);
 }else if(savedConfig){resumeBlocked=false;resumeSaved();}else goSystem();};

let reg=null, applying=false, checking=false, applyTimer=null, checkText='Регистрация не подтверждена', lastCheck='—';
const install=document.querySelector('#install');let promptEvent=null;addEventListener('beforeinstallprompt',e=>{e.preventDefault();promptEvent=e;install.hidden=false});install.addEventListener('click',async()=>{if(!promptEvent)return;const e=promptEvent;promptEvent=null;install.hidden=true;try{await e.prompt();await e.userChoice}catch{$('installHelp').textContent='Установка не подтверждена. Используй меню браузера.'}});addEventListener('appinstalled',()=>{promptEvent=null;install.hidden=true;updateRunMode()});
function refreshChecks(){
 const network=document.querySelector('#networkMode'),worker=document.querySelector('#workerMode'),state=document.querySelector('#updateState'),last=document.querySelector('#lastCheck'),button=document.querySelector('#checkUpdate');
 if(network)network.textContent='Сеть: '+(navigator.onLine?'доступна по данным браузера':'нет соединения');
 if(worker)worker.textContent='Service worker: '+(navigator.serviceWorker?.controller?'управляет страницей':reg?'зарегистрирован, управление не подтверждено':'не подтверждён');
 if(state)state.textContent=reg?.waiting?'Готово обновление оболочки':checkText;
 if(last)last.textContent='Последняя проверка: '+lastCheck;
 if(button){button.textContent=reg?.waiting?'Применить обновление':'Проверить обновления';button.disabled=applying||checking||!navigator.serviceWorker||(!navigator.onLine&&!reg?.waiting);}
}
function watchInstall(worker){if(!worker)return;worker.addEventListener('statechange',()=>{if(worker.state==='installed')checkText='Новая оболочка загружена';if(worker.state==='redundant')checkText='Обновление не установлено';refreshChecks();});}
function boundedUpdate(promise){
 let timer;
 return Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('TIMEOUT')),12000)})]).finally(()=>clearTimeout(timer));
}
function registerShell(){return navigator.serviceWorker.register('./sw.js',{scope:'./',updateViaCache:'none'})}
function bindRegistration(r){
 if(!r||r.scope!==new URL('./',location.href).href)throw Error('SCOPE');
 if(reg===r)return;
 reg=r;checkText='Оболочка зарегистрирована';
 r.addEventListener('updatefound',()=>{watchInstall(r.installing);refreshChecks()});watchInstall(r.installing);refreshChecks();
}
async function updateShell(){
 if(applying||checking||!navigator.serviceWorker)return;
 if(!reg){
  checking=true;checkText='Проверяем регистрацию…';refreshChecks();
  try{const found=await boundedUpdate(navigator.serviceWorker.getRegistration('./'));bindRegistration(found?.scope===new URL('./',location.href).href?found:await boundedUpdate(registerShell()))}
  catch{checkText='Не удалось связаться со службой обновлений. Попробуй ещё раз.'}
  finally{checking=false;refreshChecks()}
  if(!reg)return;
 }
 if(reg.waiting){applying=true;checkText='Применяем обновление';refreshChecks();try{reg.waiting.postMessage({type:'MC09_APPLY_TEST_UPDATE'});applyTimer=setTimeout(()=>{applying=false;checkText='Подтверждение обновления не получено. Закрой и открой приложение.';refreshChecks();},15000);}catch{applying=false;checkText='Не удалось применить обновление';refreshChecks();}return;}
 if(!navigator.onLine)return;
 checking=true;checkText='Проверяем обновления…';refreshChecks();
 try{await boundedUpdate(reg.update());checkText=reg.installing?'Оболочка загружается':'Запрос проверки завершён';}catch{reg=null;checkText='Не удалось проверить обновления. Повтори попытку.';}
 checking=false;lastCheck=new Date().toLocaleTimeString('ru-RU',{timeZone:'Europe/Moscow'})+' МСК';refreshChecks();
}
if('serviceWorker' in navigator){
 navigator.serviceWorker.addEventListener('controllerchange',()=>{if(applying){endSession();applying=false;clearTimeout(applyTimer);location.reload();}else{refreshChecks();resumeVisible();}});
 boundedUpdate(registerShell()).then(bindRegistration).catch(()=>{if(!reg){checkText='Регистрацию можно повторить вручную';refreshChecks()}});

}else{checkText='Service worker не поддерживается';refreshChecks();}



function resetNav(){for(const [i,b] of Array.from(document.querySelectorAll('#tabs button')).entries())b.onclick=()=>{selected=i;for(const [j,t] of Array.from(document.querySelectorAll('#tabs button')).entries())t.setAttribute('aria-current',j===i?'page':'false');syncChrome();window.scrollTo(0,0);};}
function syncChrome(){
 $('mc06Test').hidden=selected!==1||!!mc06LiveSession;
 $('mc06LiveSettings').hidden=selected!==5||!session;
 $('auth').hidden=selected!==5;$('updates').hidden=selected!==5;if($('appearance'))$('appearance').hidden=selected!==5;
 $('authOptions').hidden=false;
 $('emptyView').hidden=true;
 $('goSystem').hidden=!!session||selected===5;
 $('login').hidden=!!session;$('login').disabled=loadingKey;
 $('logout').hidden=!session;
 $('endpoint').disabled=!!session||loadingKey;$('key').disabled=!!session||loadingKey;$('generate').disabled=!!session||loadingKey;
 $('load').disabled=busy||loadingKey;
 syncSystemStatus();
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
// Direct access key is distinct from the RC6 verification key.
// Retain only address + non-exportable sign/verify key after opt-in and valid signed read.
let savedConfig=null,dbQueue=Promise.resolve(),prefsGeneration=0,loadingKey=false;
function prefs(mode,value,slot){return new Promise((resolve,reject)=>{
 const req=indexedDB.open('media-control-direct-v1',1);
 req.onupgradeneeded=()=>req.result.createObjectStore('connection');
 req.onerror=()=>reject(req.error);req.onblocked=()=>reject(Error('blocked'));
 req.onsuccess=()=>{const db=req.result;let tx;try{
 tx=db.transaction('connection',mode==='read'?'readonly':'readwrite');
 const store=tx.objectStore('connection');
 if(mode==='delete'&&slot==='ro')store.delete('queues');
 const op=mode==='read'?store.get(slot):mode==='put'?store.put(value,slot):store.delete(slot);
 tx.oncomplete=()=>{db.close();resolve(op.result)};tx.onerror=tx.onabort=()=>{db.close();reject(tx.error||Error('transaction'))};
 }catch(e){db.close();reject(e)}};
});}
function queuedPrefs(mode,value,slot='ro'){const work=dbQueue.then(()=>prefs(mode,value,slot));dbQueue=work.catch(()=>{});return work;}
async function rememberConnection(s){
 const generation=prefsGeneration;
 try{
 const record={url:s.url,key:s.key};
 if(!validDirectKey(record.key)||session!==s||!$('remember').checked)return;
 $('authStatus').textContent='Сохраняем подключение…';
 await queuedPrefs('put',record);
 if(generation!==prefsGeneration)return;
 savedConfig=record;s.remembered=true;$('forget').hidden=false;
 if(session===s)$('authStatus').textContent='Подключено · сохранено на устройстве';
 }catch{$('remember').checked=false;$('authStatus').textContent='Не удалось запомнить подключение. Текущий сеанс работает.';}
}
async function forgetConnection(){
 prefsGeneration++;savedConfig=null;$('remember').checked=false;$('forget').hidden=true;
 endSession();mc06SavedUI(false);$('endpoint').value='';$('authOptions').open=true;
 try{await queuedPrefs('delete');$('authStatus').textContent='Настройки на устройстве удалены.'}
 catch{$('forget').hidden=false;$('authStatus').textContent='Не удалось удалить настройки. Повтори или очисти данные сайта.'}
}
$('forget').onclick=forgetConnection;
$('remember').onchange=()=>{if(!$('remember').checked){mc06SavedUI(false);if(mc06LiveSession)mc06LiveSession.saved=false;prefsGeneration++;savedConfig=null;$('forget').hidden=true;queuedPrefs('delete').catch(()=>{$('forget').hidden=false;$('authStatus').textContent='Не удалось удалить сохранённые настройки.';});if(session)session.remembered=false;}else if($('remember').checked&&session&&lastPayload)rememberConnection(session);};
function resumeSaved(){if(session||!savedConfig||loadingKey||document.hidden||resumeBlocked)return;try{newSession(savedConfig.url,savedConfig.key);if(session)session.remembered=true;}catch{goSystem();}}
async function restoreConnection(){
 const generation=prefsGeneration;loadingKey=true;syncChrome();
 try{const r=await queuedPrefs('read');if(generation!==prefsGeneration||session)return;
 if(r&&validDirectKey(r.key)){const u=endpoint(r.url);savedConfig={...r,url:u.href};$('endpoint').value=u.href;$('remember').checked=true;$('forget').hidden=false;$('authStatus').textContent='Подключение запомнено.';$('authOptions').open=false;}
 else{$('authOptions').open=true;$('authStatus').textContent='Подключение не сохранено на этом устройстве.';}
 }catch{$('authOptions').open=true;$('authStatus').textContent='Не удалось прочитать сохранённое подключение.';}
 finally{loadingKey=false;syncChrome();if(savedConfig)resumeVisible();}
}

resetNav();
document.querySelector('#logout').onclick=()=>forgetConnection();
document.querySelector('#checkUpdate').onclick=updateShell;
function connection(){document.querySelector('#offline').hidden=navigator.onLine;refreshChecks();}addEventListener('online',connection);addEventListener('offline',connection);connection();initAuth();syncChrome();restoreConnection();

// Appearance preference is non-sensitive; no account or snapshot data is stored here.
(function initAppearance(){
 const choice=$('themePreference'),media=window.matchMedia('(prefers-color-scheme: dark)');if(!choice)return;
 let pref='system';try{const saved=localStorage.getItem('mc-ui-appearance');if(['system','light','dark'].includes(saved))pref=saved;}catch{}
 function apply(){
  const mode=pref==='system'?(media.matches?'dark':'light'):pref;
  document.documentElement.dataset.theme=mode;choice.value=pref;
  document.querySelector('meta[name="theme-color"]').content=mode==='dark'?'#111e2c':'#142339';
  document.querySelectorAll('.mc-an-plot').forEach(p=>p.mcRedraw?.());
 }
 choice.onchange=()=>{pref=choice.value;try{localStorage.setItem('mc-ui-appearance',pref)}catch{}apply();};
 media.addEventListener?.('change',()=>{if(pref==='system')apply();});apply();
})();

// Optional motion — isolated from the render, session and update paths.
(function initMotion(){
 const tabs=document.querySelector('#tabs'),pref=window.matchMedia('(prefers-reduced-motion: reduce)');
 const active=new WeakMap();
 function animate(el,dx=0,dy=5,duration=210){
  if(pref.matches||!el?.isConnected||typeof el.animate!=='function')return;
  try{
   active.get(el)?.cancel();
   const effect=el.animate([{opacity:.78,transform:'translate('+dx+'px,'+dy+'px)'},{opacity:1,transform:'translate(0,0)'}],{duration,easing:'cubic-bezier(.2,.7,.25,1)'});
   active.set(el,effect);
  }catch{} // Unsupported motion must never affect data or navigation.
 }
 function panel(previous){
  if(selected===previous||pref.matches)return;
  animate(view.querySelector('.panel:not([hidden])'),selected>previous?9:-9,0,230);
 }
 tabs?.addEventListener('click',e=>{
  if(!e.isTrusted||pref.matches||!e.target.closest?.('button'))return;
  const previous=selected;
  requestAnimationFrame(()=>panel(previous));
 },true);
 view.addEventListener('click',e=>{
  if(!e.isTrusted||pref.matches)return;
  const target=e.target,previous=selected;
  const summary=target.closest?.('.mc-content-card > summary'),card=summary?.parentElement,wasOpen=card?.open;
  const calendar=target.closest?.('.mc-cal-date,.mc-cal-mode button,.mc-cal-arrow');
  const period=target.closest?.('.mc-an-period button');
  const action=target.closest?.('.mc-card-link,.mc-secondary');
  if(!summary&&!calendar&&!period&&!action)return;
  requestAnimationFrame(()=>{
   if(pref.matches)return;
   if(selected!==previous){panel(previous);return;}
   if(card&&!wasOpen&&card.open)animate(card.querySelector('.mc-content-expanded'),0,5,220);
   if(calendar){const day=view.querySelector('#panel-1 .mc-day');animate(day,0,5,180);}
   if(period)animate(view.querySelector('#panel-3 .mc-an-plot'),0,3,200);
  });
 },true);
})();

// Local UI component for RC7 calendar. Supplied transport must be a separate
// authenticated MC-06 command service; NEVER pass the RO rpc function here.
function mc06MountQueueControls(parent, entry, transport, onCommitted){
  if(!transport||transport.mode!=='CONTROL'||!['Готово','Пауза'].includes(entry.status))return;
  const wrap=document.createElement('details');wrap.dataset.controlId=entry.id+'|'+entry.platform+'|'+(parent.closest('.mc-content-card')?'content':'calendar');wrap.className='mc-live-controls';parent.append(wrap);
  const el=(tag,text,root=wrap)=>{const x=document.createElement(tag);x.textContent=text;root.append(x);return x};
  el('summary','Управление · '+entry.platform+'');
  const actions=el('div',''),result=el('div','');result.setAttribute('role','status');
  const date=el('input','',actions);date.type='date';date.setAttribute('aria-label','Дата переноса, МСК');
  const time=el('select','',actions);time.setAttribute('aria-label','Время переноса, МСК');
  for(const s of ['05:30','12:30','19:10']){const o=el('option',s,time);o.value=s;}
  const plan=mc06LivePlan(entry.plan);
  date.value=plan.slice(0,10).split('.').reverse().join('-');time.value=plan.slice(11,16);
  const buttons=[];let busy=false,ticket=null,uncertain=false;
  const btn=(label,fn)=>{const b=el('button',label,actions);b.type='button';b.onclick=fn;buttons.push(b);return b};
  function block(v){busy=v;buttons.forEach(b=>b.disabled=v||uncertain);date.disabled=v||uncertain;time.disabled=v||uncertain;}
  const fmt=ms=>new Intl.DateTimeFormat('ru-RU',{timeZone:'Europe/Moscow',dateStyle:'short',timeStyle:'short'}).format(ms)+' МСК';
  async function preview(action){
    if(busy||uncertain||!wrap.isConnected||!mc06LiveSession)return;ticket=null;result.replaceChildren();
    const target=action==='move'?Date.parse(date.value+'T'+time.value+':00+03:00'):undefined;
    if(action==='move'&&!Number.isSafeInteger(target)){el('p','Выбери дату переноса.',result);return;}
    block(true);
    try{
      const p=await transport.preview({id:entry.id,platform:entry.platform,action,target});
      if(!p||p.id!==entry.id||p.platform!==entry.platform||p.action!==action||typeof p.key!=='string')throw Error('Неверный ответ');
      if(!wrap.isConnected||!mc06LiveSession)return;
      if(p.before.status!==entry.status||p.before.planned_ms!==entry.plan){result.textContent='Запись уже изменилась. Сверь рабочие очереди.';return}
      ticket=p;
      el('p',p.id+' · '+p.platform,result);
      el('p',p.before.status+' · '+fmt(p.before.planned_ms),result);
      el('p','Станет: '+p.after.status+' · '+fmt(p.after.planned_ms),result);
      const confirm=el('button','Подтвердить изменение',result);confirm.type='button';
      const cancel=el('button','Отмена',result);cancel.type='button';cancel.onclick=()=>{ticket=null;result.replaceChildren();};
      confirm.onclick=async()=>{
        if(busy||uncertain||ticket!==p||!wrap.isConnected||!mc06LiveSession||mc06LiveBlocked||mc06LiveSession.controller)return;
        if(Date.now()>=p.expires_ms){ticket=null;result.textContent='Подтверждение устарело. Создай новое.';return;}
        block(true);confirm.disabled=true;cancel.disabled=true;
        try{
          const answer=await transport.confirm({key:p.key,confirm:true});
          if(!['DONE','REPLAY'].includes(answer?.state)||answer.key!==p.key)throw Error('Неподтверждённый результат');
          ticket=null;result.textContent='Изменение принято. Обновляю данные.';
          if(typeof onCommitted==='function')try{await onCommitted()}catch{mc06LiveStatus('Изменение принято. Сверь очередь, обновление не удалось.')} 
        }catch(e){uncertain=true;ticket=null;result.textContent='Результат не подтверждён. Сначала обнови очередь; не повторяй команду.';}
        finally{block(false)}
      };
    }catch(e){result.textContent='Не удалось подготовить изменение: '+String(e?.message||'ошибка')}
    finally{block(false)}
  }
  date.onchange=time.onchange=()=>{ticket=null;result.replaceChildren()};
  btn(entry.status==='Пауза'?'Возобновить':'Пауза',()=>preview(entry.status==='Пауза'?'resume':'pause'));
  btn('Перенести',()=>preview('move'));
}

// Separate signed command channel; credentials never forwarded to RO.
function mc06LivePlan(ms){return new Intl.DateTimeFormat('ru-RU',{timeZone:'Europe/Moscow',day:'2-digit',month:'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit'}).format(ms).replace(',','')}
function mc06LiveStatus(s){$('mc06LiveStatus').textContent=s;$('status').textContent=mc06LiveSession?(mc06LiveSession.listOnly?'Очереди · только просмотр':mc06LiveBlocked?'Управление требует сверки':'Управление очередями подключено'):'Управление отключено · только просмотр'}
function mc06RedrawLive(){if(lastPayload&&Date.now()<snapshotEnd)draw(JSON.parse(lastPayload))}
function mc06CloseLive(redraw=true){
 mc06LiveGeneration++;clearTimeout(mc06LiveSession?.expiry);mc06LiveSession?.controller?.abort();mc06LiveSession=null;mc06LiveEntries=[];mc06LiveBlocked=true;
 $('mc06LiveForm').hidden=false;$('mc06LiveKey').value='';$('mc06LiveConnect').disabled=false;$('mc06LiveClose').hidden=true;$('mc06LiveReload').hidden=true;
 $('mc06Remember').checked=false;mc06LiveStatus('Управление отключено');if(redraw){syncChrome();mc06RedrawLive()}
}
async function mc06LiveRequest(method,arg){
 const s=mc06LiveSession;if(!s||s.controller||(s.listOnly&&method!=='list')||!navigator.onLine||!session||(method!=='list'&&(!(Date.now()<s.validUntil)||Date.now()>=snapshotEnd)))throw Error('UNAVAILABLE');
 const controller=new AbortController();s.controller=controller;
 const ts=mc06LiveLast=Math.max(Date.now(),mc06LiveLast+1),nonce=random(),part=['MC06_LIVE_REQ/1',AUD,nonce,ts,method,arg];
 const timer=setTimeout(()=>controller.abort(),25000);
 try{
  const mac=bytesHex(new Uint8Array(await crypto.subtle.sign('HMAC',s.key,enc.encode(JSON.stringify(part)))));
  if(mc06LiveSession!==s)throw Error('CANCELLED');
  const response=await fetch(s.url,{method:'POST',mode:'cors',credentials:'omit',cache:'no-store',redirect:'follow',referrerPolicy:'no-referrer',headers:{'Content-Type':'text/plain;charset=UTF-8'},body:JSON.stringify([...part,mac]),signal:controller.signal});
  if(!response.ok||!['https://script.googleusercontent.com','https://script.google.com'].includes(new URL(response.url).origin))throw Error('NETWORK');
  const raw=await response.text();if(raw.length>150000)throw Error('FORMAT');const d=JSON.parse(raw);
  if(d?.state==='DENIED')throw Error('DENIED');
  if(d?.type!=='MC06_LIVE_SIGNED/1'||typeof d.payload!=='string'||!HEX.test(d.mac||''))throw Error('FORMAT');
  const a=JSON.parse(d.payload);
  if(!Array.isArray(a)||a.length!==7||a[0]!=='MC06_LIVE_RES/1'||a[1]!==AUD||a[2]!==nonce||a[3]!==ts||a[4]!==method||!Number.isSafeInteger(a[5])||Math.abs(Date.now()-a[5])>60000||!a[6]||typeof a[6]!=='object')throw Error('FORMAT');
  if(!await crypto.subtle.verify('HMAC',s.key,Uint8Array.from(d.mac.match(/../g),x=>parseInt(x,16)),enc.encode(d.payload))||mc06LiveSession!==s||Math.abs(Date.now()-a[5])>60000)throw Error('SIGNATURE');
  return a[6];
 }finally{clearTimeout(timer);if(mc06LiveSession===s)s.controller=null}
}
function mc06LiveList(d){
 if(!(d?.state==='CONTROL'||(d?.state==='LIST_ONLY'&&d.blocked===true))||typeof d.blocked!=='boolean'||!Array.isArray(d.entries)||d.entries.length>2000)throw Error('FORMAT');
 const ids=new Set();
 for(const r of d.entries){
  const k=r.id+'|'+r.platform;
  if(!/^JBR-\d{3,10}$/.test(r.id)||!['MAX','Telegram'].includes(r.platform)||ids.has(k)||!['Готово','Пауза'].includes(r.status)||!Number.isSafeInteger(r.plan)||!Number.isFinite(+new Date(r.plan)))throw Error('FORMAT');
  ids.add(k);
 }return d;
}
function mc06LivePreview(d,arg){
 if(d?.state==='REJECTED')throw Error(({STATUS_RULE:'В таблице пока недоступен этот статус.',TOO_CLOSE:'До выхода меньше 15 минут. Для старой паузы сначала выбери новую дату.',SLOT:'Время занято или недоступно.',UNCHANGED:'Выбери другую дату или время.',FUTURE:'Выбери время минимум на 15 минут вперёд.',SETTINGS:'Проверь выключатель площадки.',IMAGE:'Проверь обложку.',APPROVAL:'Проверь согласование материала.'})[d.reason]||'Обнови очередь и сверь запись.');
 if(!d||!/^[a-f0-9-]{36}$/.test(d.key)||d.id!==arg.id||d.platform!==arg.platform||d.action!==arg.action||!Number.isSafeInteger(d.expires_ms)||d.expires_ms<=Date.now()||d.expires_ms>Date.now()+125000)throw Error('FORMAT');
 if(![d.before,d.after].every(x=>x&&['Готово','Пауза'].includes(x.status)&&Number.isSafeInteger(x.planned_ms)))throw Error('FORMAT');
 if(arg.action==='move'&&(d.after.planned_ms!==arg.target||d.before.status!==d.after.status)||arg.action==='pause'&&(d.before.status!=='Готово'||d.after.status!=='Пауза'||d.before.planned_ms!==d.after.planned_ms)||arg.action==='resume'&&(d.before.status!=='Пауза'||d.after.status!=='Готово'||d.before.planned_ms!==d.after.planned_ms))throw Error('FORMAT');
 return d;
}
const mc06LiveTransport={mode:'CONTROL',preview:async arg=>{if(mc06LiveBlocked)throw Error('BLOCKED');return mc06LivePreview(await mc06LiveRequest('preview',arg),arg)},confirm:async arg=>{
 if(mc06LiveBlocked||!mc06LiveSession||mc06LiveSession.controller)throw Error('BLOCKED');const active=mc06LiveSession;try{const d=await mc06LiveRequest('confirm',arg);if(!['DONE','REPLAY'].includes(d.state)||d.key!==arg.key)throw Error('UNCONFIRMED');return d;}
 catch(e){if(active!==mc06LiveSession)throw e;clearTimeout(active.expiry);active.uncertain=true;mc06LiveBlocked=true;mc06LiveStatus('Результат не подтверждён. Сначала сверить очередь.');throw e}
}};
// Only a verified list can unlock controls. Never persist data, tickets or actions.
function mc06SavedUI(saved){
 $('mc06LiveClose').textContent=saved?'Отключить и забыть управление':'Отключить управление';
 $('mc06ForgetLive').hidden=!saved||!!mc06LiveSession;
}
function mc06Binding(view,url){
 return enc.encode(JSON.stringify(['MC06_DEVICE/1',AUD,view.url,url]));
}
async function mc06ForgetLive(){
 const view=session;
 if(view)view.queueRestoreTried=true;
 if(mc06LiveSession?.saved||!$('mc06ForgetLive').hidden)$('mc06LiveUrl').value='';
 mc06CloseLive();mc06SavedUI(false);
 const generation=mc06LiveGeneration;
 try{
  await queuedPrefs('delete',null,'queues');
  if(generation===mc06LiveGeneration)mc06LiveStatus('Управление отключено. Сохранённый доступ удалён.');
 }catch{
  if(generation===mc06LiveGeneration){mc06SavedUI(true);mc06LiveStatus('Не удалось удалить доступ с устройства. Повтори удаление.')}
 }
}
async function mc06SaveLive(s,view){
 const prefs=prefsGeneration;
 try{
  const binding=await crypto.subtle.sign('HMAC',view.key,mc06Binding(view,s.url));
  if(s!==mc06LiveSession||view!==session||prefs!==prefsGeneration)return;
  await queuedPrefs('put',{url:s.url,key:s.key,binding},'queues');
  if(s!==mc06LiveSession||view!==session||prefs!==prefsGeneration)return;
  s.saved=true;mc06SavedUI(true);
  mc06LiveStatus('Управление сохранено на этом устройстве.');
 }catch{
  if(s===mc06LiveSession)mc06LiveStatus('Не удалось сохранить доступ. Управление работает до закрытия приложения.');
 }
}
function mc06AfterSnapshot(view){
 if(!mc06LiveSession)mc06RestoreLive(view);
 else mc06RenewVisible();
}
async function mc06RestoreLive(view,manual=false){
 if(!view||view!==session||!validDirectKey(view.key)||mc06LiveSession||mc06TestSession||mc06Connecting||
    view.restoring||(!manual&&view.queueRestoreTried)||$('mc06LiveConnect').disabled||document.hidden||!navigator.onLine)return;
 view.queueRestoreTried=true;view.restoring=true;
 const gen=mc06LiveGeneration,prefs=prefsGeneration;
 const current=()=>session===view&&gen===mc06LiveGeneration&&prefs===prefsGeneration&&!mc06LiveSession&&!mc06TestSession&&!mc06Connecting;
 try{
  const r=await queuedPrefs('read',null,'queues');
  if(!current()||!r)return;
  mc06SavedUI(true);
  if(!validDirectKey(r.key)||!await crypto.subtle.verify('HMAC',view.key,r.binding,mc06Binding(view,r.url)))throw Error('BINDING');
  if(!current()||!lastPayload||Date.now()>=snapshotEnd||$('mc06LiveKey').value)return;
  await mc06ConnectLive(r);
 }catch{
  if(current())mc06LiveStatus('Доступ с устройства не восстановлен. Проверь настройки рабочих очередей.');
 }finally{view.restoring=false}
}
function mc06RenewVisible(){
 const s=mc06LiveSession;
 if(!s||s.controller||!s.needsList||s.uncertain||document.hidden||!navigator.onLine||
    ![1,2].includes(selected)||!lastPayload||Date.now()>=snapshotEnd)return;
 mc06ReloadLive(false).catch(()=>{});
}
function mc06ExpireList(s){
 if(s!==mc06LiveSession||s.uncertain)return;
 mc06LiveEntries=[];mc06LiveBlocked=true;s.validUntil=0;
 mc06LiveStatus('Список устарел. Нажми «Обновить» для сверки.');mc06RedrawLive();
 mc06RenewVisible();
}
async function mc06ReloadLive(refreshView=true){
 const s=mc06LiveSession;if(!s||s.controller)return;
 s.needsList=false;
 try{
  const d=mc06LiveList(await mc06LiveRequest('list',{}));if(mc06LiveSession!==s)return;
  s.listOnly=d.state==='LIST_ONLY';s.validUntil=Date.now()+120000;mc06LiveEntries=d.entries;mc06LiveBlocked=d.blocked;
  s.uncertain=false;
  clearTimeout(s.expiry);s.expiry=setTimeout(()=>{s.needsList=!d.blocked;mc06ExpireList(s)},120000);
  mc06LiveStatus(s.listOnly?'Только просмотр · MAX '+d.entries.filter(r=>r.platform==='MAX').length+' · Telegram '+d.entries.filter(r=>r.platform==='Telegram').length:d.blocked?'Требуется сверка журнала':s.saved?'Управление подключено · сохранено на устройстве':'Подключено · текущие данные очередей');
  mc06RedrawLive();if(refreshView)refresh();
 }catch(e){
  if(mc06LiveSession===s){
   clearTimeout(s.expiry);s.validUntil=0;s.needsList=false;mc06LiveEntries=[];mc06LiveBlocked=true;
   mc06LiveStatus('Очередь не подтверждена. Нажми «Обновить» для сверки.');mc06RedrawLive();
  }
  throw e;
 }
}
async function mc06ConnectLive(stored){
 if(mc06LiveSession||!session)return;
 const generation=++mc06LiveGeneration,view=session;
 view.queueRestoreTried=true;
 const remember=!stored&&$('mc06Remember').checked;
 const raw=$('mc06LiveKey').value;$('mc06LiveKey').value='';$('mc06LiveConnect').disabled=true;
 try{
  let url;try{url=endpoint(stored?stored.url:$('mc06LiveUrl').value).href}catch{throw Error('CONFIG')}
  if(url===MC06_TEST_URL||url===view.url||url===savedConfig?.url||(!stored&&!HEX.test(raw))||location.origin!==AUD)throw Error('CONFIG');
  const key=stored?stored.key:await crypto.subtle.importKey('raw',enc.encode(raw),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
  if(!validDirectKey(key))throw Error('CONFIG');
  for(const other of [view.key,savedConfig?.key].filter(validDirectKey)){
   const challenge=enc.encode('MC06 separate key'),sig=await crypto.subtle.sign('HMAC',key,challenge);
   if(await crypto.subtle.verify('HMAC',other,sig,challenge))throw Error('CONFIG')
  }
  if(generation!==mc06LiveGeneration||view!==session)throw Error('CANCELLED');
  mc06CloseTest();$('mc06LiveForm').hidden=true;
  const s=mc06LiveSession={url,key,controller:null,saved:!!stored};
  mc06SavedUI(s.saved);mc06LiveStatus('Получаем рабочие очереди…');syncChrome();
  $('mc06LiveClose').hidden=false;$('mc06LiveReload').hidden=false;
  await mc06ReloadLive(false);
  if(s!==mc06LiveSession||session!==view)return;
  if(!stored){
   if(remember&&!s.listOnly&&!mc06LiveBlocked)await mc06SaveLive(s,view);
   else {
    try{await queuedPrefs('delete',null,'queues')}
    catch{if(s===mc06LiveSession){$('mc06ForgetLive').hidden=false;mc06LiveStatus('Не удалось удалить прежний доступ. Повтори удаление.')}}
   }
  }
 }catch(e){
  if(generation!==mc06LiveGeneration)return;
  mc06CloseLive();
  if(stored)mc06SavedUI(true);
  mc06LiveStatus(e.message==='DENIED'?'Сервер отклонил запрос. Управление выключено или ключ не подходит.':e.message==='CONFIG'?'Проверь адрес отправщика и отдельный ключ управления.':'Связь с очередями не подтверждена. Просмотр остаётся доступен.');
 }
}
$('mc06LiveConnect').onclick=()=>mc06ConnectLive(null);
$('mc06LiveClose').onclick=mc06ForgetLive;
$('mc06ForgetLive').onclick=mc06ForgetLive;
$('mc06LiveReload').onclick=()=>mc06ReloadLive().catch(()=>{});
window.addEventListener('offline',()=>{const s=mc06LiveSession;if(s){clearTimeout(s.expiry);s.validUntil=0;s.needsList=!s.uncertain&&!mc06LiveBlocked;mc06LiveBlocked=true;mc06LiveEntries=[];mc06LiveStatus('Нет сети. Команды отключены.');mc06RedrawLive()}});

let testCalendarDate='',testCalendarMonth='',testCalendarMode='list',testCalendarFilter='all',testCalendarPlatform='all';
function drawMc06TestCalendar(panel,x,entries,cards,openCard,transport){
 const today=calendarDateKey(x.stamp.slice(0,10),x.stamp);
 const tomorrow=new Date(Date.parse(today)+86400000).toISOString().slice(0,10);
 const dateLabel=k=>k.split('-').reverse().join('.');
 const dates=entries.map(e=>({...e,dateKey:calendarDateKey(e.day,x.stamp)}));
 const months=[...new Set([today,...dates.map(e=>e.dateKey).filter(Boolean)].map(k=>k.slice(0,7)))].sort();
 if(!testCalendarDate||testCalendarDate.slice(0,7)<months[0]||testCalendarDate.slice(0,7)>months.at(-1))testCalendarDate=today;
 if(!testCalendarMonth||testCalendarMonth<months[0]||testCalendarMonth>months.at(-1))testCalendarMonth=testCalendarDate.slice(0,7);
 const controls=add(panel,'article','','mc-calendar-controls mc-calendar-panel');
 const fields=add(controls,'div','','mc-calendar-fields');
 function filterField(label,options,current,onChange){
  const wrap=add(fields,'label',label);const select=add(wrap,'select','');
  for(const [v,t] of options){let o=add(select,'option',t);o.value=v;}
  select.value=current;select.onchange=()=>{onChange(select.value);render();};return select;
 }
 const filter=filterField('Период и статус',[['all','Все записи'],['today','Сегодня'],['attention','Требуют внимания']],testCalendarFilter,v=>{testCalendarFilter=v;if(v==='today'){testCalendarDate=today;testCalendarMonth=today.slice(0,7);}if(v==='attention')testCalendarMode='list';});
 const platform=filterField('Площадка',[['all','Все'],['0','MAX'],['1','Telegram']],testCalendarPlatform,v=>testCalendarPlatform=v);
 const modes=add(controls,'div','','mc-cal-mode');
 const modeButton=(label,value)=>{const b=add(modes,'button',label);b.type='button';b.onclick=()=>{testCalendarMode=value;render();};return b;};
 const gridButton=modeButton('Календарь','grid'),listButton=modeButton('Список','list');
 const calendar=add(controls,'div','','mc-cal-calendar');
 const count=add(controls,'small','','mc-cal-count');count.setAttribute('role','status');
 const list=add(panel,'div','');
 const monthsRu=['Январь','Февраль','Март','Апрель','Май','Июнь','Июль','Август','Сентябрь','Октябрь','Ноябрь','Декабрь'];
 const kinds=[['published','Опубликовано'],['ready','Готово'],['problem','Требует внимания'],['other','Другой статус']];
 const kind=e=>needsAttention(e)?'problem':e.status==='Опубликовано'?'published':e.status==='Готово'?'ready':'other';
 function render(){
  list.replaceChildren();calendar.replaceChildren();filter.value=testCalendarFilter;platform.value=testCalendarPlatform;
  if(testCalendarFilter==='today'){testCalendarDate=today;testCalendarMonth=today.slice(0,7);}
  gridButton.setAttribute('aria-pressed',String(testCalendarMode==='grid'));listButton.setAttribute('aria-pressed',String(testCalendarMode==='list'));
  const shown=dates.filter(e=>(testCalendarPlatform==='all'||String(e.i)===testCalendarPlatform)&&(testCalendarFilter==='all'||(testCalendarFilter==='today'&&e.dateKey===today)||(testCalendarFilter==='attention'&&needsAttention(e))));
  const days=new Map();
  for(const e of shown){const d=e.dateKey||'';if(!days.has(d))days.set(d,new Map());const group=days.get(d),key=e.id+'|'+e.time;if(!group.has(key))group.set(key,[]);group.get(key).push(e);}
  count.textContent='Материалов: '+new Set(shown.map(e=>e.id)).size+' · Записей площадок: '+shown.length+' из '+entries.length;
  calendar.hidden=testCalendarMode!=='grid';
  if(testCalendarMode==='grid'){
   const [y,m]=testCalendarMonth.split('-').map(Number);
   const shift=n=>new Date(Date.UTC(y,m-1+n,1)).toISOString().slice(0,7);
   const header=add(calendar,'div','','mc-cal-header');
   function move(label,dir,aria){const b=add(header,'button',label,'mc-cal-arrow');b.type='button';b.setAttribute('aria-label',aria);const target=shift(dir);b.disabled=target<months[0]||target>months.at(-1)||testCalendarFilter==='today';b.onclick=()=>{testCalendarMonth=target;testCalendarDate=[...days.keys()].filter(k=>k.startsWith(target)).sort()[0]||target+'-01';render();};}
   move('‹',-1,'Предыдущий месяц');add(header,'b',monthsRu[m-1]+' '+y);move('›',1,'Следующий месяц');
   const g=add(calendar,'div','','mc-cal-grid');
   for(const weekDay of ['Пн','Вт','Ср','Чт','Пт','Сб','Вс'])add(g,'span',weekDay,'mc-cal-weekday');
   const offset=(new Date(Date.UTC(y,m-1,1)).getUTCDay()+6)%7,total=new Date(Date.UTC(y,m,0)).getUTCDate();
   for(let j=0;j<offset;j++){const empty=add(g,'span','','mc-cal-blank');empty.setAttribute('aria-hidden','true');}
   for(let n=1;n<=total;n++){
    const key=testCalendarMonth+'-'+String(n).padStart(2,'0'),rows=[...(days.get(key)?.values()||[])].flat();
    const unique=new Set(rows.map(e=>e.id)).size, hasIssue=rows.some(needsAttention);
    const b=add(g,'button','','mc-cal-date'+(key===today?' mc-cal-today':'')+(hasIssue?' mc-cal-problem':''));
    b.type='button';b.setAttribute('aria-pressed',String(key===testCalendarDate));
    b.setAttribute('aria-label',dateLabel(key)+', '+(unique?unique+' материалов, '+rows.length+' записей'+(hasIssue?', требует внимания':''):'нет записей в снимке'));
    add(b,'span',String(n),'mc-cal-number');add(b,'small',unique?String(unique):'—','mc-cal-materials');
    const dots=add(b,'span','','mc-cal-dots');dots.setAttribute('aria-hidden','true');
    for(const [k] of kinds)if(rows.some(e=>kind(e)===k))add(dots,'i','','mc-cal-dot '+k);
    b.onclick=()=>{if(testCalendarFilter==='today'&&key!==today)testCalendarFilter='all';testCalendarDate=key;render();};
   }
   const legend=add(calendar,'div','','mc-cal-legend');
   for(const [k,name] of kinds){const el=add(legend,'span','');add(el,'i','','mc-cal-dot '+k);add(el,'span',name);}
   if(days.has('')){const b=add(calendar,'button','Записи без даты: '+[...days.get('').values()].flat().length+' · показать список','mc-cal-undated');b.type='button';b.onclick=()=>{testCalendarMode='list';render();};}
  }
  add(list,'small','Расписание по данным очередей · МСК. Пустая дата — нет записей в снимке.','mc-note');
  const ordered=testCalendarMode==='grid'?[[testCalendarDate,days.get(testCalendarDate)||new Map()]]:[...days.entries()].sort(([a],[b])=>(a||'9999').localeCompare(b||'9999'));
  if(!ordered.length)add(list,'article','Нет записей по выбранным условиям.');
  for(const [day,slots] of ordered){
   const block=add(list,'article','','mc-day');
   const label=!day?'Без даты':day===today?'Сегодня · '+dateLabel(day):day===tomorrow?'Завтра · '+dateLabel(day):dateLabel(day);
   add(block,'h2',label);
   const records=[...slots.values()].flat();
   if(!records.length){add(block,'p','Нет записей в снимке по выбранным условиям.');continue;}
   add(block,'small',new Set(records.map(e=>e.id)).size+' материалов · '+records.length+' записей площадок','mc-cal-daycount');
   for(const group of [...slots.values()].sort((a,b)=>(a[0].time||'99:99').localeCompare(b[0].time||'99:99'))){
    const e=group[0],row=add(block,'div','','mc-slot');
    add(row,'b',e.time||'—','mc-time');
    const body=add(row,'div','','mc-slot-body'),card=cards.get(e.id);
    if(card){const link=add(body,'button',card.title||e.id,'mc-card-link');link.type='button';link.onclick=()=>openCard(e.id);add(body,'small',e.id);}
    else add(body,'b',e.id);
    const tags=add(body,'div','','mc-tags');
    for(const p of group){statusChip(tags,p.status,(p.i?'Telegram':'MAX')+' · '+statusLabel(p.status));if(needsAttention(p))add(body,'small',(p.i?'Telegram: ':'MAX: ')+issueHint(p),'mc-issue-hint');}
    if(transport)for(const p of group)mc06MountTestControls(body,{id:p.id,status:p.status,platform:p.i?'Telegram':'MAX'},transport,transport.reload);
   }
  }
 }
 render();return render;
}

// Local UI component for RC7 calendar. Supplied transport must be a separate
// authenticated MC-06 command service; NEVER pass the RO rpc function here.
function mc06MountTestControls(parent, entry, transport, onCommitted){
  if(!transport||transport.mode!=='LOCAL_TEST'||!['Готово','Пауза'].includes(entry.status))return;
  const wrap=document.createElement('details');parent.append(wrap);
  const el=(tag,text,root=wrap)=>{const x=document.createElement(tag);x.textContent=text;root.append(x);return x};
  el('summary','Управление · '+entry.platform+' (TEST)');
  const actions=el('div',''),result=el('div','');result.setAttribute('role','status');
  const date=el('input','',actions);date.type='date';date.setAttribute('aria-label','Дата переноса, МСК');
  const time=el('select','',actions);time.setAttribute('aria-label','Время переноса, МСК');
  for(const s of ['05:30','12:30','19:10']){const o=el('option',s,time);o.value=s;}
  const buttons=[];let busy=false,ticket=null,uncertain=false;
  const btn=(label,fn)=>{const b=el('button',label,actions);b.type='button';b.onclick=fn;buttons.push(b);return b};
  function block(v){busy=v;buttons.forEach(b=>b.disabled=v||uncertain);date.disabled=v||uncertain;time.disabled=v||uncertain;}
  const fmt=ms=>new Intl.DateTimeFormat('ru-RU',{timeZone:'Europe/Moscow',dateStyle:'short',timeStyle:'short'}).format(ms)+' МСК';
  async function preview(action){
    if(busy||uncertain)return;ticket=null;result.replaceChildren();
    const target=action==='move'?Date.parse(date.value+'T'+time.value+':00+03:00'):undefined;
    if(action==='move'&&!Number.isSafeInteger(target)){el('p','Выбери дату переноса.',result);return;}
    block(true);
    try{
      const p=await transport.preview({id:entry.id,platform:entry.platform,action,target});
      if(!p||p.id!==entry.id||p.platform!==entry.platform||p.action!==action||typeof p.key!=='string')throw Error('Неверный ответ');
      ticket=p;
      el('p',p.id+' · '+p.platform,result);
      el('p',p.before.status+' · '+fmt(p.before.planned_ms),result);
      el('p','Станет: '+p.after.status+' · '+fmt(p.after.planned_ms),result);
      const confirm=el('button','Подтвердить изменение',result);confirm.type='button';
      const cancel=el('button','Отмена',result);cancel.type='button';cancel.onclick=()=>{ticket=null;result.replaceChildren();};
      confirm.onclick=async()=>{
        if(busy||uncertain||ticket!==p)return;
        if(Date.now()>=p.expires_ms){ticket=null;result.textContent='Подтверждение устарело. Создай новое.';return;}
        block(true);confirm.disabled=true;cancel.disabled=true;
        try{
          const answer=await transport.confirm({key:p.key,confirm:true});
          if(!['DONE','REPLAY'].includes(answer?.state)||answer.key!==p.key)throw Error('Неподтверждённый результат');
          ticket=null;result.textContent='Изменение принято. Обновляю данные.';
          if(typeof onCommitted==='function')await onCommitted();
        }catch(e){uncertain=true;ticket=null;result.textContent='Результат не подтверждён. Сначала обнови очередь; не повторяй команду.';}
        finally{block(false)}
      };
    }catch(e){result.textContent='Не удалось подготовить изменение: '+String(e?.message||'ошибка')}
    finally{block(false)}
  }
  date.onchange=time.onchange=()=>{ticket=null;result.replaceChildren()};
  btn(entry.status==='Пауза'?'Возобновить':'Пауза',()=>preview(entry.status==='Пауза'?'resume':'pause'));
  btn('Перенести',()=>preview('move'));
}

// MC06 TEST connection, intentionally never stored and never uses the RO key.
const MC06_TEST_URL='https://script.google.com/macros/s/AKfycbw4qvndbg_mTCG-MLfmt6XKUuiZHPYBTkzUlMMiTm1u_tRpOI8BL3n9Bd_8SoPy1lXR/exec';
let mc06TestSession=null,mc06LastSent=0,mc06Connecting=false,mc06Generation=0;
const mc06Status=s=>{$('mc06TestStatus').textContent=s};
function mc06CloseTest(){
 mc06Generation++;const s=mc06TestSession;mc06TestSession=null;s?.controller?.abort();
 $('mc06TestKey').value='';$('mc06TestCalendar').replaceChildren();$('mc06TestConnect').disabled=false;
 $('mc06TestClose').hidden=true;$('mc06TestReload').hidden=true;
 $('mc06TestCredentials').hidden=false;mc06Status('Тестовое подключение отключено.');
}
async function mc06Request(method,arg){
 const s=mc06TestSession;
 if(!s||s.controller||!navigator.onLine)throw Error('UNAVAILABLE');
 const controller=new AbortController();s.controller=controller;
 const ts=mc06LastSent=Math.max(Date.now(),mc06LastSent+1),nonce=random();
 const body=['MC06_TEST_REQ/1',AUD,nonce,ts,method,arg];
 const timer=setTimeout(()=>controller.abort(),25000);
 try{
  const mac=bytesHex(new Uint8Array(await crypto.subtle.sign('HMAC',s.key,enc.encode(JSON.stringify(body)))));
  if(mc06TestSession!==s)throw Error('CANCELLED');
  const response=await fetch(s.url,{method:'POST',mode:'cors',credentials:'omit',cache:'no-store',redirect:'follow',referrerPolicy:'no-referrer',headers:{'Content-Type':'text/plain;charset=UTF-8'},body:JSON.stringify([...body,mac]),signal:controller.signal});
  if(!response.ok||!['https://script.googleusercontent.com','https://script.google.com'].includes(new URL(response.url).origin))throw Error('NETWORK');
  const raw=await response.text();if(raw.length>100000)throw Error('FORMAT');
  const d=JSON.parse(raw);
  if(d?.state==='DENIED')throw Error('DENIED');
  if(d?.type!=='MC06_TEST_SIGNED/1'||typeof d.payload!=='string'||!HEX.test(d.mac||''))throw Error('FORMAT');
  const a=JSON.parse(d.payload);
  if(!Array.isArray(a)||a.length!==7||a[0]!=='MC06_TEST_RES/1'||a[1]!==AUD||a[2]!==nonce||a[3]!==ts||a[4]!==method||!Number.isSafeInteger(a[5])||Math.abs(Date.now()-a[5])>60000||!a[6]||typeof a[6]!=='object')throw Error('FORMAT');
  const valid=await crypto.subtle.verify('HMAC',s.key,Uint8Array.from(d.mac.match(/../g),x=>parseInt(x,16)),enc.encode(d.payload));
  if(!valid||mc06TestSession!==s||Math.abs(Date.now()-a[5])>60000)throw Error('SIGNATURE');
  return a[6];
 }finally{clearTimeout(timer);if(mc06TestSession===s)s.controller=null}
}
function mc06TestResponse(d){
 if(d?.state!=='TEST'||typeof d.blocked!=='boolean'||!Array.isArray(d.entries)||d.entries.length!==2)throw Error('FORMAT');
 const ids=new Set();
 for(const r of d.entries){
  if(r.id!=='JBR-999'||!['MAX','Telegram'].includes(r.platform)||ids.has(r.platform)||!['Готово','Пауза'].includes(r.status)||!Number.isSafeInteger(r.plan)||!Number.isFinite(+new Date(r.plan)))throw Error('FORMAT');
  ids.add(r.platform);
 }
 return d;
}
function mc06TestPreviewResult(d,arg){
 if(d?.state==='REJECTED')throw Error(d.reason||'REJECTED');
 if(!d||!/^[a-f0-9-]{36}$/.test(d.key)||d.id!==arg.id||d.platform!==arg.platform||d.action!==arg.action||!Number.isSafeInteger(d.expires_ms)||d.expires_ms<=Date.now()||d.expires_ms>Date.now()+125000)throw Error('FORMAT');
 if(![d.before,d.after].every(x=>x&&['Готово','Пауза'].includes(x.status)&&Number.isSafeInteger(x.planned_ms)))throw Error('FORMAT');
 if(arg.action==='move'&&(d.after.planned_ms!==arg.target||d.before.status!==d.after.status)||arg.action==='pause'&&(d.before.status!=='Готово'||d.after.status!=='Пауза'||d.before.planned_ms!==d.after.planned_ms)||arg.action==='resume'&&(d.before.status!=='Пауза'||d.after.status!=='Готово'||d.before.planned_ms!==d.after.planned_ms))throw Error('FORMAT');
 return d;
}
const mc06Transport={mode:'LOCAL_TEST',preview:async arg=>mc06TestPreviewResult(await mc06Request('preview',arg),arg),confirm:async arg=>{
 const answer=await mc06Request('confirm',arg);
 if(!['DONE','REPLAY'].includes(answer.state)||answer.key!==arg.key)throw Error('UNCONFIRMED');
 return answer;
},reload:async()=>{
 const s=mc06TestSession;
 const d=mc06TestResponse(await mc06Request('list',{}));
 if(mc06TestSession!==s)return;
 const root=$('mc06TestCalendar');root.replaceChildren();$('mc06TestCredentials').hidden=true;
 const fmt=(at,opt)=>new Intl.DateTimeFormat('ru-RU',{timeZone:'Europe/Moscow',...opt}).format(at);
 const day=at=>fmt(at,{day:'2-digit',month:'2-digit',year:'numeric'});
 drawMc06TestCalendar(root,{stamp:day(Date.now())},d.entries.map(r=>({id:r.id,i:r.platform==='MAX'?0:1,day:day(r.plan),time:fmt(r.plan,{hour:'2-digit',minute:'2-digit'}),status:r.status})),new Map(),()=>{},d.blocked?null:mc06Transport);
 mc06Status(d.blocked?'Результат операции требует сверки журнала. Команды заблокированы.':'TEST подключён · отдельная учебная очередь');
 $('mc06TestReload').hidden=false;
}};
function initMc06Test(){
 $('mc06TestConnect').onclick=async()=>{
  if(mc06LiveSession||mc06TestSession||mc06Connecting)return;mc06Connecting=true;const generation=mc06Generation;
  const raw=$('mc06TestKey').value;$('mc06TestKey').value='';$('mc06TestConnect').disabled=true;
  try{
   if(location.origin!==AUD||!HEX.test(raw))throw Error('CONFIG');
   const url=MC06_TEST_URL;
   if($('mc06TestEndpoint').value!==url)throw Error('CONFIG');
   if(session?.url===url||savedConfig?.url===url)throw Error('READ_ONLY');
   // Reject accidental reuse of the active or saved RO key, without exporting it.
   for(const old of [session?.key,savedConfig?.key].filter(validDirectKey)){
    const challenge=enc.encode('MC06 separate key'),candidate=await crypto.subtle.importKey('raw',enc.encode(raw),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
    const sig=await crypto.subtle.sign('HMAC',candidate,challenge);
    if(await crypto.subtle.verify('HMAC',old,sig,challenge))throw Error('READ_ONLY');
   }
   const key=await crypto.subtle.importKey('raw',enc.encode(raw),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
   if(generation!==mc06Generation)throw Error('CANCELLED');
   mc06TestSession={url,key,controller:null};$('mc06TestEndpoint').disabled=true;$('mc06TestClose').hidden=false;
   await mc06Transport.reload();
  }catch{mc06CloseTest();mc06Status('Не удалось подключить TEST. Проверь отдельный адрес, ключ и выключатель.')}
  finally{mc06Connecting=false;$('mc06TestConnect').disabled=!!mc06TestSession}
 };
 $('mc06TestClose').onclick=mc06CloseTest;
 $('mc06TestReload').onclick=async()=>{if(mc06TestSession?.controller)return;$('mc06TestCalendar').replaceChildren();try{await mc06Transport.reload()}catch{mc06Status('Не удалось обновить очередь TEST. Команды скрыты.')}};
}
initMc06Test();
window.addEventListener('pagehide',mc06CloseTest);
$('logout').addEventListener('click',mc06CloseTest);
$('forget').addEventListener('click',mc06CloseTest);
