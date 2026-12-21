'use strict';
const AUD='https://bezrutini.github.io',HEX=/^[a-f0-9]{64}$/,enc=new TextEncoder(),REQ='MC09_DIRECT_REQ/1',RES='MC09_DIRECT_RES/1';
let session=null,accessToken=null,lastStamp='',snapshotEnd=0,linkState='disconnected',lastSent=0,resumeBlocked=false;
const $=id=>document.getElementById(id);
function bytesHex(bytes){return Array.from(bytes,x=>x.toString(16).padStart(2,'0')).join('')}
function random(){return bytesHex(crypto.getRandomValues(new Uint8Array(32)))}
function endpoint(raw){const u=new URL(raw.trim());if(u.origin!=='https://script.google.com'||u.username||u.password||u.search||u.hash||!/^\/macros\/s\/[A-Za-z0-9_-]{20,250}\/exec$/.test(u.pathname))throw Error('endpoint');return u}
function validDirectKey(){return false}
const savedConfig=null;
function add(parent,type,text,cls=''){const e=document.createElement(type);e.textContent=text;e.className=cls;parent.append(e);return e}

function statusLabel(s){return s==='UNKNOWN'?'Нет подтверждённых данных':s}

function statusChip(parent,status,label){
 return add(parent,'span',label||statusLabel(status),'tag '+(status==='Готово'||status==='Опубликовано'?'':status==='Ошибка'||status==='Просрочено'?'critical':status==='UNKNOWN'?'neutral':'warn'));
}
function needsAttention(e){return ['Ошибка','Просрочено','UNKNOWN'].includes(e.status);}

function issueHint(e){return e.status==='Просрочено'?'Слот прошёл. Сверь канал и очередь; не отправляй повторно без подтверждения.':e.status==='Ошибка'?'Сверь журнал отправки и канал. Причина ошибки в этом снимке недоступна.':'Нет подтверждённого статуса. Сверь канал и очередь; это не доказательство сбоя.';}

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
    if(transport)for(const p of group)mc06MountQueueControls(body,{id:p.id,status:p.status,platform:p.i?'Telegram':'MAX'},transport,transport.reload);
   }
  }
 }
 render();return render;
}

// Local UI component for RC7 calendar. Supplied transport must be a separate
// authenticated MC-06 command service; NEVER pass the RO rpc function here.
function mc06MountQueueControls(parent, entry, transport, onCommitted){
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
let mc06TestSession=null,mc06LastSent=0,mc06Connecting=false;
const mc06Status=s=>{$('mc06TestStatus').textContent=s};
function mc06CloseTest(){
 const s=mc06TestSession;mc06TestSession=null;s?.controller?.abort();
 $('mc06TestKey').value='';$('mc06TestCalendar').replaceChildren();$('mc06TestConnect').disabled=false;
 $('mc06TestClose').hidden=true;$('mc06TestReload').hidden=true;
 $('mc06Credentials').hidden=false;$('mc06TestEndpoint').disabled=false;mc06Status('Тестовое подключение отключено.');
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
 const root=$('mc06TestCalendar');root.replaceChildren();$('mc06Credentials').hidden=true;
 const fmt=(at,opt)=>new Intl.DateTimeFormat('ru-RU',{timeZone:'Europe/Moscow',...opt}).format(at);
 const day=at=>fmt(at,{day:'2-digit',month:'2-digit',year:'numeric'});
 drawMc06TestCalendar(root,{stamp:day(Date.now())},d.entries.map(r=>({id:r.id,i:r.platform==='MAX'?0:1,day:day(r.plan),time:fmt(r.plan,{hour:'2-digit',minute:'2-digit'}),status:r.status})),new Map(),()=>{},d.blocked?null:mc06Transport);
 mc06Status(d.blocked?'Результат операции требует сверки журнала. Команды заблокированы.':'TEST подключён · отдельная учебная очередь');
 $('mc06TestReload').hidden=false;
}};
function initMc06Test(){
 $('mc06TestConnect').onclick=async()=>{
  if(mc06TestSession||mc06Connecting)return;mc06Connecting=true;
  const raw=$('mc06TestKey').value;$('mc06TestKey').value='';$('mc06TestConnect').disabled=true;
  try{
   if(location.origin!==AUD||!HEX.test(raw))throw Error('CONFIG');
   const url=endpoint($('mc06TestEndpoint').value).href;
   
   const key=await crypto.subtle.importKey('raw',enc.encode(raw),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
   mc06TestSession={url,key,controller:null};$('mc06TestEndpoint').disabled=true;$('mc06TestClose').hidden=false;
   await mc06Transport.reload();
  }catch(e){mc06CloseTest();mc06Status('Не удалось подключить TEST · '+(['DENIED','CONFIG','NETWORK','FORMAT','SIGNATURE','UNAVAILABLE'].includes(e?.message)?e.message:'Связь недоступна'))}
  finally{mc06Connecting=false;$('mc06TestConnect').disabled=!!mc06TestSession}
 };
 $('mc06TestClose').onclick=mc06CloseTest;
 $('mc06TestReload').onclick=async()=>{if(mc06TestSession?.controller)return;$('mc06TestCalendar').replaceChildren();try{await mc06Transport.reload()}catch{mc06Status('Не удалось обновить очередь TEST. Команды скрыты.')}};
}
initMc06Test();

// Isolated service worker, distinct cache namespace and scope.
if('serviceWorker' in navigator)navigator.serviceWorker.register('./sw.js',{scope:'./',updateViaCache:'none'}).catch(()=>{});
const pref=window.matchMedia('(prefers-color-scheme: dark)');function theme(){document.documentElement.dataset.theme=pref.matches?'dark':'light'}pref.addEventListener?.('change',theme);theme();
