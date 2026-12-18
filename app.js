'use strict';
const tabs={today:'Сегодня',plan:'План',stats:'Статистика',finance:'Финансы',checks:'Проверки'};
const view=document.querySelector('#view');
let reg=null, applying=false, checking=false, applyTimer=null, checkText='Регистрация не подтверждена', lastCheck='—';
// Public TEST shell. No private data, credentials, external API or commands.
const cards={today:'<article class="card audience"><h2>Аудитория</h2><div class="metrics"><div>MAX<div class="number">—</div></div><div>Telegram<div class="number">—</div></div></div><p class="muted">Нет подключения к данным</p></article><h2>План на день</h2><article class="card"><span class="muted">Пример · TEST-001</span><h2>Демонстрационная публикация</h2><span class="tag">Тест · не отправляется</span></article>',plan:'<article class="card"><h2>Расписание</h2><p class="sub">Рабочие очереди не подключены. Изменения и отправка недоступны.</p></article>',stats:'<article class="card"><h2>Статистика</h2><p class="sub">Подключение после проверки авторизации.</p></article>',finance:'<article class="card"><h2>Финансы</h2><p class="sub">Закрытые сведения не загружаются в тестовую оболочку.</p></article>',checks:'<article class="card"><h2>Состояние</h2><p id="displayMode"></p><p>Доступ к API: отключён</p><p>Управление публикациями: отключено</p><p>Версия: MC-09 RC4 TEST</p><p id="networkMode"></p><p id="workerMode"></p><p id="updateState" role="status"></p><p id="lastCheck"></p><button id="checkUpdate" class="tag" type="button">Проверить обновления</button><p><a href="./bridge-test.html">Проверить связь с Apps Script</a></p></article>'};
function render(tab){if(!Object.hasOwn(tabs,tab))return;document.querySelector('#heading').textContent=tabs[tab];view.innerHTML=cards[tab];for(const b of document.querySelectorAll('nav button')){if(b.dataset.tab===tab)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')}const mode=document.querySelector('#displayMode');if(mode)mode.textContent='Режим: '+(matchMedia('(display-mode: standalone)').matches?'отдельное окно':'браузер');const b=document.querySelector('#checkUpdate');if(b)b.addEventListener('click',updateShell);refreshChecks();}
for(const b of document.querySelectorAll('nav button'))b.addEventListener('click',()=>render(b.dataset.tab));render('today');
function connection(){document.querySelector('#offline').hidden=navigator.onLine;refreshChecks();}addEventListener('online',connection);addEventListener('offline',connection);connection();
const install=document.querySelector('#install');let promptEvent=null;addEventListener('beforeinstallprompt',e=>{e.preventDefault();promptEvent=e;install.hidden=false});install.addEventListener('click',async()=>{if(!promptEvent)return;const e=promptEvent;promptEvent=null;install.hidden=true;try{await e.prompt();await e.userChoice}catch{document.querySelector('#status').textContent='Установка не подтверждена. Используй меню браузера.'}});addEventListener('appinstalled',()=>{promptEvent=null;install.hidden=true;document.querySelector('#status').textContent='Установлено. Только тестовая оболочка; рабочие данные не подключены.'});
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
 navigator.serviceWorker.addEventListener('controllerchange',()=>{if(applying){applying=false;clearTimeout(applyTimer);location.reload();}else refreshChecks();});
 navigator.serviceWorker.register('./sw.js',{scope:'./',updateViaCache:'none'}).then(r=>{reg=r;checkText='Оболочка зарегистрирована';r.addEventListener('updatefound',()=>{watchInstall(r.installing);refreshChecks();});watchInstall(r.installing);refreshChecks();}).catch(()=>{checkText='Регистрация service worker не удалась';refreshChecks();});
}else{checkText='Service worker не поддерживается';refreshChecks();}

// RC4: explicit top-level navigation probe. Do not store endpoint, credentials or private data.
function validateROEndpoint(raw){
 const value=raw.trim();
 // Require the canonical Apps Script deployment address (no userinfo, query or fragment).
 if(!/^https:\/\/script\.google\.com\/macros\/s\/[A-Za-z0-9_-]{20,250}\/exec$/.test(value))return null;
 try{const u=new URL(value);return u.origin==='https://script.google.com'&&u.href===value?value:null;}catch{return null;}
}
const roEndpoint=document.querySelector('#roEndpoint');
const roMessage=document.querySelector('#roMessage');
const openRO=document.querySelector('#openRO');
openRO.addEventListener('click',()=>{
 const endpoint=validateROEndpoint(roEndpoint.value);
 if(!endpoint){roMessage.textContent='Вставь исходный HTTPS-адрес веб-приложения Google Apps Script, заканчивающийся /exec.';return;}
 if(!navigator.onLine){roMessage.textContent='Нет соединения. Сначала подключись к интернету.';return;}
 roEndpoint.value='';
 roMessage.textContent='Открываем закрытую панель. При необходимости войди в свой проектный аккаунт Google.';
 try{location.assign(endpoint);}catch{roMessage.textContent='Переход не удался. Повтори попытку.';}
});
addEventListener('pagehide',()=>{roEndpoint.value='';});
addEventListener('pageshow',e=>{if(e.persisted){roEndpoint.value='';roMessage.textContent='Для нового перехода вставь адрес закрытой панели.';}});
