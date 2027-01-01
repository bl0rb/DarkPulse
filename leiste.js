'use strict'
// Seitenleiste, Kopf und Profilmenü. Was in der Leiste steht, kommt aus funktionen.json und den eigenen Einstellungen.
const isPhone=()=>innerWidth<=768,sideOpen=()=>isPhone()?root.dataset.menue==='offen':root.dataset.side==='offen'
let alertsOpen=0

function sideLink(p){
 const {symbol}=REG.seiten[p]||{symbol:'zahnrad'},name=p==='einstellungen'?'Einstellungen':pageName(p),badge=p==='hinweise'&&alertsOpen&&isFeatureEnabled('alerts.badge')
 return h('li',null,h('a',{href:'#'+p,data:{key:'menue '+p,page:p},'aria-current':page===p||page==='aus'&&P_OFF===p?'page':null,onpointerenter:e=>sideTip(e.currentTarget,name),onpointerleave:()=>sideTip(),onfocus:e=>sideTip(e.currentTarget,name),onblur:()=>sideTip(),onclick:()=>{sideTip();if(isPhone())closeSide(false)}},shape(symbol),h('span',{text:name}),
  badge?h('span',{cls:'count','aria-label':plural(alertsOpen,'offener Hinweis','offene Hinweise'),text:alertsOpen>99?'99+':String(alertsOpen)}):null))
}
// Eingeklappt steht nur das Symbol da, der Name erscheint daneben.
function sideTip(el,name){
 const tip=$('sideTip')
 tip.hidden=!el||isPhone()||root.dataset.side!=='schmal'
 if(tip.hidden)return
 const r=el.getBoundingClientRect();tip.words=name;tip.style.left=r.right+8+'px';tip.style.top=r.top+r.height/2+'px'
}
function drawSide(){
 const {aus,favoriten,zu}=SET.navigation,shown=p=>pageEnabled(p)&&!aus.includes(p)
 const pinned=favoriten.filter(shown),groups=menuOrder().map(([key,name,pages])=>[key,name,pages.filter(p=>shown(p)&&!pinned.includes(p))])
 const list=(key,name,pages)=>{
  if(!pages.length)return null
  // Die Gruppe mit der offenen Seite lässt sich nicht zuklappen, sonst fehlte die Markierung.
  const shut=zu.includes(key)&&!pages.includes(page)
  return h('div',{cls:'sideGroup'},h('button',{type:'button',cls:'sideTitle',data:{key:'gruppe '+key},'aria-expanded':String(!shut),'aria-controls':'side-'+key,onclick:()=>changeSettings('navigation',{zu:zu.includes(key)?zu.filter(k=>k!==key):[...zu,key]}),text:name}),h('ul',{id:'side-'+key,hidden:shut},pages.map(sideLink)))
 }
 fill('sideNav',pinned.length?h('div',{cls:'sideGroup'},h('div',{cls:'sideTitle',text:'Favoriten'}),h('ul',null,pinned.map(sideLink))):null,groups.map(g=>list(...g)))
 fill('sideFoot',h('ul',null,sideLink('einstellungen')))
 $('bell').hidden=!pageEnabled('hinweise');$('qForm').hidden=!isFeatureEnabled('search')
 headPage()
}
function headPage(){$('headPage').words=page==='aus'?pageName(P_OFF):page&&page!=='uebersicht'?PAGES[page]:''}
function showSide(state){
 root.dataset.side=state
 $('menuToggle').setAttribute('aria-expanded',String(sideOpen()))
}
function toggleSide(){
 if(isPhone())return sideOpen()?closeSide():openSide()
 const next=root.dataset.side==='offen'?'schmal':'offen'
 localStorage.setItem('leiste',next);showSide(next)
}
function openSide(){
 root.dataset.menue='offen';$('menuToggle').setAttribute('aria-expanded','true');document.querySelector('main').inert=true
 $('sideNav').querySelector('a')?.focus()
}
function closeSide(back=true){
 if(root.dataset.menue!=='offen')return
 root.dataset.menue='';$('menuToggle').setAttribute('aria-expanded','false');document.querySelector('main').inert=false
 if(back)$('menuToggle').focus()
}

// --- Profilmenü -----------------------------------------------------------
const initials=()=>{const words=(ME.name||ME.mail||'?').split(/[\s.@_-]+/).filter(Boolean);return ((words[0]?.[0]||'?')+(words.length>1&&!/@/.test(ME.name||'@')?words.at(-1)[0]:'')).toUpperCase()}
function profileMenu(){
 const box=$('profileMenu');if(menuShut(box,$('profileOpen')))return
 const go=(part,icon,text)=>h('a',{href:'#einstellungen/'+part,role:'menuitem',onclick:()=>box.hidePopover()},shape(icon),T(text))
 fill(box,h('div',{cls:'menuHead'},h('b',null,raw(ME.name||ME.mail)),ME.mail&&ME.name?h('small',null,raw(ME.mail)):null,h('small',{text:ME.admin?'Verwalter':'Mitglied'})),h('hr'),
  go('profil','person','Persönliches Profil'),go('aussehen','pinsel','Erscheinungsbild'),go('module','raster','Module und Funktionen'),go('allgemein','zahnrad','Einstellungen'),ME.app?null:[h('hr'),h('button',{type:'button',id:'logout',role:'menuitem',onclick:signOut},shape('hinaus'),T('Abmelden'))])
 box.showPopover()
 const r=$('profileOpen').getBoundingClientRect();box.style.left=Math.max(8,r.right-box.offsetWidth)+'px';box.style.top=r.bottom+6+'px'
 box.querySelector('a')?.focus()
}
async function signOut(){
 // Suche und Aussehen verschwinden sofort. „person“ bleibt stehen: Daran erkennt theme.js, dass sich jemand anderes anmeldet, und löscht dann alles Übrige.
 try{await post('/login/ende');sessionStorage.clear();localStorage.removeItem('aussehen');location.assign('/')}catch(e){fail(e)}
}
// Pfeiltasten in jedem Menü
function menuKeys(box){
 box.onkeydown=e=>{
  const all=[...box.querySelectorAll('button:not(:disabled),a')],at=all.indexOf(document.activeElement),to={ArrowDown:at+1,ArrowUp:at-1,Home:0,End:-1}[e.key]
  if(to===undefined)return
  e.preventDefault();all.at(to%all.length)?.focus()
 }
}
function bindSide(){
 for(const [id,icon] of [['menuToggle','menue'],['bell','glocke'],['kioskOpen','vollbild'],['qForm','suche']])$(id).prepend(shape(icon))
 $('refresh').prepend(shape('erneuern'));$('avatar').textContent=initials()
 $('menuToggle').onclick=toggleSide;$('sideVeil').onclick=()=>closeSide()
 $('profileOpen').onclick=profileMenu;menuKeys($('profileMenu'))
 $('profileMenu').ontoggle=e=>$('profileOpen').setAttribute('aria-expanded',String(e.newState==='open'))
 addEventListener('keydown',e=>{if(e.key==='Escape'&&isPhone()&&sideOpen())closeSide()})
 let wide=innerWidth
 addEventListener('resize',()=>{
  // Ohne eigene Wahl folgt die Leiste der Fensterbreite.
  if(innerWidth!==wide){wide=innerWidth;if(!isPhone())closeSide(false);showSide(sideNow(SET.navigation.leiste))}
 })
 showSide(sideNow(SET.navigation.leiste));drawSide()
}
