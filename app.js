'use strict'
// Alle fremden Texte laufen über textContent. innerHTML wird nirgends verwendet.
const $=id=>document.getElementById(id)
const num=n=>(n??0).toLocaleString('de-DE')
const date=s=>s?s.slice(0,10).split('-').reverse().join('.'):'–'
const stamp=s=>s?new Date(s).toLocaleString('de-DE',{day:'2-digit',month:'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit'}):'noch nie'
const plural=(n,one,many)=>num(n)+' '+(n===1?one:many)
const cvss=v=>v==null?'–':v.toFixed(1).replace('.',',')
const percent=v=>v==null?'–':v>=.995?'über 99\u00a0%':(v*100).toLocaleString('de-DE',{maximumFractionDigits:v<.1?1:0,minimumFractionDigits:v<.1?1:0})+'\u00a0%'
const nameOf=k=>k==='modified'?'NVD':k==='CISA'?'CISA KEV':k

function build(el,props,children){
 for(const [k,v] of Object.entries(props||{})){
  if(v==null||v===false)continue
  if(k.startsWith('on'))el[k]=v
  else if(k==='text')el.textContent=v
  else if(k==='style')el.style.cssText=v
  else if(k==='data')Object.assign(el.dataset,v)
  else el.setAttribute(k==='cls'?'class':k,v===true?'':v)
 }
 el.append(...children.flat(3).filter(c=>c!=null&&c!==false&&c!==''))
 return el
}
const h=(tag,props,...children)=>build(document.createElement(tag),props,children)
const svg=(tag,props,...children)=>build(document.createElementNS('http://www.w3.org/2000/svg',tag),props,children)
// Beim Neuaufbau bleibt der Tastaturfokus auf dem Element mit demselben Schlüssel oder derselben Beschriftung.
// Gleich beschriftete Elemente sind nicht unterscheidbar. Dann lieber kein Fokus als der falsche.
const only=list=>list.length===1?list[0]:null
function fill(target,...children){
 const el=typeof target==='string'?$(target):target,active=el.contains(document.activeElement)&&document.activeElement!==el?document.activeElement:null
 const key=active?.dataset.key,name=e=>e.getAttribute('aria-label')||e.textContent,label=active&&name(active)
 // Aufgeklapptes bleibt offen, auch wenn sich die Seite im Hintergrund aktualisiert.
 const open=[...el.querySelectorAll('details')].map(d=>d.open),scrolled=[...el.querySelectorAll('.scroll')].map(s=>s.scrollLeft)
 el.replaceChildren(...children.flat(3).filter(c=>c!=null&&c!==false&&c!==''))
 const now=el.querySelectorAll('details')
 if(now.length===open.length)now.forEach((d,i)=>{d.open=open[i]})
 el.querySelectorAll('.scroll').forEach((s,i)=>{if(scrolled[i])s.scrollLeft=scrolled[i]})
 const again=key?el.querySelector('[data-key="'+CSS.escape(key)+'"]'):active&&only([...el.querySelectorAll(active.tagName)].filter(e=>name(e)===label&&e.getAttribute('href')===active.getAttribute('href')))
 again?.focus({preventScroll:true})
}
const tag=(text,tone='')=>h('span',{cls:'tag '+tone,text})
// Nur https-Ziele werden verlinkt, auch wenn der Server bereits filtert.
const link=(text,url)=>/^https:\/\//.test(url||'')?h('a',{href:url,target:'_blank',rel:'noopener noreferrer',text:text+' ↗'}):h('span',{text})
const cveButton=(id,label)=>h('button',{type:'button',cls:'linkish',onclick:()=>showCve(id),text:label||id})
const WATCH={bestaetigt:['Bestätigt betroffen','red'],moeglich:['Möglicher Treffer','orange'],nicht:['Nicht betroffen','plain']}
const badges=r=>h('span',{cls:'tags'},r.hosts?tag('Auf '+plural(r.hosts,'eigenem System','eigenen Systemen'),'red'):null,r.state==='new'?tag('Neu','green'):r.state==='changed'?tag('Geändert'):null,WATCH[r.watch]?tag(...WATCH[r.watch]):null)
const table=(heads,rows)=>h('div',{cls:'scroll'},h('table',null,h('thead',null,h('tr',null,heads.map(t=>h('th',{scope:'col',text:t})))),h('tbody',null,rows.map(r=>h('tr',null,r.map(c=>h('td',null,c)))))))

async function get(path,params){
 const res=await fetch(path+(params?'?'+new URLSearchParams(params):''))
 const data=await res.json().catch(()=>({}))
 if(res.status===401)location.reload()
 if(!res.ok)throw Error(data.error||'Serverfehler '+res.status)
 broken=''
 return data
}
async function post(path,data={}){
 const res=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)})
 const body=await res.json().catch(()=>({}))
 if(res.status===401)location.reload()
 if(!res.ok)throw Error(body.error||'Serverfehler '+res.status)
 return body
}
let broken=''
function fail(e){
 broken=e instanceof TypeError?'Keine Verbindung zum lokalen Server':e.message
 $('notice').textContent='Daten konnten nicht geladen werden. '+broken
 kioskStamp()
}

// --- Hinweisfeld ----------------------------------------------------------
function tip(el,x,y,text){
 const t=$('tip')
 const host=document.fullscreenElement||document.body
 if(t.parentNode!==host)host.append(t)
 t.textContent=text;t.hidden=false
 t.style.left=Math.max(4,Math.min(innerWidth-t.offsetWidth-8,x+12))+'px'
 t.style.top=Math.max(4,y-t.offsetHeight-10)+'px'
}
const hideTip=()=>{$('tip').hidden=true}
function hover(el,text){
 el.onpointermove=e=>tip(el,e.clientX,e.clientY,text)
 el.onpointerleave=el.onblur=hideTip
 el.onfocus=()=>{if(!el.matches(':focus-visible'))return;const r=el.getBoundingClientRect();tip(el,r.left,r.top,text)}
 return el
}

// --- Einstieg: Angriffe auf Karte und Säulen, dann aufschlüsseln -----------
const A={layer:'vorfall',days:'30',country:'',day:'',group:'',sector:'',topic:''},A_LAYERS=[['vorfall','Ransomware-Vorfälle'],['bericht','Presseberichte']]
// A ist die gewünschte Auswahl, aShown die zu den gezeigten Zahlen gehörende.
let aSeq=0,aData=null,aShown=null
function attackSet(change){
 // Nochmal dieselbe Auswahl hebt sie auf.
 for(const [k,v] of Object.entries(change))A[k]=A[k]===v&&k!=='days'&&k!=='layer'?'':v
 loadAttacks()
}
async function loadAttacks(){
 const token=++aSeq,want={...A},inc=want.layer==='vorfall',time=want.day?{day:want.day}:{days:want.days}
 try{
  const d=await get(inc?'/ransomware':'/data',inc?{...time,country:want.country,group:want.group,sector:want.sector}:{...time,filter:'news',country:want.country,topic:want.topic||'!Analyse',sector:want.sector})
  if(token!==aSeq)return
  aData=d;aShown=want;drawAttacks()
 }catch(e){
  if(token!==aSeq)return
  // Zahlen und Auswahl gehören immer zusammen. Scheitert der Abruf, gilt wieder die gezeigte Auswahl.
  if(aShown)Object.assign(A,aShown)
  drawAttacks();fail(e)
 }
}
function drawAttacks(){
 if(!aData||page!=='uebersicht')return
 hideTip()
 const d=aData,S=aShown,inc=S.layer==='vorfall',unit=inc?'Vorfälle':'Berichte'
 const segment=(id,list,key)=>fill(id,list.map(([v,t])=>h('button',{type:'button',data:{key:key+v},'aria-pressed':String(S[key]===v&&!(key==='days'&&S.day)),onclick:()=>{Object.assign(A,key==='layer'?{layer:v,group:'',topic:''}:{days:v,day:''});loadAttacks()},text:t})))
 segment('aLayer',A_LAYERS,'layer');segment('aDays',[['7','7 Tage'],['14','14 Tage'],['30','30 Tage']],'days')
 const chosen=[['country',S.country&&country(S.country)],['day',S.day&&date(S.day)],['group',S.group],['topic',S.topic],['sector',S.sector]].filter(c=>c[1])
 $('aTitle').textContent=chosen.length?(inc?'Vorfälle: ':'Berichte: ')+chosen.map(c=>c[1]).join(' · '):'Angriffe weltweit'
 const reported=inc?d.total-(d.statuses.behauptet||0):0
 $('aInfo').textContent=!d.total?'In dieser Auswahl ist nichts gemeldet. Das heißt nicht, dass es keine Angriffe gab.':inc?plural(d.total,'gemeldeter Vorfall','gemeldete Vorfälle')+', davon '+num(reported)+' mit Medienbericht oder Bestätigung.'+(d.total>reported?' Der Rest sind unbestätigte Behauptungen der Täter.':''):plural(d.total,'Pressebericht','Presseberichte')+' über Angriffe und Sicherheitsvorfälle. Mehrere Berichte können denselben Vorfall beschreiben.'
 fill('aPath',h('button',{type:'button',cls:'linkish',data:{key:'welt'},disabled:!chosen.length,onclick:()=>{Object.assign(A,{country:'',day:'',group:'',sector:'',topic:''});loadAttacks();$('aTitle').focus({preventScroll:true})},text:'Welt'}),
  chosen.length?chosen.map(([key,text])=>[h('span',{'aria-hidden':'true',text:'›'}),h('button',{type:'button',cls:'chip',data:{key:'weg '+key},'aria-label':text+' aufheben',onclick:()=>attackSet({[key]:S[key]})},text,h('span',{'aria-hidden':'true',text:' ✕'}))]):h('span',{cls:'caption',text:'Land oder Säule wählen, um einzusteigen'}))
 const color=inc?'#9887ef':'var(--mention)'
 worldMap('aMap',{locations:d.around,color,selected:S.country,unit,focus:S.country,pick:code=>attackSet({country:code})})
 $('aMapInfo').textContent=(inc?'Sitz der Organisation, soweit bekannt':'Ländernennung in der Überschrift, kein Nachweis des Angriffsorts')+' · '+plural(Object.keys(d.around).length,'Land','Länder')
 const days=dayList(d.start,d.end),of=c=>days.map(x=>c[x]||0)
 const series=inc?[{name:'mit Bericht oder Bestätigung',color:'var(--s1)',values:of(d.daily_reported)},{name:'unbestätigt',color:'var(--axis)',values:days.map(x=>(d.daily[x]||0)-(d.daily_reported[x]||0))}]:[{name:'Berichte',color:'var(--s1)',values:of(d.daily)}]
 fill('aLegend',inc?series.map(s=>h('span',null,h('i',{style:'background:'+s.color}),s.name)):null)
 $('aChartTitle').textContent=unit+' pro Tag'+(S.country?' · '+country(S.country):'')
 columns('aColumns',{days,series,chosen:d.day,unit,pick:day=>attackSet({day})})
 // Zweite Ebene
 $('aDetail').hidden=!chosen.length
 if(!chosen.length)return
 const byCode=()=>Object.entries(d.around).sort((a,b)=>b[1]-a[1]).slice(0,8),codes=Object.fromEntries(byCode().map(([c])=>[country(c),c]))
 $('aFirstTitle').textContent=inc?'Gruppen':'Themen'
 bars('aFirst',(inc?d.groups:Object.entries(d.topics).filter(([t])=>t!=='Analyse')).slice(0,8),{pick:v=>attackSet(inc?{group:v}:{topic:v}),active:inc?S.group:S.topic})
 bars('aSectors',(inc?d.sectors:Object.entries(d.sectors)).slice(0,8),{pick:v=>attackSet({sector:v}),active:S.sector})
 $('aThirdTitle').textContent='Länder'
 bars('aThird',byCode().map(([c,n])=>[country(c),n]),{pick:v=>attackSet({country:codes[v]}),active:S.country&&country(S.country)})
 $('aListTitle').textContent=d.total>8?'Die neuesten 8 von '+num(d.total):plural(d.total,inc?'Vorfall':'Bericht',unit)
 $('aAll').textContent='Alle im Radar öffnen';if(!inc)$('aAll').textContent='Alle unter Meldungen öffnen'
 $('aRows').className='grid article'
 fill('aRows',d.rows.length?d.rows.slice(0,8).map(inc?incidentRow:articleRow):h('p',{cls:'empty',text:'Keine '+unit+' in dieser Auswahl.'}))
}
$('aAll').onclick=()=>{
 const time=A.day?{day:A.day}:{days:A.days}
 if(A.layer==='bericht'){openList('news',{country:A.country,topic:A.topic||'!Analyse'});range.set(time);if(A.sector){options('sector','Alle Branchen',[A.sector]);$('sector').value=A.sector}return}
 for(const id of R)$(id).selectedIndex=0
 $('rSearch').value=''
 // Die Auswahllisten füllen sich erst mit den Daten, deshalb hier den gewählten Wert ergänzen.
 for(const [id,v,text] of [['rCountry',A.country,A.country&&country(A.country)],['rGroup',A.group,A.group],['rSector',A.sector,A.sector]])if(v){if(![...$(id).options].some(o=>o.value===v))$(id).add(new Option(text,v));$(id).value=v}
 rRange.set(time);rLine.reset();location.hash='ransomware'
}

// --- Bedrohungsstufe ------------------------------------------------------
const LEVELS=[['Niedrig','--good'],['Erhöht','--warning'],['Hoch','--serious'],['Kritisch','--critical']], EDGES=[0,30,55,75,100]
let lastAngle=null
function gauge(t){
 const at=(v,r)=>{const a=Math.PI*(1-v/100);return [110+r*Math.cos(a),110-r*Math.sin(a)]}
 const arcs=LEVELS.map(([name,color],i)=>{
  const [a,b]=[EDGES[i]+(i?.7:0),EDGES[i+1]-(i<3?.7:0)],[x1,y1]=at(a,92),[x2,y2]=at(b,92)
  return svg('path',{d:`M${x1} ${y1}A92 92 0 0 1 ${x2} ${y2}`,fill:'none',stroke:t.step===i+1?`var(${color})`:'var(--track)','stroke-width':t.step===i+1?20:14})
 })
 const angle=t.score==null?-90:t.score*1.8-90
 const needle=t.score==null?null:svg('g',{cls:'needle'+(lastAngle===angle?'':' swing'),style:`--angle:${angle}deg;--from:${lastAngle??-90}deg`},svg('path',{d:'M106 110L110 34L114 110Z',fill:'var(--ink)'}),svg('circle',{cx:110,cy:110,r:8,fill:'var(--ink)'}))
 lastAngle=t.score==null?null:angle
 const tone=['plain','green','orange','orange','red'][t.step]
 return h('div',{cls:'gauge'},
  svg('svg',{viewBox:'0 0 220 134',role:'img','aria-label':'Bedrohungsstufe '+t.level+(t.score==null?'':', '+t.score+' von 100 Punkten')},arcs,needle,
   svg('text',{x:8,y:130,fill:'var(--muted)','font-size':11},'Niedrig'),svg('text',{x:212,y:130,fill:'var(--muted)','font-size':11,'text-anchor':'end'},'Kritisch')),
  h('div',null,h('div',{cls:'level'},t.step?['●','▲','▲','■'][t.step-1]+' '+t.level:'? '+t.level,' ',t.score==null?null:h('small',{cls:'caption',text:t.score+' / 100'})),
   h('p',{text:t.reason}),tag('Datenabdeckung '+t.coverage+' %',t.coverage<100?'orange':tone&&'plain')))
}
function threatDetails(t,created){
 return h('details',null,h('summary',{text:'Einflussfaktoren, Gewichtung und Datenstand'}),
  table(['Faktor','Gewicht','Punkte','Beitrag','Grundlage'],t.factors.map(f=>[f.name,num(f.weight),f.score==null?'–':num(f.score),f.share==null?'–':f.share.toLocaleString('de-DE'),[f.value,h('br'),h('small',{text:f.rule})]])),
  h('p',{cls:'caption',text:'Stufen: Niedrig unter 30, Erhöht ab 30, Hoch ab 55, Kritisch ab 75 Punkten. Fehlende Faktoren werden nicht geschätzt, die übrigen Gewichte zählen entsprechend mehr. Unter 70 % Abdeckung oder ohne aktuellen KEV-Katalog lautet die Stufe „Unbekannt“. Ein bestätigt betroffenes und ausgenutztes Produkt hebt die Stufe auf mindestens Hoch. Die Anzeige ist eine Orientierung, keine amtliche Einstufung. Letzte Auswertung: '+stamp(created)}))
}

// --- Design ---------------------------------------------------------------
function applyTheme(name){$('logo').src='/icons/'+setTheme(name)+'.svg'}
function designs(){
 dialog('Design wählen',h('div',{cls:'designs'},Object.entries(THEMES).map(([key,[name,info]])=>h('button',{type:'button',data:{key},'aria-pressed':String(currentTheme()===key),onclick:()=>{
  applyTheme(key);localStorage.setItem('theme',key)
  for(const b of document.querySelectorAll('.designs button'))b.setAttribute('aria-pressed',String(b.dataset.key===key))
 }},h('img',{src:'/icons/'+key+'.svg',alt:''}),h('b',{text:name}),h('small',{text:info})))),h('p',{cls:'caption',text:'Icon, Farben und Formen wechseln sofort. Die Auswahl gilt für diesen Browser.'}))
}
$('design').onclick=designs
applyTheme(currentTheme())
// Andere offene Fenster ziehen mit.
addEventListener('storage',e=>{if(e.key==='theme')applyTheme(e.newValue)})

// --- Seiten ---------------------------------------------------------------
const PAGES={uebersicht:'Bedrohungslage',meldungen:'Meldungen',ransomware:'Ransomware-Radar',auswertung:'Auswertung',watchlist:'Watchlist',tenable:'Eigene Systeme',ki:'KI-Zusammenfassungen',quellen:'Datenquellen',zugang:'Zugang'}
let page='',world={},state=null,stale=false,finished=null,seen=null,poll
function route(focus){
 const next=location.hash.slice(1)
 const known=next in PAGES?next:'uebersicht'
 const moved=known!==page
 page=known
 for(const p in PAGES)$('page-'+p).hidden=p!==page
 for(const a of document.querySelectorAll('.links a'))a.hash==='#'+page?a.setAttribute('aria-current','page'):a.removeAttribute('aria-current')
 $('pageTitle').textContent=PAGES[page]
 document.title=PAGES[page]+' · Lagebild'
 if(moved&&focus===true){scrollTo(0,0);$('pageTitle').focus({preventScroll:true})}
 if(page==='meldungen')load(true)
 if(page==='ransomware')loadRansom(true)
 if(page==='tenable')loadSystems(true)
 if(page==='zugang')loadPeople()
 if(state)render()
}

function render(){
 const d=state
 stampLine()
 for(const el of document.querySelectorAll('[data-admin]'))el.hidden=!d.me.admin
 if(!d.me.admin&&(page==='ki'||page==='zugang'))return location.replace('#uebersicht')
 $('tNone').hidden=d.me.admin||d.tenable.active
 $('logout').hidden=!d.me.login;$('logout').title=d.me.mail?'Angemeldet als '+(d.me.name||d.me.mail):''
 if(page==='zugang')accessPage(d)
 aiBoxes(d)
 if(page==='ki')aiPage(d)
 if(page==='tenable')scanPage(d)
 if(page==='uebersicht')overviewPage(d)
 if(page==='auswertung')analysisPage(d)
 if(page==='watchlist')watchPage(d)
 if(page==='quellen')sourcePage(d)
 if(!$('kiosk').hidden)kioskPage(d)
}
function stampLine(){
 const d=page==='meldungen'?current:page==='ransomware'?rCurrent:state
 if(!d)return
 const until=d.to||d.end
 $('stamp').textContent=d.day?'Nur '+date(d.day)+' UTC':until<d.end?date(d.start)+' – '+date(until)+' UTC':'Letzte '+dayList(d.start,d.end).length+' Tage · '+date(d.start)+' – '+date(d.end)+' UTC'
}
async function refreshOverview(){
 try{state=await get('/overview');stale=false;render()}catch(e){stale=true;fail(e)}
}

// --- Übersicht ------------------------------------------------------------
const METRICS=[['critical','Kritische Schwachstellen','CVSS ab 9,0',{score:'9'}],['kev','Bestätigte Ausnutzung','Im CISA-KEV-Katalog',{kev:'yes'}],
 ['updates','Verfügbare Sicherheitsupdates','Mit dokumentiertem Update',{patch:'update'}],['new','Neue Meldungen','In den letzten 24 Stunden']]
function metricCards(d,quiet){
 return METRICS.map(([key,name,info,filters])=>{
  const m=d.metrics[key]
  const parts=[h('span',{text:name}),h('strong',{text:d.watch.length?num(m.total):'–'}),h('small',{text:info}),
   d.watch.length&&m.total?h('small',{text:num(m.confirmed)+' bestätigt · '+num(m.total-m.confirmed)+' möglich'}):null,
   d.watch.length&&m.no_version?h('small',{text:'Bei '+num(m.no_version)+' fehlt die Version'}):null]
  if(quiet)return h('div',{cls:'metric'},parts)
  return h('button',{type:'button',cls:'metric',disabled:!d.watch.length,onclick:()=>{
   if(key==='new'){$('onlyWatch').checked=true;newList(state);$('newTitle').focus({preventScroll:true});$('newPanel').scrollIntoView({block:'nearest'});return}
   openList('all',{...filters,watch:'all'})}},parts)
 })
}
function openList(kind,filters,vendor=''){
 resetFilters();filter=KEYS.indexOf(kind);vendorFilter=vendor
 for(const [k,v] of Object.entries(filters))$(k).value=v
 if(page==='meldungen')load(true);else location.hash='meldungen'
}
const KIND={cve:'CVE',advisory:'Hinweis',report:'Bericht',claim:'Ransomware',breach:'Datenpanne'}
function openItem(i){
 if(i.kind==='cve')return showCve(i.id)
 dialog(i.title,h('p',{cls:'caption',text:KIND[i.kind]+' · '+i.sources.map(nameOf).join(', ')+' · '+date(i.day)}),badges(i),i.kind==='claim'?h('p',{text:'Unbestätigte Behauptung einer Ransomware-Gruppe.'}):null,h('p',null,link('Quelle öffnen',i.url)))
}
function newList(d){
 const only=$('onlyWatch').checked,c=only?d.watch_changes:d.changes
 const first=d.fetches.some(f=>f.ok)&&!d.fetches.some(f=>f.previous)
 $('newInfo').textContent=!d.fetches.some(f=>f.ok)?'Noch kein erfolgreicher Abruf in dieser Version.':
  num(c.total)+' neu, '+num(c.changed)+' geändert in den letzten 24 Stunden.'+(first?' Der erste Abruf legt nur den Vergleichsstand an.':'')+(c.listed>c.items.length?' Angezeigt werden die wichtigsten '+num(c.items.length)+'.':'')
 fill('newItems',c.items.length?h('ul',{cls:'steps'},c.items.map(i=>h('li',null,
  h('button',{type:'button',cls:'linkish',onclick:()=>openItem(i),text:(i.kind==='cve'?i.id+' · ':'')+i.title}),
  h('p',{cls:'flex'},badges(i),h('small',{text:KIND[i.kind]+' · '+i.sources.map(nameOf).join(', ')+' · '+date(i.day)})))))
  :h('p',{cls:'caption',text:only&&!d.watch.length?'Deine Watchlist ist leer.':'Keine neuen oder geänderten Meldungen.'}))
}
$('onlyWatch').onchange=()=>newList(state)
function overviewPage(d){
 loadAttacks()
 fill('threat',h('h2',{text:'Bedrohungsstufe'}),gauge(d.threat),threatDetails(d.threat,d.briefing?.created))
 fill('metrics',metricCards(d))
 fill('metricInfo',d.watch.length?plural(d.watch.length,'Eintrag','Einträge')+' · mögliche und bestätigte Treffer zusammen, eindeutige CVEs':['Noch keine Produkte hinterlegt. ',h('a',{href:'#watchlist',text:'Watchlist anlegen'})])
 scanPanel(d)
 ticker($('tickerView'),d.ticker)
 newList(d)
 briefing(d)
}
function briefing(d){
 const b=d.briefing
 for(const a of document.querySelectorAll('a[href^="/briefing.pdf"]'))a.hidden=!b
 if(!b)return fill('briefing',h('p',{cls:'caption',text:'Das Briefing entsteht mit der ersten Aktualisierung.'}))
 const point=p=>h('li',null,p.text,p.url?[' ',link(p.source,p.url)]:null)
 fill('briefing',h('p',{cls:'caption',text:'Datenabruf '+stamp(b.data_to)+(Date.parse(b.data_to)-Date.parse(b.data_from)>864e5?', älteste Quelle '+stamp(b.data_from):'')+' · Text erzeugt '+stamp(b.created)+' nach festen Regeln'}),
  h('p',null,h('b',{text:'Stufe '+b.threat.level+'. '}),b.threat.reason),
  h('h3',{text:'Relevante Änderungen'}),h('ul',null,b.points.map(point)),
  h('h3',{text:'Betroffene Produkte aus der Watchlist'}),
  b.products.length?h('ul',null,b.products.map(p=>h('li',null,h('b',{text:p.name}),': '+num(p.confirmed)+' bestätigt, '+num(p.possible)+' möglich, '+num(p.kev)+' im KEV-Katalog'+(p.version?'':' · Version fehlt')))):h('p',{cls:'caption',text:'Keine Produkte hinterlegt.'}),
  h('h3',{text:'Priorisierte Updates'}),
  b.updates.length?h('ol',{cls:'steps'},b.updates.map((u,i)=>h('li',null,h('b',null,(i+1)+'. ',cveButton(u.id,u.title)),h('p',{cls:'caption',text:u.id+' · '+u.why}),
   u.products.length?h('p',{text:'Betrifft: '+u.products.join(', ')+(u.versions?' ('+u.versions+')':'')}):null,u.hosts?h('p',null,tag('Auf '+plural(u.hosts,'eigenem System','eigenen Systemen'),'red')):null,u.finding?h('p',{text:'Watchlist: '+u.finding}):null,h('p',null,h('b',{text:u.advice+'. '}),u.note?u.note+' ':'',link('Quelle: '+(u.url.split('/')[2]||''),u.url))))):h('p',{cls:'caption',text:'Keine Einträge mit erhöhter Priorität.'}),
  h('h3',{text:'Beobachtungspunkte'}),b.observe.length?h('ul',null,b.observe.map(point)):h('p',{cls:'caption',text:'Keine besonderen Beobachtungspunkte.'}))
}

// --- Ticker ---------------------------------------------------------------
const calm=matchMedia('(prefers-reduced-motion:reduce)')
let paused=localStorage.getItem('ticker')==='paused'
const tickerKeys=new WeakMap()
function ticker(view,items){
 const key=JSON.stringify([items.map(i=>i.id),calm.matches])
 if(tickerKeys.get(view)===key)return
 tickerKeys.set(view,key)
 const list=copy=>h('ul',copy?{'aria-hidden':'true',inert:true}:null,items.map(i=>h('li',null,
  h('small',{text:(i.at?new Date(i.at).toLocaleString('de-DE',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):date(i.day))+' · '+i.source}),h('a',{href:i.url,target:'_blank',rel:'noopener noreferrer',text:i.title}))))
 if(!items.length)return fill(view,h('p',{cls:'caption',style:'padding:0 14px',text:'Noch keine Meldungen.'}))
 const row=h('div',{cls:'tickerRow'},list(false),calm.matches?null:list(true))
 fill(view,row)
 if(!calm.matches){row.style.setProperty('--duration',Math.max(40,items.reduce((s,i)=>s+i.title.length,0)/9)+'s');row.classList.add('moving')}
 tickerState()
}
function tickerState(){
 document.body.classList.toggle('paused',paused)
 $('tickerToggle').textContent=paused?'Fortsetzen':'Pause'
 $('tickerToggle').hidden=calm.matches
}
$('tickerToggle').onclick=()=>{paused=!paused;localStorage.setItem('ticker',paused?'paused':'');tickerState()}
calm.onchange=()=>state&&render()

// --- Diagramme ------------------------------------------------------------
const dayList=(start,end)=>Array.from({length:Math.round((Date.parse(end)-Date.parse(start))/864e5)+1},(_,i)=>new Date(Date.parse(start)+864e5*i).toISOString().slice(0,10))
function trend(target,{daily,start,end,to,day,color,unit,pick}){
 // Gezeichnet wird in Einheiten zu 14 Punkt je rem. So wächst das Diagramm mit der Schrift.
 const el=$(target),unitSize=parseFloat(getComputedStyle(document.documentElement).fontSize)/14,w=el.clientWidth/unitSize
 if(!w)return
 const days=dayList(start,end),last=days.length-1,shown=day||days.indexOf(to)<0?last:days.indexOf(to),chosen=days.indexOf(day)
 const values=days.map(day=>daily[day]||0),max=Math.max(1,Math.ceil(Math.max(...values)/4))*4
 const left=49,x=i=>left+i*(w-left-20)/last,y=v=>174-155*v/max
 const points=values.slice(0,shown+1).map((v,i)=>x(i)+','+y(v)).join(' ')
 const dot=svg('g',{visibility:'hidden'},svg('path',{stroke:'var(--axis)',d:'M0 19V174'}),svg('circle',{r:5,fill:color,stroke:'var(--box)','stroke-width':2}))
 const ticks=Array.from({length:w<480?4:7},(_,i)=>Math.round(i*last/(w<480?3:6)))
 const chart=svg('svg',{viewBox:`0 0 ${w} 205`,role:'img','aria-label':'Tagesverlauf, '+num(values.reduce((a,b)=>a+b,0))+' '+unit},
  [0,1,2,3,4].map(i=>[svg('path',{stroke:'var(--gridline)',d:`M${left} ${y(max*i/4)}H${x(last)}`}),svg('text',{x:40,y:y(max*i/4)+4,'text-anchor':'end'},num(max*i/4))]),
  [...new Set(ticks)].map(i=>svg('text',{x:x(i),y:198,'text-anchor':'middle'},date(days[i]).slice(0,6))),
  chosen<0?null:svg('rect',{x:x(chosen)-6,y:19,width:12,height:155,rx:3,fill:color,opacity:.35}),
  svg('polygon',{points:`${left},174 ${points} ${x(shown)},174`,fill:color,opacity:.12}),
  svg('polyline',{points,stroke:color,'stroke-width':2,'stroke-linejoin':'round','stroke-linecap':'round',fill:'none'}),
  shown<last?svg('path',{stroke:'var(--muted)','stroke-width':1.5,'stroke-dasharray':'6 4',d:`M${x(shown)} 19V174`}):null,dot)
 const at=e=>Math.min(shown,Math.max(0,Math.round(((e.clientX-chart.getBoundingClientRect().left)/unitSize-left)*last/(w-left-20))))
 chart.onclick=e=>pick(days[at(e)])
 chart.onpointermove=e=>{
  const i=at(e)
  dot.setAttribute('transform',`translate(${x(i)} 0)`);dot.lastChild.setAttribute('cy',y(values[i]));dot.setAttribute('visibility','visible')
  tip(chart,e.clientX,e.clientY,num(values[i])+' '+unit+' · '+date(days[i]))
 }
 chart.onpointerleave=()=>{hideTip();dot.setAttribute('visibility','hidden')}
 const open=el.querySelector('details')?.open
 fill(el,chart,h('details',{open},h('summary',{text:'Als Tabelle'}),table(['Tag',unit],days.slice(0,shown+1).map((d,i)=>[date(d),num(values[i])]).reverse())))
}
function bars(target,rows,{pick,active,empty='Keine Daten in dieser Auswahl.',note}={}){
 const max=Math.max(1,...rows.map(r=>r[1]))
 fill(target,rows.length?rows.map(([name,n,extra])=>h('div',{cls:'bar'},h('div',{cls:'flex'},
  pick?h('button',{type:'button',cls:'linkish name',title:name,data:{key:name},'aria-pressed':String(active===name),onclick:()=>pick(name),text:(active===name?'✓ ':'')+name}):h('span',{cls:'name',title:name,text:name}),
  h('b',{cls:'right',text:num(n)}),extra?h('small',{text:extra}):null),h('div',{cls:'track'},h('div',{style:'width:'+100*n/max+'%'})))):h('p',{cls:'caption',text:empty}),note?h('p',{cls:'caption',text:note}):null)
}

// Säulen je Tag, gestapelt. Jede Säule ist mit Maus und Tastatur wählbar, die Pfeiltasten wechseln den Tag.
function columns(target,{days,series,chosen,pick,unit}){
 const el=$(target),unitSize=parseFloat(getComputedStyle(document.documentElement).fontSize)/14,w=el.clientWidth/unitSize,H=262,base=226,top=14,left=40
 if(!w)return
 const totals=days.map((_,i)=>series.reduce((a,s)=>a+s.values[i],0)),max=Math.max(1,Math.ceil(Math.max(...totals)/4))*4
 const step=(w-left-4)/days.length,bw=Math.min(24,Math.max(3,step-Math.max(2,step*.28))),y=v=>(base-top)*v/max
 const every=Math.ceil(46/step),start=Math.max(0,days.indexOf(chosen)<0?days.length-1:days.indexOf(chosen))
 const bars=days.map((day,i)=>{
  const x=left+i*step+(step-bw)/2,parts=[]
  let foot=base
  series.forEach((s,k)=>{
   const v=s.values[i]
   if(!v)return
   const height=Math.max(2,y(v)),last=!series.slice(k+1).some(o=>o.values[i]),r=last?Math.min(4,bw/2,height):0
   parts.push(svg('path',{d:`M${x} ${foot}V${foot-height+r}q0 ${-r} ${r} ${-r}H${x+bw-r}q${r} 0 ${r} ${r}V${foot}Z`,fill:s.color}))
   foot-=height+(last?0:2)
  })
  const text=date(day)+': '+series.map(s=>num(s.values[i])+(series.length>1?' '+s.name:' '+unit)).join(', ')
  const g=svg('g',{cls:'column'+(chosen&&chosen!==day?' dim':''),role:'button',tabindex:i===start?0:-1,'aria-label':text,'aria-pressed':String(chosen===day),data:{key:'tag '+day}},
   svg('rect',{cls:'hitArea',x:left+i*step,y:top,width:step,height:base-top}),parts)
  g.onclick=()=>pick(day)
  g.onkeydown=e=>{
   if(e.key==='Enter'||e.key===' '){e.preventDefault();return pick(day)}
   const to={ArrowLeft:i-1,ArrowRight:i+1,Home:0,End:days.length-1}[e.key]
   if(to===undefined||!bars[to])return
   e.preventDefault();g.setAttribute('tabindex',-1);bars[to].setAttribute('tabindex',0);bars[to].focus()
  }
  return hover(g,text)
 })
 const chart=svg('svg',{viewBox:`0 0 ${w} ${H}`,role:'group','aria-label':'Säulendiagramm je Tag, '+num(totals.reduce((a,b)=>a+b,0))+' '+unit},
  [0,1,2,3,4].map(i=>[svg('path',{stroke:'var(--gridline)',d:`M${left} ${base-y(max*i/4)}H${w}`}),svg('text',{x:left-8,y:base-y(max*i/4)+4,'text-anchor':'end'},num(max*i/4))]),
  bars,days.map((d,i)=>(days.length-1-i)%every?null:svg('text',{x:left+i*step+step/2,y:base+22,'text-anchor':'middle'},date(d).slice(0,6))))
 fill(el,h('div',{cls:'columnChart'},chart),h('details',null,h('summary',{text:'Als Tabelle'}),table(['Tag',...series.map(s=>s.name)],days.map((d,i)=>[date(d),...series.map(s=>num(s.values[i]))]).reverse())))
}

// --- Weltkarte ------------------------------------------------------------
const regions=new Intl.DisplayNames(['de'],{type:'region'})
const country=code=>{if(world[code])return world[code][0];try{return regions.of(code)}catch{return code}}
const views={}
function worldMap(target,{locations,color,selected,pick,unit,focus}){
 const el=$(target),view=views[target]??={x:0,y:0,k:1}
 const max=Math.max(1,...Object.values(locations)),shapes=[],marks=[]
 for(const [code,[label,,x,y,path]] of Object.entries(world)){
  const n=locations[code]||0,hit=n||code===selected?{code}:null
  const shape=svg('path',{d:path,data:hit,stroke:code===selected?'white':'var(--coast)','stroke-width':code===selected?2:1,'vector-effect':'non-scaling-stroke',fill:n?'var(--land-on)':'var(--land)'})
  shape.onpointermove=e=>tip(shape,e.clientX,e.clientY,label+' · '+num(n)+' '+unit)
  shape.onpointerleave=hideTip
  shapes.push(shape)
  if(n){
   const dot=svg('circle',{cx:x,cy:y,data:{code},fill:color,'fill-opacity':.85,stroke:'var(--dot)','stroke-width':2,'vector-effect':'non-scaling-stroke'})
   dot.size=4+Math.min(3*Math.sqrt(n),22*Math.sqrt(n/max))
   dot.onpointermove=shape.onpointermove;dot.onpointerleave=hideTip
   marks.push([n,dot])
  }
 }
 marks.sort((a,b)=>b[0]-a[0])
 const map=svg('svg',{role:'img','aria-label':'Weltkarte: '+num(Object.keys(locations).length)+' Länder, Werte stehen in der Liste daneben'},shapes,marks.map(m=>m[1]))
 const apply=()=>{
  view.k=Math.min(12,Math.max(1,view.k))
  const w=1080/view.k,t=440/view.k
  view.x=Math.min(1080-w,Math.max(0,view.x));view.y=Math.min(440-t,Math.max(0,view.y))
  map.setAttribute('viewBox',[view.x,view.y,w,t].join(' '))
  map.style.touchAction=view.k>1?'none':'pan-y'
  for(const [,dot] of marks)dot.setAttribute('r',dot.size/Math.sqrt(view.k))
 }
 const zoom=(f,px=.5,py=.5)=>{const w=1080/view.k,t=440/view.k,k=Math.min(12,Math.max(1,view.k*f));view.x+=w*px-1080/k*px;view.y+=t*py-440/k*py;view.k=k;apply()}
 let drag=null,moved=false
 map.onpointerdown=e=>{if(e.button===0){drag={x:e.clientX,y:e.clientY,vx:view.x,vy:view.y};moved=false}}
 map.onpointermove=e=>{
  if(!drag||view.k===1)return
  if(!moved&&Math.hypot(e.clientX-drag.x,e.clientY-drag.y)<5)return
  if(!moved){moved=true;map.setPointerCapture(e.pointerId);map.classList.add('drag');hideTip()}
  const f=1080/view.k/map.clientWidth
  view.x=drag.vx-(e.clientX-drag.x)*f;view.y=drag.vy-(e.clientY-drag.y)*f;apply()
 }
 map.onpointerup=map.onpointercancel=()=>{drag=null;map.classList.remove('drag')}
 // Nur mit Strg/⌘ oder Zoomgeste, damit normales Scrollen der Seite erhalten bleibt.
 map.addEventListener('wheel',e=>{if(!e.ctrlKey&&!e.metaKey)return;e.preventDefault();const r=map.getBoundingClientRect();zoom(Math.exp(-e.deltaY*.01),(e.clientX-r.left)/r.width,(e.clientY-r.top)/r.height)},{passive:false})
 map.onclick=e=>{if(moved){moved=false;return}const hit=e.target.closest('[data-code]');if(hit)pick(hit.dataset.code)}
 apply()
 const focused=el.contains(document.activeElement)?document.activeElement.getAttribute('aria-label'):''
 const zoomBox=h('div',{cls:'zoom'},h('button',{type:'button','aria-label':'Karte vergrößern',onclick:()=>zoom(1.6),text:'+'}),h('button',{type:'button','aria-label':'Karte verkleinern',onclick:()=>zoom(1/1.6),text:'−'}),h('button',{type:'button','aria-label':'Karte zurücksetzen',onclick:()=>{Object.assign(view,{x:0,y:0,k:1});apply()},text:'⟲'}))
 fill(el,map,zoomBox)
 // Beim Aufschlüsseln fährt die Karte zum gewählten Land, aber nur einmal. Danach gehört der Ausschnitt dem Nutzer.
 if(focus!==undefined&&view.focus!==focus){
  view.focus=focus
  const b=focus?shapes.find(p=>p.dataset.code===focus)?.getBBox():null
  if(b){view.k=Math.min(8,Math.max(1.6,Math.min(1080/(b.width*2.6),440/(b.height*2.6))));view.x=b.x+b.width/2-540/view.k;view.y=b.y+b.height/2-220/view.k}
  else Object.assign(view,{x:0,y:0,k:1})
  apply()
 }
 if(focused)el.querySelector('[aria-label="'+focused+'"]')?.focus()
}
function ranking(target,locations,selected,pick){
 const rows=Object.entries(locations).sort((a,b)=>b[1]-a[1])
 fill(target,rows.length?rows.map(([code,n],i)=>h('button',{type:'button',data:{key:code},'aria-pressed':String(selected===code),onclick:()=>pick(code)},h('span',{text:String(i+1).padStart(2,'0')}),country(code),h('strong',{cls:'right',text:num(n)}))):h('p',{cls:'caption',text:'Keine Länder in dieser Auswahl.'}))
}

// --- Zeitraum -------------------------------------------------------------
const PRESETS=[['Heute',{day:'heute'}],['Gestern',{day:'gestern'}],['7 Tage',{days:'7'}],['14 Tage',{days:'14'}],['30 Tage',{days:'30'}]]
function picker(target,reload){
 let mode={days:'30'},before=mode,shown=''
 const same=(a,b)=>a.day===b.day&&a.days===b.days
 const buttons=PRESETS.map(([text,value])=>h('button',{type:'button',text,onclick:()=>choose(value)}))
 const input=h('input',{type:'date'})
 const show=()=>{buttons.forEach((b,i)=>b.setAttribute('aria-pressed',String(same(mode,PRESETS[i][1]))));input.value=shown}
 const choose=value=>{set(value);reload()}
 const set=value=>{if(!mode.day)before=mode;mode=value;shown=value.day?.includes('-')?value.day:'';show()}
 // Während des Tippens entstehen kurz ungültige Daten. Sie werden beim Verlassen des Feldes verworfen.
 input.onchange=()=>{if(!input.value)choose(before);else if(input.checkValidity())choose({day:input.value})}
 input.onblur=show
 fill(target,h('div',{cls:'segments'},buttons),h('label',null,'Einzelner Tag ',input))
 show()
 return {
  params:()=>mode,set,isDay:()=>!!mode.day,
  toggle:day=>choose(day===shown?before:{day}),
  reset:()=>set({days:'30'}),
  sync(d){
   input.max=d.end;input.min=new Date(Date.parse(d.end)-29*864e5).toISOString().slice(0,10)
   shown=d.day||''
   if(document.activeElement!==input)show()
  }}
}

// --- Zeitregler -----------------------------------------------------------
function slider(target,days,reload){
 let range=[],timer=null
 const input=h('input',{type:'range',min:0,step:1,'aria-label':'Stand bis Tag'}),out=h('output'),button=h('button',{type:'button',text:'▶ Verlauf'})
 fill(target,button,input,out)
 const label=()=>{const d=range[input.value],end=+input.value===range.length-1;out.textContent=end?'Bis heute, '+date(d):'Bis '+date(d);input.setAttribute('aria-valuetext',out.textContent)}
 const stop=()=>{clearTimeout(timer);timer=null;button.textContent='▶ Verlauf'}
 let wait
 input.oninput=()=>{stop();label();clearTimeout(wait);wait=setTimeout(()=>reload(),120)}
 const step=async()=>{
  if(!timer)return
  if(+input.value>=range.length-1)return stop()
  const own=timer
  input.value=+input.value+1;label();await reload()
  if(timer===own)timer=setTimeout(step,450)
 }
 button.onclick=async()=>{
  if(timer)return stop()
  if(+input.value>=range.length-1)input.value=0
  label();button.textContent='❚❚ Anhalten';timer=setTimeout(step,450);await reload()
 }
 return {
  value:()=>range.length&&+input.value<range.length-1?range[input.value]:'',
  reset:()=>{stop();clearTimeout(wait);input.value=range.length-1;if(range.length)label()},
  sync(start,end){
   const next=dayList(start,end)
   if(next[0]===range[0]&&next.at(-1)===range.at(-1))return
   const atEnd=!range.length||+input.value===range.length-1,old=range[input.value]
   range=next;input.max=range.length-1;input.value=atEnd||!range.includes(old)?range.length-1:range.indexOf(old);label()
  },stop}
}

// --- Meldungen ------------------------------------------------------------
const LABELS=['Alle CVEs','Ausgenutzt','Kritisch','Ransomware','Berichte','Sicherheitshinweise'],KEYS=['all','kev','critical','ransom','news','advisory']
const NOTES=['In der Auswahl','CISA bestätigt','CVSS ≥ 9,0','KEV mit Ransomware','Artikel im Zeitraum','Hersteller und Behörden']
const COLORS=['#338ced','#e76624','#d28e05','#9887ef','#00a888','#e24d8b']
const FIELDS=['country','topic','sector','source','severity','score','epss','kev','patch','watch','scan','newness','sort','layer']
let filter=4,offset=0,shown=0,seq=0,timer,vendorFilter='',current
const line=slider('timeline','days',()=>load(true))
const range=picker('range',()=>{line.reset();return load(true)})
const LAYERS={mention:['Länder in den Schlagzeilen','Erkannte Ländernennungen in Titeln · kein Nachweis für Angriffsorte','Artikel','var(--mention)'],
 incident:['Belegte Vorfallsorte','Ransomware-Vorfälle mit öffentlichem Bericht, Land laut Quelle · nur der Zeitraum filtert, Auswahl öffnet den Radar','Vorfälle','#e76624'],
 origin:['Zugeschriebene Herkunft','Formulierungen wie „Russian hackers“ in Titeln · Zuschreibung, kein Beweis','Artikel','#338ced']}
for(const id of FIELDS)$(id).onchange=()=>{if(id==='layer')$('country').value='';load(true)}
function resetFilters(){
 for(const id of FIELDS)$(id).selectedIndex=0
 $('search').value='';vendorFilter='';range.reset();line.reset()
}
function choose(code){
 if($('layer').value==='incident'){
  for(const id of R)$(id).selectedIndex=0
  $('rSearch').value='';rRange.set(range.params());rLine.reset()
  if(!$('rCountry').querySelector('[value="'+code+'"]'))$('rCountry').add(new Option(country(code),code))
  $('rCountry').value=code;$('rStatus').value='belegt';location.hash='ransomware';return
 }
 $('country').value=$('country').value===code?'':code;load(true)
}
async function load(reset=false){
 if(reset)offset=0
 const token=++seq,kind=KEYS[filter],group=kind==='news'?'news':kind==='advisory'?'advisory':'cve'
 for(const el of document.querySelectorAll('#tools [data-for]')){el.hidden=!el.dataset.for.split(' ').includes(group);if(el.tagName==='OPTION')el.disabled=el.hidden}
 if(!state?.tenable.active){$('scan').hidden=true;if(state)$('scan').value=''}
 if(group!=='cve'&&$('watch').value==='excluded')$('watch').value=''
 // Alle Filter mitsenden: Der Server wendet jeden auf seine Gruppe an, damit die Kacheln zu den Listen passen.
 const params={filter:kind,q:$('search').value,page:offset,vendor:vendorFilter,...range.params(),to:range.isDay()?'':line.value()}
 for(const id of FIELDS)params[id==='newness'?'state':id]=$(id).value
 $('prev').disabled=$('next').disabled=true
 try{
  const d=await get('/data',params)
  if(token!==seq)return
  if(progress(d))refreshOverview()
  shown=offset
  if(offset&&offset*30>=d.total){offset=Math.max(0,Math.ceil(d.total/30)-1);return load()}
  range.sync(d);$('timeline').hidden=!!d.day
  if(!d.day)line.sync(d.start,d.end)
  current=d;stampLine()
  const news=group==='news'
  $('mapPanel').hidden=$('topicPanel').hidden=!news
  $('vendorNote').hidden=!vendorFilter||group!=='cve'
  fill('vendorNote','Hersteller: ',h('b',{text:vendorFilter}),' ',h('button',{type:'button',cls:'linkish',onclick:()=>{vendorFilter='';load(true)},text:'Filter entfernen'}))
  if(news){
   options('source','Alle Medien',d.publishers);options('sector','Alle Branchen',d.all_sectors)
   mapView(d)
   $('topicCount').textContent=num(d.counts[4])+' Artikel · automatisch zugeordnet'
   bars('topics',Object.entries(d.topics),{pick:t=>{$('topic').value=$('topic').value===t?'':t;load(true)},active:$('topic').value})
  }else if(group==='advisory')options('source','Alle Quellen',['BSI / CERT-Bund','CERT-EU','CERT.at','Cisco','Fortinet','GitHub Advisories'])
  drawTrend()
  fill('cards',LABELS.map((l,i)=>h('button',{type:'button',data:{key:KEYS[i]},cls:filter===i?'active':'',style:'--tone:'+COLORS[i],'aria-pressed':String(filter===i),onclick:()=>{filter=i;$('source').value='';load(true)}},h('span',{text:l}),h('strong',{text:num(i===5?d.advisory_count:d.counts[i])}),h('small',{text:NOTES[i]}))))
  $('list').textContent=LABELS[filter]
  $('brief').textContent=news?'Das Datum zeigt die Veröffentlichung. Mehrere Artikel können denselben Vorfall beschreiben.':group==='advisory'?'Das Datum zeigt die letzte Aktualisierung des Hinweises.':
   'Schwere (CVSS), Prognose (EPSS) und bestätigte Ausnutzung (KEV) sind getrennte Bewertungen. In der Auswahl sind '+num(d.counts[1])+' CVEs mit bestätigter Ausnutzung, davon '+num(d.counts[3])+' mit Ransomware-Bezug.'+(d.epss_day?' EPSS-Bewertung vom '+date(d.epss_day)+'.':'')
  const rows=d.rows.map(news?articleRow:group==='advisory'?advisoryRow:cveRow)
  $('rows').className='grid '+(group==='cve'?'cve':'article')
  fill('rows',group==='cve'?h('div',{cls:'row head','aria-hidden':'true'},['CVE-ID','Schwachstelle','CVSS','EPSS','CISA KEV'].map(t=>h('span',{text:t})),h('span',{cls:'patch',text:'Update'}),h('span',{text:'Datum'})):null,rows.length?rows:h('p',{cls:'empty',text:d.day?'Am '+date(d.day)+' gibt es keine Treffer in dieser Auswahl.':'Keine Treffer in dieser Auswahl.'}))
  $('total').textContent=d.total?num(offset*30+1)+'–'+num(offset*30+d.rows.length)+' von '+num(d.total):'Keine Treffer'
  $('prev').disabled=!offset;$('next').disabled=(offset+1)*30>=d.total
 }catch(e){if(token===seq){offset=shown;$('prev').disabled=!offset;$('next').disabled=false;fail(e)}}
}
function options(id,all,values){
 const old=$(id).value
 $(id).replaceChildren(new Option(all,''),...[...new Set([...values,...(old?[old]:[])])].map(v=>new Option(v,v)))
 $(id).value=old
}
function drawTrend(){
 if(!current)return
 const unit=filter===4?'Artikel':filter===5?'Hinweise':'CVEs'
 $('chartTitle').textContent=LABELS[filter]+' im Zeitverlauf'
 $('legend').textContent=num(current.total)+' '+unit+' · '+(filter===4?'Veröffentlichung':filter===5?'letzte Aktualisierung':'Veröffentlichung oder KEV-Aufnahme')+(current.day?' · zweiter Klick auf den Tag hebt die Auswahl auf':' · Klick auf einen Tag zeigt nur diesen')
 trend('trend',{...current,color:COLORS[filter],unit,pick:range.toggle})
}
function mapView(d){
 const [title,caption,unit,color]=LAYERS[$('layer').value],selected=$('country').value
 $('mapTitle').textContent=title;$('mapCaption').textContent=caption
 $('mapInfo').textContent=plural(Object.keys(d.locations).length,'Land','Länder')+' · Zählung in '+unit+($('layer').value==='incident'?'n':'n, Mehrfachnennungen möglich')
 worldMap('map',{locations:d.locations,color,unit,selected,pick:choose})
 ranking('rank',d.locations,selected,choose)
 const c=d.country_info
 fill('countryInfo',c?[h('b',{text:country(selected)}),h('dl',null,[['Artikel mit Nennung',c.mentions],['Artikel mit Herkunftszuschreibung',c.origins],['Vorfälle mit Medienbericht',c.reported],['Unbestätigte Behauptungen',c.claimed]].map(([t,n])=>[h('dt',{text:t}),h('dd',{text:num(n)})])),d.day?null:spark(c,d)]:null)
}
function spark(c,d){
 const days=dayList(d.start,d.end),total=days.map(x=>(c.daily[x]||0)+(c.incident_daily[x]||0)),max=Math.max(1,...total)
 return h('div',null,h('small',{text:'Verlauf: Nennungen und Vorfälle je Tag'}),svg('svg',{viewBox:'0 0 300 44',style:'width:100%;display:block',role:'img','aria-label':'Höchster Tageswert '+max},total.map((v,i)=>hover(svg('g',null,svg('rect',{x:i*300/days.length,y:0,width:300/days.length,height:44,fill:'transparent'}),svg('rect',{x:i*300/days.length+1,y:42-40*v/max,width:Math.min(24,300/days.length-2),height:40*v/max+(v?1:0),rx:1.5,fill:'#338ced'})),num(v)+' · '+date(days[i])))))
}
const cveRow=r=>h('button',{type:'button',cls:'row',onclick:()=>showCve(r.id)},h('span',{cls:'id',text:r.id}),h('span',{cls:'title'},h('span',{cls:'cut',text:r.title||r.name||r.description||'Keine Beschreibung'}),badges(r)),
 h('span',{data:{label:'CVSS'}},h('span',{cls:'tag '+(r.score>=9?'red':r.score>=7?'orange':'plain'),'aria-label':'CVSS '+cvss(r.score),text:cvss(r.score)})),h('span',{data:{label:'EPSS'},'aria-label':'EPSS '+percent(r.epss),title:r.epss_day?'Bewertung vom '+date(r.epss_day):null,text:percent(r.epss)}),
 h('span',{data:{label:'KEV'}},r.added?tag(r.ransom?'Ransomware':'Ausgenutzt',r.ransom?'purple':'red'):'–'),h('span',{cls:'patch',data:{label:'Update'}},r.patch===1?tag('Update','green'):r.patch===2?tag('Workaround'):r.patch===3?h('small',{text:'Nur Hinweis'}):h('small',{text:'–'})),h('time',{text:date(r.added||r.pub)}))
const articleRow=r=>h('button',{type:'button',cls:'row article',onclick:()=>showArticle(r)},h('span',null,tag(r.topic)),h('span',{cls:'title'},h('b',{text:r.title}),h('br'),h('small',{text:[r.sector==='Unbekannt'?'':r.sector,...r.codes.map(country)].filter(Boolean).join(' · ')+' '}),badges(r)),h('small',{text:r.source}),h('time',{text:r.published?new Date(r.published).toLocaleString('de-DE',{day:'2-digit',month:'2-digit',year:'2-digit',hour:'2-digit',minute:'2-digit'}):date(r.day)}))
const TONE={kritisch:'red',hoch:'orange'}
const advisoryRow=r=>h('button',{type:'button',cls:'row article',onclick:()=>showAdvisory(r)},h('span',null,tag(r.severity||'ohne Stufe',TONE[r.severity]||'plain')),h('span',{cls:'title'},h('b',{text:r.title}),h('br'),h('small',{text:r.id+(r.cves.length?' · '+plural(r.cves.length,'CVE','CVEs'):'')+' '}),badges(r),r.unpatched?tag('Ohne Update','red'):null),h('small',{text:r.source}),h('time',{text:date(r.updated)}))
$('search').oninput=()=>{clearTimeout(timer);timer=setTimeout(()=>load(true),350)}
$('reset').onclick=()=>{resetFilters();load(true)}
for(const [id,by] of [['next',1],['prev',-1]])$(id).onclick=async()=>{offset=Math.max(0,offset+by);await load();$('list').scrollIntoView({block:'start'});$('list').focus({preventScroll:true})}

// --- Einzelansicht --------------------------------------------------------
if(!('closedBy' in HTMLDialogElement.prototype)){
 const outside=e=>{const r=$('detail').getBoundingClientRect();return e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom}
 let pressed=false
 $('detail').addEventListener('pointerdown',e=>{pressed=outside(e)})
 $('detail').addEventListener('pointerup',e=>{if(pressed&&outside(e))$('detail').close()})
}
// Eine späte Antwort darf keinen neueren Dialog ersetzen und keinen geschlossenen wieder öffnen.
let dSeq=0
$('detail').addEventListener('close',()=>{dSeq++})
function dialog(title,...content){
 dSeq++
 fill('info',h('h1',{id:'detailTitle',text:title}),content)
 if(!$('detail').open)$('detail').showModal()
 $('detail').scrollTop=0
}
function showArticle(r){
 dialog(r.title,h('p',{cls:'caption',text:r.source+' · '+(r.published?stamp(r.published):date(r.day))}),badges(r),h('h3',{text:'Thema und Branche'}),h('p',{text:r.topic+' · Branche: '+r.sector}),
  h('h3',{text:'Erkannte Länder'}),h('p',{text:r.codes.map(country).join(', ')||'Keine Nennung erkannt'}),r.origins.length?[h('h3',{text:'Zugeschriebene Herkunft'}),h('p',{text:r.origins.map(country).join(', ')})]:null,
  h('p',{cls:'caption',text:'Das Datum bezieht sich auf die Veröffentlichung. Thema, Branche und Länder sind automatisch aus der Überschrift abgeleitet.'}),h('p',null,link('Originalartikel lesen',r.url)))
}
function showAdvisory(r){
 dialog(r.title,h('p',{cls:'caption',text:r.source+' · '+r.id+' · aktualisiert '+date(r.updated)}),h('p',{cls:'tags'},tag(r.severity||'ohne Stufe',TONE[r.severity]||'plain'),r.unpatched?tag('Ohne Update','red'):null,badges(r)),h('p',{text:r.summary}),
  r.cves.length?[h('h3',{text:'Enthaltene CVEs'}),h('p',{cls:'flex'},r.cves.slice(0,60).map(id=>cveButton(id)),r.cves.length>60?h('small',{text:'und '+num(r.cves.length-60)+' weitere'}):null)]:h('p',{cls:'caption',text:'Keine CVE-Zuordnung in der Quelle gefunden.'}),h('p',null,link('Hinweis öffnen',r.url)))
}
async function showCve(id){
 const token=++dSeq,own=()=>state?.tenable.active?[h('h3',{text:'Betroffene eigene Systeme'}),systemsOf(id)]:null
 let r
 try{r=await get('/cve',{id})}catch(e){return token===dSeq&&dialog(id,h('p',{text:e.message==='CVE nicht im Zeitraum'?'Diese CVE liegt außerhalb der gespeicherten 30 Tage.':e.message}),h('p',null,link('In der NVD öffnen','https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(id))),own())}
 if(token!==dSeq)return
 const kinds=(k,title,empty)=>{const list=r.actions.filter(a=>a.kind===k);return list.length?[h('h3',{text:title}),h('ul',null,list.slice(0,12).map(a=>h('li',null,a.text+' ',link(a.source,a.url))))]:empty?[h('h3',{text:title}),h('p',{cls:'caption',text:empty})]:null}
 const key=encodeURIComponent(r.id)
 dialog(r.title||r.name||r.id,h('p',{cls:'caption',text:r.id+' · veröffentlicht '+date(r.pub)}),r.changes.length?h('p',{cls:'tags'},r.changes.map(c=>tag((c.state==='new'?'Neu in ':'Geändert in ')+nameOf(c.source),c.state==='new'?'green':''))):null,
  h('div',{cls:'ratings'},h('div',null,h('small',{text:'Technische Schwere'}),h('strong',{text:cvss(r.score)}),h('small',{text:'CVSS-Basiswert, höchstens 10'})),
   h('div',null,h('small',{text:'Prognose'}),h('strong',{text:percent(r.epss)}),h('small',{text:r.epss==null?'Kein EPSS-Wert vorhanden':'EPSS, Ausnutzung in 30 Tagen. Höher als '+num(Math.floor(r.percentile*100))+' % aller CVEs. Bewertung vom '+date(r.epss_day)})),
   h('div',null,h('small',{text:'Bestätigte Ausnutzung'}),h('strong',{text:r.added?'Ja':'Nicht gelistet'}),h('small',{text:r.added?'CISA KEV seit '+date(r.added)+(r.ransom?', mit Ransomware':''):'Kein Eintrag im CISA-KEV-Katalog'}))),
  h('p',{text:r.summary||r.description||'Keine Beschreibung'}),
  r.matches.length?[h('h3',{text:'Abgleich mit deiner Watchlist'}),h('ul',null,r.matches.map(m=>h('li',null,h('b',{text:[m.vendor,m.product,m.version].filter(Boolean).join(' ')+' '}),tag(...WATCH[m.status]),' '+m.reason)))]:null,
  r.hosts?own():null,
  h('h3',{text:'Betroffene Versionen'}),r.versions.length?table(['Hersteller','Produkt','Betroffen'],r.versions.slice(0,25).map(v=>[v.vendor||'–',v.product,v.ranges||'Keine Angabe'])):h('p',{cls:'caption',text:'Die Quellen nennen keine Versionen.'}),r.versions.length>25?h('p',{cls:'caption',text:num(r.versions.length-25)+' weitere Produkte im CVE-Eintrag'}):null,
  kinds('update','Verfügbare Updates','Kein Update dokumentiert. Das schließt ein Update nicht aus.'),kinds('workaround','Übergangsmaßnahmen'),kinds('advisory','Herstellerhinweise'),kinds('note','Angaben des Herstellers zur Behebung'),
  r.added?[h('h3',{text:'CISA-Empfehlung'}),h('p',{text:r.action})]:null,
  r.flags.length?[h('h3',{text:'Hinweise auf Ausnutzung'}),h('ul',null,r.flags.map(f=>h('li',null,f.text+' ',link(f.source,f.url))))]:null,
  r.advisories.length?[h('h3',{text:'Sicherheitshinweise'}),h('ul',null,r.advisories.map(a=>h('li',null,a.title+' ',link(a.source,a.url))))]:null,
  r.reports.length?[h('h3',{text:'Berichte'}),h('ul',null,r.reports.map(a=>h('li',null,a.title+' ',link(a.source,a.url))))]:null,
  h('p',{cls:'flex'},r.added?link('CISA','https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext='+key):null,link('NVD','https://nvd.nist.gov/vuln/detail/'+key),link('CVE.org','https://www.cve.org/CVERecord?id='+key)))
}

// --- Ransomware-Radar -----------------------------------------------------
const R=['rGroup','rSector','rCountry','rStatus','rNew'],STATUS={behauptet:['Unbestätigte Behauptung','orange'],berichtet:['Medienbericht vorhanden',''],bestaetigt:['Laut Bericht bestätigt','red']}
let rOffset=0,rShown=0,rSeq=0,rTimer,rCurrent
const rLine=slider('rTimeline','rDays',()=>loadRansom(true))
const rRange=picker('rRange',()=>{rLine.reset();return loadRansom(true)})
for(const id of R)$(id).onchange=()=>loadRansom(true)
const pickCountry=code=>{$('rCountry').value=$('rCountry').value===code?'':code;loadRansom(true)}
function facet(id,all,rows,label=v=>v,extra=[]){
 const old=$(id).value
 $(id).replaceChildren(new Option(all,''),...extra,...rows.map(([v,n])=>new Option(label(v)+' ('+num(n)+')',v)))
 if(old&&![...$(id).options].some(o=>o.value===old))$(id).add(new Option(label(old)+' (0)',old))
 $(id).value=old
}
async function loadRansom(reset=false){
 if(reset)rOffset=0
 const token=++rSeq
 $('rPrev').disabled=$('rNext').disabled=true
 try{
  const d=await get('/ransomware',{...rRange.params(),group:$('rGroup').value,sector:$('rSector').value,country:$('rCountry').value,status:$('rStatus').value,state:$('rNew').value,q:$('rSearch').value,page:rOffset,to:rRange.isDay()?'':rLine.value()})
  if(token!==rSeq)return
  rShown=rOffset
  if(rOffset&&rOffset*30>=d.total){rOffset=Math.max(0,Math.ceil(d.total/30)-1);return loadRansom()}
  rCurrent=d;rRange.sync(d);$('rTimeline').hidden=!!d.day
  if(!d.day)rLine.sync(d.start,d.end)
  stampLine()
  facet('rGroup','Alle Gruppen',d.facets.groups);facet('rSector','Alle Branchen',d.facets.sectors);facet('rCountry','Alle Länder',d.facets.countries,country,[new Option('Ohne Angabe','none')])
  worldMap('rMap',{locations:d.locations,color:'#9887ef',unit:'Vorfälle',selected:$('rCountry').value,pick:pickCountry})
  ranking('rRank',d.locations,$('rCountry').value,pickCountry)
  $('rMapInfo').textContent=num(d.located)+' von '+num(d.total)+' Vorfällen mit Länderangabe'
  $('rLegend').textContent=plural(d.total,'Vorfall','Vorfälle')+' · letzter bekannter Meldetag'+(d.day?' · zweiter Klick auf den Tag hebt die Auswahl auf':' · Klick auf einen Tag zeigt nur diesen')
  drawRansom()
  bars('rGroups',d.groups,{pick:g=>{$('rGroup').value=$('rGroup').value===g?'':g;loadRansom(true)},active:$('rGroup').value})
  bars('rSectors',d.sectors,{pick:s=>{$('rSector').value=$('rSector').value===s?'':s;loadRansom(true)},active:$('rSector').value})
  const s=d.statuses
  $('rInfo').textContent=plural(d.total,'Vorfall','Vorfälle')+' aus '+plural(d.sources,'Einzelmeldung','Einzelmeldungen')+' gebündelt: '+num(s.behauptet)+' unbestätigt, '+num(s.berichtet)+' mit Medienbericht, '+num(s.bestaetigt)+' laut Bericht bestätigt.'
  $('rRows').className='grid article'
  fill('rRows',d.rows.length?d.rows.map(incidentRow):h('p',{cls:'empty',text:d.day?'Am '+date(d.day)+' gibt es keine Vorfälle in dieser Auswahl.':'Keine Vorfälle in dieser Auswahl.'}))
  $('rTotal').textContent=d.total?num(rOffset*30+1)+'–'+num(rOffset*30+d.rows.length)+' von '+num(d.total):'Keine Treffer'
  $('rPrev').disabled=!rOffset;$('rNext').disabled=(rOffset+1)*30>=d.total
 }catch(e){if(token===rSeq){rOffset=rShown;$('rPrev').disabled=!rOffset;$('rNext').disabled=false;fail(e)}}
}
const incidentRow=i=>h('button',{type:'button',cls:'row article',onclick:()=>showIncident(i)},h('span',null,h('small',{text:i.groups.join(', ')||'Gruppe unbekannt'})),h('span',{cls:'title'},h('b',{text:i.victim}),h('br'),h('small',{text:[i.sector==='Unbekannt'?'Branche unbekannt':i.sector,i.country?country(i.country):'Land unbekannt',plural(i.sources.length+i.reports.length,'Quelle','Quellen')].join(' · ')+' '}),badges(i)),tag(...STATUS[i.status]),h('time',{text:date(i.day)}))
function drawRansom(){if(rCurrent)trend('rTrend',{...rCurrent,color:'#9887ef',unit:'Vorfälle',pick:rRange.toggle})}
function showIncident(i){
 dialog(i.victim,h('p',{cls:'tags'},tag(...STATUS[i.status])),i.status==='behauptet'?h('p',{text:'Bisher ist das nur eine Behauptung der Gruppe. Lagebild hat keinen unabhängigen Bericht zugeordnet.'}):h('p',{text:i.status==='bestaetigt'?'Mindestens eine Überschrift spricht von einer Bestätigung. Bitte im Artikel prüfen.':'Es gibt einen öffentlichen Bericht. Er kann sich auf die Behauptung der Gruppe stützen.'}),
  table(['Angabe','Wert'],[['Gruppe',i.groups.join(', ')||'Unbekannt'],['Branche',i.sector],['Land',i.country?country(i.country)+' ('+i.country_origin+')':'Unbekannt'],['Zeitraum der Meldungen',date(i.first)+(i.first===i.day?'':' – '+date(i.day))]]),
  i.sources.length?[h('h3',{text:'Einträge aus Leak-Beobachtung'}),h('ul',null,i.sources.map(s=>h('li',null,date(s.day)+' · '+s.group+' · ',link(s.name,s.url),s.press?[' · ',link('Bericht',s.press)]:null)))]:null,
  i.reports.length?[h('h3',{text:'Medienberichte'}),h('ul',null,i.reports.map(r=>h('li',null,date(r.day)+' · '+r.title+' ',link(r.source,r.url))))]:null)
}
$('rSearch').oninput=()=>{clearTimeout(rTimer);rTimer=setTimeout(()=>loadRansom(true),350)}
$('rReset').onclick=()=>{for(const id of R)$(id).selectedIndex=0;$('rSearch').value='';rRange.reset();rLine.reset();loadRansom(true)}
for(const [id,by] of [['rNext',1],['rPrev',-1]])$(id).onclick=async()=>{rOffset=Math.max(0,rOffset+by);await loadRansom();$('rList').scrollIntoView({block:'start'});$('rList').focus({preventScroll:true})}

// --- Auswertung -----------------------------------------------------------
const RAMP=[0,1,2,3,4,5].map(i=>'var(--r'+i+')')
let heatPick=''
function analysisPage(d){
 const m=d.heatmap,out=h('p',{role:'status',text:'Kein Feld ausgewählt.'})
 const cells=m.rows.map(r=>{
  const max=Math.max(1,...r.values)
  return [h('span',{cls:'name',text:r.name}),r.values.map((v,i)=>{
   const text=num(v)+' · '+r.name+' · '+date(m.days[i])
   const key=r.name+' '+m.days[i],show=()=>fill(out,h('b',{text:num(v)}),' · '+r.name+' am '+date(m.days[i])+' · Zeilenhöchstwert '+num(max===1&&!Math.max(...r.values)?0:max))
   if(heatPick===key)show()
   return hover(h('button',{type:'button',data:{key},'aria-label':text,'aria-pressed':String(heatPick===key),style:'background:'+RAMP[v?Math.max(1,Math.ceil(5*v/max)):0],onclick:e=>{for(const b of e.target.parentNode.querySelectorAll('[aria-pressed=true]'))b.setAttribute('aria-pressed','false');e.target.setAttribute('aria-pressed','true');heatPick=key;show()}}),text)
  })]
 })
 fill('heatmap',h('div',{cls:'scroll'},h('div',{cls:'heat'},h('span'),m.days.map((day,i)=>h('span',{text:i%5===0||i===29?date(day).slice(0,5):''})),cells)),
  h('div',{cls:'scale'},'0 ',RAMP.map(c=>h('i',{style:'background:'+c})),' Zeilenhöchstwert'),out,h('details',null,h('summary',{text:'Als Tabelle'}),table(['Tag',...m.rows.map(r=>r.name)],m.days.map((day,i)=>[date(day),...m.rows.map(r=>num(r.values[i]))]).reverse())))
 $('vendorInfo').textContent='Eindeutige CVEs mit CVSS ab 9,0 aus 30 Tagen. Die Anzahl allein sagt nichts über die Sicherheit eines Herstellers. Sie hängt auch von Produktzahl und Meldepraxis ab. Bei '+num(d.vendors_missing)+' von '+num(d.critical)+' CVEs fehlt der Hersteller.'
 bars('vendors',d.vendors.map(v=>[v.vendor,v.count,v.kev?num(v.kev)+' im KEV':'']),{pick:v=>openList('all',{score:'9'},v)})
 get('/data',{filter:'news'}).then(n=>bars('sectors',Object.entries(n.sectors).sort((a,b)=>(a[0]==='Unbekannt')-(b[0]==='Unbekannt')||b[1]-a[1]),{pick:s=>{options('sector','Alle Branchen',[s]);openList('news',{});$('sector').value=s;load(true)}})).catch(fail)
 fill('breaches',d.breaches.length?table(['Dienst','Aufgenommen','Vorfall','Konten','Betroffene Daten','Status'],d.breaches.map(b=>[[link(b.title,b.url),h('br'),h('small',{text:b.domain+' '}),badges(b)],date(b.added),date(b.happened),num(b.accounts),b.data,[tag(b.status==='bestätigt'?'Bestätigt':b.status==='erfunden'?'Vermutlich erfunden':'Nicht bestätigt',b.status==='bestätigt'?'green':'orange'),b.kind?[h('br'),h('small',{text:b.kind})]:null]])):h('p',{cls:'caption',text:'Im Zeitraum wurden keine Datenpannen aufgenommen.'}))
 fill('zerodays',d.zero_days.length?table(['Schwachstelle','Veröffentlicht','CVSS','EPSS','Beleg','Update'],d.zero_days.map(z=>[[cveButton(z.id,z.title),h('br'),h('small',{text:z.id+' '}),badges(z)],date(z.pub),cvss(z.score),percent(z.epss),h('ul',{style:'margin:0;padding-left:16px'},z.evidence.slice(0,4).map(e=>h('li',null,e.text+' ',link(e.source,e.url)))),z.patch?link(z.patch.source,z.patch.url):'Nicht dokumentiert'])):h('p',{cls:'caption',text:'Im Zeitraum sind keine Fälle dokumentiert.'}),
  d.zero_headlines.length?[h('h3',{text:'Berichte über Zero-Days ohne eindeutige CVE'}),h('ul',null,d.zero_headlines.map(z=>h('li',null,date(z.day)+' · '+z.title+' ',link(z.source,z.url))))]:null)
}

// --- Watchlist ------------------------------------------------------------
const SUGGEST=[['Microsoft','365'],['Microsoft','Windows Server'],['Fortinet',''],['Sophos',''],['VMware',''],['Cisco',''],['Synology',''],['Proxmox','']]
function watchPage(d){
 const open=SUGGEST.filter(([v,p])=>!d.watch.some(w=>w.vendor.toLowerCase()===v.toLowerCase()&&w.product.toLowerCase()===p.toLowerCase()))
 fill('suggestions',open.length?[h('small',{text:'Vorschläge:'}),open.map(([v,p])=>h('button',{type:'button',onclick:()=>addWatch({vendor:v,product:p,version:''}),text:'+ '+(v+' '+p).trim()}))]:null)
 fill('watchRows',d.watch.length?table(['Hersteller','Produkt','Version','Bestätigt','Möglich','Nicht betroffen','Weitere Nennungen',''],d.watch.map(w=>[w.vendor,w.product||h('small',{text:'Alle Produkte'}),w.version||tag('Version fehlt','orange'),num(w.confirmed),num(w.possible),num(w.excluded),w.confirmed+w.possible+w.excluded+w.mentions?num(w.mentions):['0',h('br'),h('small',{text:'Kein Treffer in 30 Tagen. Schreibweise prüfen.'})],
  h('button',{type:'button','aria-label':[w.vendor,w.product,w.version].filter(Boolean).join(' ')+' entfernen',onclick:e=>change('/watch/delete',{id:w.id},e.currentTarget),text:'Entfernen'})])):h('p',{cls:'caption',text:'Noch keine Einträge. Trage die Produkte ein, die ihr wirklich einsetzt.'}))
}
async function change(path,data,button){
 $('watchError').textContent=''
 if(button)button.disabled=true
 try{await post(path,data);await refreshOverview();return true}
 catch(e){$('watchError').textContent=e.message;return false}
 finally{if(button)button.disabled=false}
}
const addWatch=data=>change('/watch',data)
$('watchForm').onsubmit=async e=>{
 e.preventDefault()
 const form=e.currentTarget
 if(await change('/watch',Object.fromEntries(new FormData(form)),form.querySelector('button'))){form.reset();$('wVendor').focus()}
}

// --- Eigene Systeme (Tenable) ---------------------------------------------
const URGENCY={3:['Sofort handeln','red'],2:['Dringend','orange'],1:['Einplanen','plain']}
const unix=s=>s?date(new Date(s*1000).toISOString()):'–'
const nvd=(id,label)=>link(label||id,'https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(id))
const impactText=f=>f.how?f.effect+' · '+f.how:'Keine Angabe zur Auswirkung'
const scanGap=s=>!s.catalog?'Ausgenutzte Schwachstellen sind noch unbekannt, der CISA-Katalog fehlt.':!s.cves?'Tenable liefert für den gewählten Zeitraum keine CVEs. Bitte den Zugriff des Kontos auf Repositories und den Zeitraum prüfen.':''
const scanWarnings=s=>[s.note?'Unvollständig: '+s.note+'.':'',s.error?'Letzter Abgleich gescheitert, neuere Funde fehlen: '+s.error:''].filter(Boolean)
let sOffset=0,sShown=0,sSeq=0,sTimer
function scanCounts(s){return [['Betroffene Systeme',s.systems,'mit dringenden oder schweren Funden',''],['Sofort handeln',s.levels[2],'bestätigt ausgenutzte Schwachstellen','3'],['Dringend',s.levels[1],'kritisch oder wahrscheinlich ausgenutzt','2'],['Einplanen',s.levels[0],'aktuelle schwere Schwachstellen','1']]}
function scanPanel(d){
 const s=d.scan,el=$('scanPanel')
 el.hidden=!d.tenable.active
 if(el.hidden)return
 fill(el,h('div',{cls:'flex'},h('h2',{text:'Eigene Systeme'}),s.levels[2]?tag(plural(s.levels[2],'System','Systeme')+': sofort handeln','red'):s.levels[1]?tag(plural(s.levels[1],'System','Systeme')+': dringend','orange'):null,h('a',{cls:'button right',href:'#tenable',text:'Alle anzeigen'})),
  !s.ok?h('p',{cls:'caption',text:s.error?'Abgleich mit Tenable gescheitert: '+s.error:'Der erste Abgleich mit Tenable läuft noch.'}):s.top.length?h('ul',{cls:'steps'},s.top.slice(0,3).map(x=>h('li',null,h('button',{type:'button',cls:'linkish',data:{key:x.id},onclick:()=>showSystem(x.id),text:x.name||x.ip}),h('p',null,x.worst.title),h('p',{cls:'caption',text:x.worst.cve+' · '+impactText(x.worst)})))):h('p',{text:scanGap(s)||'Unter den gescannten CVEs der letzten '+d.tenable.days+' Tage meldet Tenable keine ausgenutzten oder aktuellen schweren. Akzeptierte Risiken und Funde ohne CVE sind nicht enthalten.'}),
  s.ok&&s.top.length&&scanGap(s)?h('p',{cls:'errorText',text:scanGap(s)}):null,s.ok?scanWarnings(s).map(text=>h('p',{cls:'errorText',text})):null,
  s.ok?h('p',{cls:'caption',text:'Stand '+stamp(s.ok)}):null)
}
async function loadSystems(reset=false){
 if(reset)sOffset=0
 const token=++sSeq
 $('sPrev').disabled=$('sNext').disabled=true
 try{
  const d=await get('/tenable/systems',{q:$('sSearch').value,level:$('sLevel').value,page:sOffset})
  if(token!==sSeq)return
  sShown=sOffset
  if(sOffset&&sOffset*30>=d.total){sOffset=Math.max(0,Math.ceil(d.total/30)-1);return loadSystems()}
  $('sRows').className='grid system'
  fill('sRows',d.rows.length?d.rows.map(s=>h('button',{type:'button',cls:'row',data:{key:s.id},onclick:()=>showSystem(s.id)},tag(...URGENCY[s.level]),
   h('span',{cls:'title'},h('b',{text:s.name||s.ip||'Ohne Namen'}),h('br'),h('small',{text:[s.name?s.ip:'',s.os,s.repository,s.acr==null?'':'Wichtigkeit '+cvss(s.acr)+' von 10'].filter(Boolean).join(' · ')})),
   h('span',{cls:'title'},s.worst.title,h('br'),h('small',{text:s.worst.cve+' · '+impactText(s.worst)})),
   h('span',{cls:'tags'},s.exploited?tag(num(s.exploited)+' ausgenutzt','red'):null,s.ransom?tag(num(s.ransom)+' Ransomware','purple'):null,h('small',{text:plural(s.total,'Fund','Funde')})))):h('p',{cls:'empty',text:d.reported?'Tenable meldet '+d.cve+' auf '+plural(d.reported,'System','Systemen')+'. Einzeln liest Lagebild sie nur für ausgenutzte und aktuelle schwere Schwachstellen ein, der Rest steht im Security Center.':$('sSearch').value?'Keine Treffer. Durchsucht werden nur Systeme mit ausgenutzten oder aktuellen schweren Schwachstellen, alles andere zeigt das Security Center.':$('sLevel').value?'Keine Systeme in dieser Auswahl.':state&&scanGap(state.scan)||'Keine Systeme mit ausgenutzten oder aktuellen schweren Schwachstellen gemeldet.'}))
  $('sTotal').textContent=d.total?num(sOffset*30+1)+'–'+num(sOffset*30+d.rows.length)+' von '+num(d.total):'Keine Treffer'
  $('sPrev').disabled=!sOffset;$('sNext').disabled=(sOffset+1)*30>=d.total
 }catch(e){if(token===sSeq){sOffset=sShown;$('sPrev').disabled=!sOffset;$('sNext').disabled=false;fail(e)}}
}
async function showSystem(id){
 const token=++dSeq
 let s
 try{s=await get('/tenable/system',{id})}catch(e){return token===dSeq&&dialog('System',h('p',{text:e.message}))}
 if(token!==dSeq)return
 dialog(s.name||s.ip||'Ohne Namen',h('p',{cls:'caption',text:[s.name?s.ip:'',s.os,s.repository,s.acr==null?'':'Wichtigkeit laut Tenable '+cvss(s.acr)+' von 10','zuletzt gesehen '+unix(s.seen)].filter(Boolean).join(' · ')}),
  h('p',{cls:'tags'},tag(...URGENCY[s.level]),s.open?tag(num(s.open)+' aus dem Netz ohne Anmeldung angreifbar','orange'):null),
  s.hits.map(f=>h('section',{cls:'hit'},h('h3',null,f.known?cveButton(f.cve,f.title):f.title),
   h('p',{cls:'tags'},tag(...URGENCY[f.level]),f.ransom?tag('Ransomware','purple'):null,h('small',null,f.known?f.cve:nvd(f.cve))),
   h('p',null,h('b',{text:'Auswirkung: '}),impactText(f)),
   h('p',null,h('b',{text:'Bewertung: '}),'CVSS '+cvss(f.score)+' · EPSS '+percent(f.epss)+(f.added?' · laut CISA ausgenutzt, im Katalog seit '+date(f.added):'')),
   h('p',null,h('b',{text:'Maßnahme laut Tenable: '}),f.solution||'Keine Angabe'),
   h('p',{cls:'caption',text:'Prüfung '+f.plugin+': '+f.plugin_name+(f.port?' · Port '+f.port:'')+' · offen seit '+unix(f.first)}))),
  s.total>s.hits.length?h('p',{cls:'caption',text:'Angezeigt werden die dringendsten '+num(s.hits.length)+' von '+num(s.total)+' Funden.'}):null)
}
function systemsOf(id){
 const box=h('div',null,h('p',{cls:'caption',text:'Systeme werden geladen …'}))
 get('/tenable/systems',{cve:id}).then(d=>fill(box,d.rows.length?h('ul',null,d.rows.map(s=>h('li',null,h('button',{type:'button',cls:'linkish',onclick:()=>showSystem(s.id),text:s.name||s.ip}),' '+[s.name?s.ip:'',s.os].filter(Boolean).join(' · ')))):null,
  d.total>d.rows.length?h('p',{cls:'caption',text:'und '+num(d.total-d.rows.length)+' weitere, unter „Tenable“ nach '+id+' suchen'}):null,
  d.total?null:h('p',{text:d.reported?'Tenable meldet '+plural(d.reported,'betroffenes System','betroffene Systeme')+'. '+(state?.scan.note?'Die Systeme sind unvollständig eingelesen.':'Einzeln liest Lagebild sie nur für ausgenutzte und aktuelle schwere Schwachstellen ein.'):'Tenable meldet diese CVE nicht. Akzeptierte Risiken sind nicht enthalten.'}))).catch(e=>fill(box,h('p',{text:e.message})))
 return box
}
// Die Zahl führt zur Liste der Systeme. Wird eine CVE nicht einzeln eingelesen, bleibt es bei der Zahl.
const whoHas=r=>r.listed?h('button',{type:'button',cls:'linkish','aria-label':plural(r.hosts,'System','Systeme')+' mit '+r.id+' anzeigen',onclick:()=>{$('sSearch').value=r.id;$('sLevel').value='';scanPage(state);loadSystems(true);$('sList').scrollIntoView({block:'start'});$('sList').focus({preventScroll:true})},text:num(r.hosts)}):num(r.hosts)
let tDirty=false
function scanPage(d){
 const t=d.tenable,s=d.scan
 $('scanResults').hidden=!t.active
 if(!tDirty){$('tUrl').value=t.url;$('tDays').value=t.days;$('tEnabled').checked=t.enabled||!t.key;$('tAccess').value=$('tSecret').value=''}
 $('tAccess').placeholder=$('tSecret').placeholder=t.key?'Gespeichert (leer = behalten)':''
 $('tForget').hidden=!t.url;$('tRun').disabled=!t.active||d.job==='Tenable'
 $('tStatus').textContent=!t.active?'Nicht verbunden.':(s.ok?'Letzter Abgleich '+stamp(s.ok)+'.':s.error?'':'Der erste Abgleich läuft noch.')+(s.error?' Letzter Versuch gescheitert: '+s.error+'.':'')
 if(!t.active)return
 $('scanBody').hidden=!s.ok
 fill('scanWarn',s.ok?[scanGap(s),...scanWarnings(s)].filter(Boolean).map(text=>h('p',{cls:'errorText',text})):null)
 $('scanStand').textContent=(s.ok?'Stand '+stamp(s.ok):'Noch kein Ergebnis')+' · '+num(s.cves)+' CVEs in den Scan-Ergebnissen'+(!s.ok&&s.error?' · Abgleich gescheitert: '+s.error:'')
 fill('scanCards',scanCounts(s).map(([name,n,info,level],i)=>h('button',{type:'button',data:{key:'level'+level},cls:$('sLevel').value===level?'active':'',style:'--tone:var(--'+['s1','critical','serious','warning'][i]+')','aria-pressed':String($('sLevel').value===level),onclick:()=>{$('sLevel').value=level;scanPage(state);loadSystems(true)}},h('span',{text:name}),h('strong',{text:num(n)}),h('small',{text:info}))))
 const more=(shown,total)=>total>shown?' Angezeigt werden die ersten '+num(shown)+'.':''
 $('sExploitedInfo').textContent='Im CISA-Katalog, unabhängig vom Alter: '+num(s.exploited_total)+', davon '+num(s.ransom)+' mit Ransomware-Bezug.'+more(s.exploited.length,s.exploited_total)
 fill('sExploited',s.exploited.length?table(['Schwachstelle','Produkt','Ausgenutzt seit','Systeme'],s.exploited.map(r=>[[r.known?cveButton(r.id,r.title):[h('b',{text:r.title})],h('br'),h('small',null,r.known?r.id:nvd(r.id),' '),r.ransom?tag('Ransomware','purple'):null],r.product,date(r.added),whoHas(r)])):h('p',{cls:'caption',text:'Keine gefunden.'}))
 $('sRecentInfo').textContent='Aus den letzten 30 Tagen: '+num(s.recent_total)+', davon '+num(s.critical)+' mit CVSS ab 9,0.'+more(s.recent.length,s.recent_total)
 fill('sRecent',s.recent.length?table(['Schwachstelle','CVSS','EPSS','Systeme'],s.recent.map(r=>[[cveButton(r.id,r.title),h('br'),h('small',{text:r.id+' '}),r.added?tag('Ausgenutzt','red'):null],cvss(r.score),percent(r.epss),whoHas(r)])):h('p',{cls:'caption',text:'Keine gefunden.'}))
}
const tForm=()=>({url:$('tUrl').value,access:$('tAccess').value,secret:$('tSecret').value,days:+$('tDays').value,enabled:$('tEnabled').checked})
$('tForm').oninput=()=>{tDirty=true;$('tCert').hidden=true}
async function scanSend(path,data){
 $('tError').textContent='';$('tCert').hidden=true;$('tSave').disabled=$('tForget').disabled=true
 if(path==='/tenable'&&!data.forget)$('tStatus').textContent='Verbindung wird geprüft …'
 try{
  const r=await post(path,data)
  if(r.fingerprint){
   fill('tCert',h('p',null,h('b',{text:r.changed?'Das Zertifikat des Servers hat sich geändert.':'Dieses Zertifikat stammt von keiner bekannten Stelle.'}),' Das ist bei eigenen Servern üblich, kann aber auch auf einen Mitleser hinweisen. Vergleiche den SHA-256-Fingerabdruck mit dem Zertifikat auf dem Server, bevor du bestätigst. Bisher wurden keine Schlüssel gesendet.'),
    h('p',null,h('code',{text:r.fingerprint.toUpperCase().match(/../g).join(':')})),h('button',{type:'button',onclick:()=>scanSend('/tenable',{...tForm(),pin:r.fingerprint}),text:'Fingerabdruck stimmt, verbinden'}))
   $('tCert').hidden=false;$('tStatus').textContent='Noch nicht gespeichert.'
   return
  }
  if(path==='/tenable')tDirty=false
  await refreshOverview();watchJob()
 }catch(e){tDirty=tDirty||path==='/tenable';$('tError').textContent=e.message;if(state)scanPage(state)}
 finally{$('tSave').disabled=$('tForget').disabled=false}
}
$('tForm').onsubmit=e=>{e.preventDefault();scanSend('/tenable',tForm())}
$('tRun').onclick=()=>scanSend('/tenable/run')
$('tForget').onclick=()=>scanSend('/tenable',{forget:true})
$('sSearch').oninput=()=>{clearTimeout(sTimer);sTimer=setTimeout(()=>loadSystems(true),350)}
$('sLevel').onchange=()=>{scanPage(state);loadSystems(true)}
$('sReset').onclick=()=>{$('sSearch').value='';$('sLevel').value='';scanPage(state);loadSystems(true)}
for(const [id,by] of [['sNext',1],['sPrev',-1]])$(id).onclick=async()=>{sOffset=Math.max(0,sOffset+by);await loadSystems();$('sList').scrollIntoView({block:'start'});$('sList').focus({preventScroll:true})}

// --- Zugang ---------------------------------------------------------------
const PERSON={aktiv:['Aktiv','green'],eingeladen:['Eingeladen','plain'],wartet:['Gast, bitte bestätigen','orange']}
const isLocal=['localhost','127.0.0.1'].includes(location.hostname)
// Ohne https erlaubt Microsoft nur localhost. Unter jedem anderen Namen gilt die Adresse mit https.
const loginSite=()=>isLocal?location.origin.replace('127.0.0.1','localhost'):'https://'+location.host
let lDirty=false
function accessPage({me}){
 $('peopleBox').hidden=!me.login||!me.admin
 $('lStatus').textContent=me.login?'Eingeschaltet. Du bist angemeldet als '+[me.name,me.mail].filter(Boolean).join(', ')+'.':'Ausgeschaltet. Jeder, der diese Adresse erreicht, kann alles sehen und ändern.'
 $('lRedirect').textContent=loginSite()+'/login/antwort'
 $('iLocal').hidden=!isLocal||!!me.public
 $('lMove').hidden=loginSite()===location.origin
 fill('lMove',isLocal?'Microsoft erlaubt ohne https nur „localhost“. ':'Unter diesem Namen braucht die Anmeldung https. ',h('a',{href:loginSite()+'/#zugang',text:'Lagebild unter '+loginSite()+' öffnen'}))
 $('lMailBox').hidden=me.login;$('lMail').required=!me.login;$('lOff').hidden=!me.login
 $('lSecret').placeholder=me.login?'Gespeichert (leer = behalten)':'';$('lSecret').required=!me.login
 if(!lDirty){$('lTenant').value=me.tenant;$('lClient').value=me.client}
}
async function loadPeople(){
 if(state&&!(state.me.login&&state.me.admin))return
 try{
  const {people}=await get('/people')
  fill('people',table(['Person','Rolle','Status','Zuletzt angemeldet',''],people.map(p=>[[h('b',{text:p.name||p.mail}),h('br'),h('small',{text:[p.name?p.mail:'',p.guest?'Gast aus anderer Organisation':'','eingeladen '+date(p.invited)+(p.invited_by&&p.invited_by!==p.mail?' von '+p.invited_by:'')].filter(Boolean).join(' · ')})],
   h('select',{'aria-label':'Rolle von '+p.mail,onchange:e=>changePerson({action:'role',mail:p.mail,role:e.target.value})},[['mitglied','Mitglied'],['verwalter','Verwalter']].map(([v,t])=>h('option',{value:v,selected:p.role===v,text:t}))),
   tag(...PERSON[p.state]),p.seen?stamp(p.seen):'–',
   h('div',{cls:'flex'},p.state==='wartet'?h('button',{type:'button',cls:'primary','aria-label':p.mail+' bestätigen',onclick:()=>changePerson({action:'confirm',mail:p.mail}),text:'Bestätigen'}):null,
    h('button',{type:'button','aria-label':p.mail+' entfernen',onclick:()=>{if(confirm((p.mail===state?.me.mail?'Du entfernst dich selbst und verlierst sofort den Zugang. ':'')+p.mail+' entfernen?'))changePerson({action:'delete',mail:p.mail})},text:'Entfernen'}))])))
 }catch(e){$('iError').textContent=e.message}
}
async function changePerson(data){
 $('iError').textContent=''
 try{await post('/people',data);await loadPeople();await refreshOverview();return true}catch(e){$('iError').textContent=e.message;loadPeople();return false}
}
$('inviteForm').onsubmit=async e=>{
 e.preventDefault()
 const mail=$('iMail').value.trim(),link=$('iMailto')
 link.hidden=true
 if(!await changePerson({action:'invite',mail,role:$('iRole').value}))return
 $('inviteForm').reset()
 const target=isLocal?state?.me.public:loginSite()
 if(!target)return
 link.href='mailto:'+encodeURIComponent(mail)+'?subject='+encodeURIComponent('Einladung zu Lagebild')+'&body='+encodeURIComponent('Hallo,\n\ndu hast Zugang zu Lagebild, unserem Überblick zur IT-Sicherheit:\n'+target+'/\n\nMelde dich dort mit deinem Microsoft-Konto '+mail+' an.\n')
 link.hidden=false
}
$('lForm').oninput=()=>{lDirty=true}
$('lForm').onsubmit=async e=>{
 e.preventDefault();$('lError').textContent=''
 try{const {url}=await post('/login/setup',{tenant:$('lTenant').value,client:$('lClient').value,secret:$('lSecret').value,mail:$('lMail').value});location.assign(url)}catch(x){$('lError').textContent=x.message}
}
$('lOff').onclick=async()=>{
 if(!confirm('Anmeldung ausschalten? Danach kann jeder, der diese Adresse erreicht, alles sehen und ändern. Die Liste der Personen bleibt erhalten.'))return
 try{await post('/login/off');location.reload()}catch(e){$('lError').textContent=e.message}
}
$('logout').onclick=async()=>{try{await post('/login/ende');location.reload()}catch(e){fail(e)}}

// --- KI-Zusammenfassungen -------------------------------------------------
const AI_SCOPE={uebersicht:'letzte 7 Tage',meldungen:'neueste Berichte und kritische Hinweise, unabhängig von den Filtern',ransomware:'letzte 7 Tage, unabhängig von den Filtern',auswertung:'letzte 30 Tage',watchlist:'letzte 30 Tage'}
function aiBoxes({ai,watch}){
 for(const el of document.querySelectorAll('[data-ai]')){
  const part=el.dataset.ai,t=ai.texts[part],error=ai.error||ai.errors[part]
  el.hidden=!ai.active||part==='watchlist'&&!(ai.watch&&watch.length)||!t&&!ai.running&&!error
  if(el.hidden)continue
  fill(el,h('div',{cls:'flex'},h('h2',{text:'KI-Zusammenfassung'}),tag('KI-generiert','purple')),
   t?t.text.split('\n').map(p=>h('p',{text:p})):h('p',{text:ai.running?'Der Text wird gerade erzeugt …':'Noch kein Text vorhanden.'}),
   t?h('p',{cls:'caption',text:'Zeitraum: '+AI_SCOPE[part]+' · erzeugt '+stamp(t.created)+' mit '+t.model+' · kann Fehler enthalten'}):null,
   error?h('p',{cls:'caption'},'Letzter Versuch gescheitert: '+error+'. ',state?.me.admin?h('a',{href:'#ki',text:'KI-Einstellungen'}):null):null)
 }
}
let aiDirty=false
function aiPage({ai}){
 if(!aiDirty){$('aiUrl').value=ai.url;$('aiModel').value=ai.model;$('aiEnabled').checked=ai.enabled;$('aiWatch').checked=ai.watch;$('aiKey').value=''}
 $('aiKey').placeholder=ai.key?'Gespeichert (leer = behalten)':'Bei lokalen Modellen oft unnötig'
 $('aiForget').hidden=!ai.key;$('aiRun').disabled=!ai.active||ai.running
 const texts=Object.values(ai.texts),last=texts.map(t=>t.checked).sort().at(-1)
 $('aiStatus').textContent=!ai.active?'Ausgeschaltet. Es werden keine Daten an einen KI-Dienst gesendet.':ai.running?'Zusammenfassungen werden erzeugt …':texts.length?plural(texts.length,'Zusammenfassung','Zusammenfassungen')+' vorhanden, zuletzt geprüft '+stamp(last)+'.':'Eingeschaltet.'
 const errors=ai.error?[ai.error]:Object.entries(ai.errors).map(([part,text])=>PAGES[part]+': '+text)
 if(errors.length)$('aiStatus').textContent+=' Letzter Versuch gescheitert: '+errors.join(' · ')+'.'
}
$('aiForm').oninput=()=>{aiDirty=true}
async function aiSend(path,data){
 $('aiError').textContent=''
 // Nur nach dem Speichern darf das Formular neu gefüllt werden. Sonst gingen angefangene Eingaben verloren.
 try{await post(path,data);if(path==='/ai'&&!data.forget)aiDirty=false;await refreshOverview();watchJob()}
 catch(e){aiDirty=aiDirty||path==='/ai';$('aiError').textContent=e.message}
}
const aiForm=()=>({url:$('aiUrl').value,model:$('aiModel').value,key:$('aiKey').value,enabled:$('aiEnabled').checked,watch:$('aiWatch').checked})
$('aiForm').onsubmit=e=>{e.preventDefault();aiSend('/ai',aiForm())}
$('aiRun').onclick=()=>aiSend('/ai/run')
$('aiForget').onclick=()=>aiSend('/ai',{forget:true})

// --- Quellen --------------------------------------------------------------
const CC='CC BY 4.0'
const INFO={CISA:['Bestätigte Ausnutzung','an Werktagen','Gemeinfrei (US-Behörde)','https://www.cisa.gov/known-exploited-vulnerabilities-catalog'],modified:['CVE-Daten, CVSS, Produkte','mehrmals täglich','US-Behörde, keine Billigung dieser Anwendung durch die NVD','https://nvd.nist.gov/'],
 'CVE List':['Versionen, Updates, Übergangsmaßnahmen','stündlich','CVE-Nutzungsbedingungen, © The MITRE Corporation','https://www.cve.org/Legal/TermsOfUse'],Microsoft:['KB-Updates und Ausnutzung','monatlich, laufend ergänzt','Nur Eigengebrauch','https://msrc.microsoft.com/update-guide/'],
 'GitHub Advisories':['Softwarepakete und korrigierte Versionen','laufend',CC,'https://github.com/advisories'],Cisco:['Herstellerwarnungen','bei Bedarf','Nur Eigengebrauch','https://sec.cloudapps.cisco.com/security/center/publicationListing.x'],
 Fortinet:['Herstellerwarnungen','monatlich und bei Bedarf','Nur interne, nichtkommerzielle Nutzung','https://fortiguard.fortinet.com/psirt'],'BSI / CERT-Bund':['Deutschsprachige Warnungen','an Werktagen, Feed deckt wenige Tage ab','Nichtkommerziell, keine Spiegelung','https://wid.cert-bund.de/portal/iud/nutzungsbedingungen?moduleForNavigation=wid'],
 'CERT-EU':['Europäische Warnungen','bei schweren Fällen',CC,'https://cert.europa.eu/legal-notice'],'FIRST EPSS':['Prognose der Ausnutzung','täglich gegen 13:30 UTC','Kostenfrei, Quelle nennen','https://www.first.org/epss/'],
 'ransomware.live':['Leak-Beobachtung mit Land und Branche','mehrmals täglich','Nur nichtkommerziell, Quelle nennen','https://www.ransomware.live/'],RansomLook:['Leak-Beobachtung','mehrmals täglich',CC,'https://www.ransomlook.io/about'],
 'CERT.at':['Österreichische Warnungen und Tagesbericht','bei schweren Fällen, Bericht an Werktagen','Keine ausdrückliche Lizenz gefunden','https://www.cert.at/de/services/feeds/'],'Have I Been Pwned':['Datenpannen ohne Personenbezug','bei neuen Vorfällen',CC+', Quelle nennen','https://haveibeenpwned.com/API/v3#License'],
 'SANS ISC':['Technische Analysen','fast täglich','CC BY-NC-SA 4.0, nur Überschrift und Link','https://isc.sans.edu/'],'CERT-EU Analysen':['Lageberichte und Leitfäden','monatlich',CC,'https://cert.europa.eu/legal-notice'],
 BleepingComputer:['Berichte','laufend','Nur Überschrift und Link','https://www.bleepingcomputer.com/'],'The Hacker News':['Berichte','laufend','Nur Überschrift und Link','https://thehackernews.com/'],'Google News':['Berichte weiterer Medien','laufend','Nur Überschrift und Link','https://news.google.com/']}
function sourcePage(d){
 fill('sourceRows',table(['Quelle','Letzter Erfolg','Datenstand','Neu','Geändert','Status','Nutzung und Rhythmus'],d.fetches.map(f=>{
  const i=INFO[f.source]||['','','','']
  return [[h('b',{text:nameOf(f.source)}),h('br'),h('small',{text:i[0]})],stamp(f.ok),f.stamp?(f.stamp.length>10?stamp(/[zZ]|[+-]\d\d:\d\d$/.test(f.stamp)?f.stamp:f.stamp.slice(0,23)+'Z'):date(f.stamp)):'–',num(f.new),num(f.changed),
   f.error?[tag('Fehler','red'),h('br'),h('small',{text:f.error+' · versucht '+stamp(f.tried)})]:f.ok?[tag('Aktuell abgerufen','green'),f.note?[h('br'),h('small',{text:f.note})]:null]:tag('Noch nicht abgerufen','plain'),[i[1],h('br'),link(i[2],i[3])]]})))
}

// --- Büromonitor ----------------------------------------------------------
function kioskStamp(){
 // Läuft unabhängig vom Abruf, damit ein eingefrorener Stand auf dem Monitor auffällt.
 if($('kiosk').hidden||!state)return
 const d=state
 const ok=d.fetches.map(f=>f.ok).filter(Boolean).sort(),oldest=ok[0],failed=d.fetches.filter(f=>f.error||!f.ok).length
 const old=!oldest||Date.now()-Date.parse(ok.at(-1))>864e5||failed>0||broken
 $('kioskStamp').className=old?'old':''
 $('kioskStamp').textContent='Datenstand '+stamp(ok.at(-1))+(failed?' · '+plural(failed,'Quelle','Quellen')+' nicht aktuell':'')+(broken?' · '+broken:'')
}
function kioskPage(d){
 kioskStamp()
 fill('kioskThreat',gauge(d.threat))
 fill('kioskMetrics',metricCards(d,true))
 fill('kioskList',h('h2',{text:'Heute zuerst'}),d.briefing?.updates.length?h('ul',{cls:'steps'},d.briefing.updates.slice(0,5).map(u=>h('li',null,h('b',{text:u.id}),h('span',null,u.title,h('br'),h('small',{text:u.why})),h('span',{text:u.advice})))):h('p',{text:'Noch kein Briefing vorhanden.'}))
 ticker($('kioskTicker'),d.ticker)
 // Nur ganze Einträge zeigen. Am Büromonitor scrollt niemand.
 const list=$('kioskList')
 if(matchMedia('(min-width:62.51em)').matches)while(list.scrollHeight>list.clientHeight+1&&list.querySelectorAll('li').length>1)list.querySelector('li:last-child').remove()
}
const tick=()=>{kioskStamp();$('clock').textContent=new Date().toLocaleTimeString('de-DE',{hour:'2-digit',minute:'2-digit'})}
function kiosk(on){
 $('kiosk').hidden=!on
 document.querySelector('main').inert=$('top').inert=on
 if(on){tick();if(state)kioskPage(state);$('kioskClose').focus()}else $('kioskOpen').focus()
}
$('kioskOpen').onclick=()=>{kiosk(true);document.documentElement.requestFullscreen?.().catch(()=>{})}
$('kioskClose').onclick=()=>{if(document.fullscreenElement)document.exitFullscreen();kiosk(false)}
document.addEventListener('fullscreenchange',()=>{if(!document.fullscreenElement&&!$('kiosk').hidden)kiosk(false)})
addEventListener('keydown',e=>{if(e.key==='Escape'&&!$('kiosk').hidden&&!document.fullscreenElement)kiosk(false)})
setInterval(tick,5000)

// --- Aktualisierung -------------------------------------------------------
function progress(d){
 const errors=Object.keys(d.errors).length,notes=Object.keys(d.notes||{}).length,busy=!!d.job
 $('state').className=busy?'busy':errors?'':d.finished?'done':''
 $('state').textContent=busy?(d.step?'Quelle '+d.step+' / '+d.sources.length+' · ':'')+nameOf(d.job)+(d.detail?' · '+d.detail:''):
  d.finished?(errors?'Teilweise aktualisiert, '+plural(errors,'Fehler','Fehler'):'Alle '+d.sources.length+' Quellen geprüft')+(notes?' · '+plural(notes,'Hinweis','Hinweise')+' unter Quellen':'')+' · '+new Date(d.finished).toLocaleTimeString('de-DE'):'Quellenstand unter „Quellen“'
 if(!busy&&d.next)$('state').textContent+=' · nächster Abruf '+new Date(d.next).toLocaleTimeString('de-DE',{hour:'2-digit',minute:'2-digit'})
 $('progress').hidden=!busy;$('progress').max=d.sources.length;$('progress').value=Math.max(0,(d.step||0)-1)
 $('refresh').disabled=busy
 $('refresh').textContent=busy?'Aktualisiere …':'↻ Alles aktualisieren'
 const outdated=!busy&&(!d.feeds.modified||d.feeds.modified.slice(0,10)<d.end)
 $('notice').textContent=Object.entries(d.errors).map(([k,v])=>nameOf(k)+' nicht aktualisiert: '+v).join(' · ')+(outdated?' Die CVE-Daten sind nicht von heute. Bitte aktualisieren.':'')
 // Am Zeitstempel erkennt die Seite auch Abrufe, die zwischen zwei Statusabfragen begonnen und geendet haben.
 const stampNow=d.finished||'',ended=!busy&&finished!==null&&finished!==stampNow
 // Beim Öffnen während eines Abrufs zählt der alte Stand als Ausgangspunkt, sonst bliebe die Seite danach leer.
 if(!busy||finished===null)finished=stampNow
 const mark=d.ai.revision+'/'+(d.evaluated||'')
 if(seen!==null&&seen!==mark&&!ended)refreshOverview()
 seen=mark
 clearTimeout(poll)
 poll=setTimeout(watchJob,busy?1000:d.ai.running?3000:60000)
 return ended
}
async function watchJob(){
 try{
  // Klein halten: Hier zählt nur der Status, nicht die Trefferliste.
  if(progress(await get('/data',{filter:'kev',days:7}))||!state||stale){await refreshOverview();if(page==='meldungen')load();if(page==='ransomware')loadRansom();if(page==='tenable')loadSystems()}
 }catch(e){fail(e);poll=setTimeout(watchJob,5000)}
}
$('refresh').onclick=async()=>{
 $('refresh').disabled=true;$('state').textContent='Aktualisierung wird gestartet …'
 try{await post('/sync');watchJob()}catch(e){$('refresh').disabled=false;$('notice').textContent='Aktualisierung fehlgeschlagen. '+e.message}
}
let resizing
addEventListener('resize',()=>{clearTimeout(resizing);resizing=setTimeout(()=>{if(!$('kiosk').hidden&&state)kioskPage(state);if(page==='uebersicht')drawAttacks();if(page==='meldungen')drawTrend();if(page==='ransomware')drawRansom()},100)})
addEventListener('hashchange',()=>route(true))
async function init(){
 try{
  world=await get('/world.json')
  for(const [code,[name]] of Object.entries(world).sort((a,b)=>a[1][0].localeCompare(b[1][0],'de')))$('country').add(new Option(name,code))
 }catch(e){fail(e)}
 route(false)
 await refreshOverview()
 watchJob()
}
init()
