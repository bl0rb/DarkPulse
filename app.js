'use strict'
// Alle fremden Texte laufen über textContent. innerHTML wird nirgends verwendet.
const $=id=>document.getElementById(id)
const num=n=>(n??0).toLocaleString(LOCALE)
const date=s=>!s?'–':EN?localDate(s.slice(0,10).split('-').reverse().join('.')):s.slice(0,10).split('-').reverse().join('.')
const shortDate=s=>EN?date(s).slice(0,-5):date(s).slice(0,6)
const stamp=s=>s?new Date(s).toLocaleString(LOCALE,{day:EN?'numeric':'2-digit',month:EN?'short':'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit'}):EN?'never':'noch nie'
const plural=(n,one,many)=>num(n)+' '+(n===1?one:many)
const cvss=v=>v==null?'–':EN?v.toFixed(1):v.toFixed(1).replace('.',',')
const percent=v=>v==null?'–':v>=.995?EN?'over 99%':'über 99\u00a0%':(v*100).toLocaleString(LOCALE,{maximumFractionDigits:v<.1?1:0,minimumFractionDigits:v<.1?1:0})+(EN?'%':'\u00a0%')
const nameOf=k=>k==='modified'?'NVD':k==='CISA'?'CISA KEV':k

function build(el,props,children){
 for(const [k,v] of Object.entries(props||{})){
  if(v==null||v===false)continue
  if(k.startsWith('on'))el[k]=v
  else if(k==='text')el.textContent=T(v)
  else if(k==='style')el.style.cssText=v
  else if(k==='data')Object.assign(el.dataset,v)
  else el.setAttribute(k==='cls'?'class':k,v===true?'':SPOKEN.includes(k)?T(v):v)
 }
 el.append(...children.flat(Infinity).filter(c=>c!=null&&c!==false&&c!=='').map(T))
 return el
}
const h=(tag,props,...children)=>build(document.createElement(tag),props,children)
const svg=(tag,props,...children)=>build(document.createElementNS('http://www.w3.org/2000/svg',tag),props,children)
// Beim Neuaufbau bleibt der Tastaturfokus auf dem Element mit demselben Schlüssel oder derselben Beschriftung.
// Gleich beschriftete Elemente sind nicht unterscheidbar. Dann lieber kein Fokus als der falsche.
const only=list=>list.length===1?list[0]:null
function fill(target,...children){
 const el=typeof target==='string'?$(target):target,empty=!el.childElementCount,active=el.contains(document.activeElement)&&document.activeElement!==el?document.activeElement:null
 const key=active?.dataset.key,name=e=>e.getAttribute('aria-label')||e.textContent,label=active&&name(active)
 // Aufgeklapptes bleibt offen, auch wenn sich die Seite im Hintergrund aktualisiert.
 const open=[...el.querySelectorAll('details')].map(d=>d.open),scrolled=[...el.querySelectorAll('.scroll')].map(s=>[s.scrollLeft,s.scrollTop])
 // Angefangenes in leeren Feldern bleibt stehen. Vorgegebene Werte kommen immer aus den Daten.
 const started=[...el.querySelectorAll('input[data-key]:not([type=checkbox])')].filter(i=>i.value&&!i.defaultValue)
 el.replaceChildren(...children.flat(Infinity).filter(c=>c!=null&&c!==false&&c!=='').map(T))
 for(const i of started){const next=el.querySelector('input[data-key="'+CSS.escape(i.dataset.key)+'"]');if(next&&!next.defaultValue)next.value=i.value}
 const now=el.querySelectorAll('details')
 if(now.length===open.length)now.forEach((d,i)=>{d.open=open[i]})
 el.querySelectorAll('.scroll').forEach((s,i)=>{if(scrolled[i])[s.scrollLeft,s.scrollTop]=scrolled[i]})
 const again=key?el.querySelector('[data-key="'+CSS.escape(key)+'"]'):active&&only([...el.querySelectorAll(active.tagName)].filter(e=>name(e)===label&&e.getAttribute('href')===active.getAttribute('href')))
 again?.focus({preventScroll:true})
 // Nur was zum ersten Mal erscheint, läuft ein. Beim Aktualisieren im Hintergrund bleibt alles ruhig.
 if(empty&&el.isConnected)animateIn(el)
}

// --- Bewegung -------------------------------------------------------------
// Ein Schalter für alles: Wer Bewegung anhält oder sie im System reduziert hat, sieht sofort den Endzustand.
const calm=matchMedia('(prefers-reduced-motion:reduce)')
// Die neuen Designs bewegen nur, was eine Funktion hat, und das steht in style.css. Einblenden und Hochzählen gehören zu den älteren.
let still=look.bewegung==='aus'
const moving=()=>isClassic()&&!still&&!calm.matches&&!document.hidden
function setStill(value){still=value;setLook({bewegung:value?'aus':'dezent'})}
const EASE='cubic-bezier(.2,.8,.25,1)',COUNT=2400 // Millisekunden, die eine Zahl zum Hochlaufen braucht
// Was erst beim Scrollen ins Bild kommt, läuft dann ein.
const later=new IntersectionObserver(list=>{for(const {isIntersecting,target} of list)if(isIntersecting){
 later.unobserve(target)
 if(moving())target.animate([{opacity:.15,translate:'0 1.4rem'},{opacity:1,translate:'0 0'}],{duration:850,easing:EASE})
}})
function animateIn(el){
 if(!moving())return
 const seen=innerHeight*1.2,near=e=>{const b=e.getBoundingClientRect();return b.width&&b.top<seen&&b.bottom>0}
 const all=selector=>[...(el.matches(selector)?[el]:[]),...el.querySelectorAll(selector)].filter(near).slice(0,40)
 for(const e of el.querySelectorAll('.panel,.tile,.metric'))if(!near(e))later.observe(e)
 const running=[],play=(list,frames,step,duration)=>list.forEach((e,i)=>running.push(e.animate(frames,{duration,delay:Math.min(i*step,1100),easing:EASE,fill:'backwards'})))
 // In einem gedrosselten Fenster bliebe sonst etwas halb eingeblendet stehen.
 setTimeout(()=>running.forEach(a=>a.finish()),4500)
 play(all('.tile,.metric,.jump,.cards button,.list .row:not(.head),.newsList li,.briefingParts section'),[{opacity:0,translate:'0 1rem',scale:'.985'},{opacity:1,translate:'0 0',scale:'1'}],55,750)
 play(all('.track>div,.numbers .share>div'),[{clipPath:'inset(0 100% 0 0)'},{clipPath:'inset(0 0 0 0)'}],70,1800)
 play(all('.columnChart .column'),[{clipPath:'inset(100% 0 0 0)'},{clipPath:'inset(0 0 0 0)'}],30,1300)
 play(all('.trendLine'),[{clipPath:'inset(0 100% 0 0)'},{clipPath:'inset(0 0 0 0)'}],0,2400)
 play(all('.heat button'),[{opacity:0},{opacity:1}],3,600)
 play(all('.mapArea circle[data-code]'),[{opacity:0,r:0},{opacity:1}],20,1100)
 all('.metric strong,.jump strong,.cards strong,.figure strong,.figures strong,.hub strong').forEach(countUp)
}
// Zahlen laufen hoch. Vorleseprogramme lesen am Ende den echten Wert, der auch bei einem Abbruch stehen bleibt.
const counting=new WeakMap()
function countUp(el){
 // Läuft schon eine Zählung, zählt deren Ziel, nicht der Zwischenstand auf dem Bildschirm.
 const text=counting.get(el)?.text??el.textContent,goal=+text.replace(/[.,]/g,'')
 if(!/^\d{1,3}([.,]\d{3})*$/.test(text)||goal<3)return
 const start=performance.now(),run={text}
 counting.set(el,run)
 const step=now=>{
  if(counting.get(el)!==run||!el.isConnected)return
  const part=Math.min(1,(now-start)/COUNT)
  el.textContent=part<1&&!still?num(Math.round(goal*(1-(1-part)**1.8))):text
  if(part<1&&!still)requestAnimationFrame(step);else counting.delete(el)
 }
 requestAnimationFrame(step)
 setTimeout(()=>{if(counting.get(el)===run){el.textContent=text;counting.delete(el)}},COUNT+600)
}
// Rechnernamen und Domains brechen nach dem Punkt um. Beim Kopieren bleibt der Text unverändert.
const dots=text=>String(text).split('.').flatMap((part,i,all)=>[raw(part+(i<all.length-1?'.':'')),i<all.length-1?h('wbr'):null])
const tag=(text,tone='')=>h('span',{cls:'tag '+tone,text})
// Nur https-Ziele werden verlinkt, auch wenn der Server bereits filtert.
const link=(text,url)=>/^https:\/\//.test(url||'')?h('a',{href:url,target:'_blank',rel:'noopener noreferrer'},text,' ↗'):h('span',null,text)
const cveButton=(id,label)=>h('button',{type:'button',cls:'linkish',onclick:()=>showCve(id),text:label||id})
const WATCH={bestaetigt:['Bestätigt betroffen','red'],moeglich:['Möglicher Treffer','orange'],nicht:['Nicht betroffen','plain']}
// Symbol einer Kategorie in ihrer Farbe. Der Name gehört immer als Text dazu, hier dient er nur als Hinweis beim Überfahren.
const shape=name=>svg('svg',{cls:'icon',viewBox:'0 0 24 24','aria-hidden':'true'},svg('path',{cls:'under',d:SHAPES[name].f}),svg('path',{d:SHAPES[name].s}))
const symbol=(name,cls='')=>{const [form,color]=SYMBOLS[name]||SYMBOLS.Unbekannt;return h('span',{cls:'symbol '+cls,style:'--tone:'+color,title:SYMBOLS[name]?name:null},shape(form))}
// Überschrift mit Symbol. Als Maske, damit wechselnde Überschriften das Symbol behalten.
const signHead=(head,form)=>{head.classList.add('signed');head.style.setProperty('--sign','url("data:image/svg+xml,'+encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#000" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="'+SHAPES[form].s+'"/></svg>')+'")');return head}
const headline=(text,form)=>signHead(h('h2',{text}),form)
// Neues ist farbig hinterlegt, bis man darüberfährt oder es öffnet. Das merkt sich dieser Browser.
const READ=new Set(JSON.parse(localStorage.getItem('gelesen')||'[]'))
function markRead(el){
 if(!el.classList.contains('fresh'))return
 el.classList.remove('fresh');el.querySelector('.isNew')?.remove();READ.add(el.dataset.fresh)
 try{localStorage.setItem('gelesen',JSON.stringify([...READ].slice(-1500)))}catch{}
}
function fresh(el,key,state){
 if(state!=='new'||READ.has(key))return el
 el.classList.add('fresh');el.dataset.fresh=key
 el.prepend(h('span',{cls:'isNew sr',text:'Ist neu: '}))
 el.addEventListener('pointerenter',e=>{if(e.pointerType==='mouse')markRead(el)});el.addEventListener('focusin',()=>markRead(el));el.addEventListener('click',()=>markRead(el))
 return el
}
const badges=r=>h('span',{cls:'tags'},r.hosts&&isFeatureEnabled('tenable')?tag('Auf '+plural(r.hosts,'eigenem System','eigenen Systemen'),'red'):null,r.state==='changed'?tag('Geändert'):null,WATCH[r.watch]&&isFeatureEnabled('watchlist')?tag(...WATCH[r.watch]):null,relevanceTag(r.relevance),nameTags([...new Set([...(r.relevance?.names||[]),...(r.named||[])])]))
const table=(heads,rows)=>h('div',{cls:'scroll'},h('table',null,h('thead',null,h('tr',null,heads.map(t=>h('th',{scope:'col',text:t})))),h('tbody',null,rows.map(r=>h('tr',null,r.map(c=>h('td',null,c)))))))

// Zahlentabelle zu einem Diagramm: jüngste Zeile zuerst, bei mehreren Reihen mit Summe, der Balken zeigt die Anteile in den Farben des Diagramms.
const weekday=d=>d.length>4?(EN?['Sun','Mon','Tue','Wed','Thu','Fri','Sat']:['So','Mo','Di','Mi','Do','Fr','Sa'])[new Date(d+'T00:00:00Z').getUTCDay()]+' ':''
function numbers(per,days,series,bar=true){
 const sums=days.map((_,i)=>series.reduce((a,s)=>a+s.values[i],0)),max=Math.max(1,...sums),many=series.length>1&&bar
 const cell=n=>h('td',{cls:n?'':'none',text:num(n)})
 return h('details',{cls:'numbers'},h('summary',{text:'Als Tabelle'}),h('div',{cls:'scroll',tabindex:0,role:'group','aria-label':'Zahlen je '+per},h('table',null,
  h('thead',null,h('tr',null,h('th',{scope:'col',text:per}),bar?h('td',{cls:'share','aria-hidden':'true'}):null,many?h('th',{scope:'col',text:'Gesamt'}):null,series.map(s=>h('th',{scope:'col',cls:(s.short||s.name).length>14?'long':'',title:s.short?s.name:null},s.color&&many?h('i',{style:'background:'+s.color}):null,s.short||s.name)))),
  h('tbody',null,days.map((d,i)=>h('tr',null,h('th',{scope:'row'},weekday(d)?h('small',{text:weekday(d)}):null,d.length>4?h('span',{title:date(d),text:shortDate(d)}):d),
   bar?h('td',{cls:'share','aria-hidden':'true'},h('div',{style:'width:'+100*sums[i]/max+'%'},series.map(s=>s.values[i]?h('i',{style:'flex:'+s.values[i]+';background:'+(s.color||'var(--s1)')}):null))):null,
   many?h('td',null,h('b',{text:num(sums[i])})):null,series.map(s=>cell(s.values[i])))).reverse()))))
}

// Lange Domains und Versionsnummern bekommen eine eigene Zeile, sonst reißen sie mittendrin.
const LONG=/\S{17}|\d{5}\.\d/
// Karte mit festem Aufbau: Name und Status oben, eine große Zahl, Inhalt, Angaben, Aktionen unten.
const tile=({key,tone,title,tags,figure,unit,facts,foot,sign,state,id},...body)=>fresh(h('article',{cls:'tile '+(tone||''),data:key?{tile:key}:null},
 h('div',{cls:'tileHead'},sign?symbol(sign):null,h('h3',null,title),tags?h('div',{cls:'tags'},tags):null),
 figure!=null?h('p',{cls:'figure'},h('strong',{data:{count:figure},text:figure}),h('span',{text:unit})):null,body,
 facts?h('dl',{cls:'facts'},facts.filter(f=>f&&f[1]!=null&&f[1]!=='').map(([name,value])=>h('div',{cls:typeof value==='string'&&LONG.test(value)?'wide':''},h('dt',{text:name}),h('dd',null,value)))):null,
 foot?h('div',{cls:'tileFoot'},foot):null),id||key,state)
// Kartenraster. Lange Listen zeigen erst den Anfang, der Rest kommt auf Knopfdruck und bleibt beim Aktualisieren offen.
const openTiles=new Set()
function tiles(id,list,first=99){
 const box=h('div'),draw=()=>{
  const all=openTiles.has(id),more=list.length-first
  fill(box,h('div',{cls:'tiles'},all?list:list.slice(0,first)),more>0?h('button',{type:'button',cls:'moreTiles',data:{key:'alle '+id},'aria-expanded':String(all),onclick:()=>{
   all?openTiles.delete(id):openTiles.add(id)
   draw();if(!all)list.slice(first).forEach(animateIn)
  },text:all?'Weniger anzeigen':'Alle '+num(list.length)+' anzeigen'}):null)
 }
 draw()
 return box
}

// Mehrere Abfragen zugleich melden das nur einmal.
let leaving=false
function signedOut(){if(!leaving){leaving=true;if(!ME.app)tellExpired()}location.reload()}
// Ohne Verbindung meldet der Browser nur „Failed to fetch“. Der Typ des Fehlers bleibt, daran erkennen ihn andere Stellen.
const reach=(path,options)=>fetch(path,options).catch(()=>{throw new TypeError('Keine Verbindung zum lokalen Server')})
async function get(path,params){
 const res=await reach(path+(params?'?'+new URLSearchParams(params):''))
 const data=await res.json().catch(()=>({}))
 if(res.status===401)signedOut()
 if(!res.ok)throw Error(data.error||'Serverfehler '+res.status)
 broken='';heard=Date.now()
 return data
}
async function post(path,data={}){
 const res=await reach(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)})
 const body=await res.json().catch(()=>({}))
 if(res.status===401)signedOut()
 if(!res.ok)throw Object.assign(Error(body.error||'Serverfehler '+res.status),{status:res.status,data:body})
 return body
}
let broken='',heard=Date.now() // Grund der letzten Störung und Zeitpunkt der letzten Antwort
function fail(e){
 broken=e instanceof TypeError?'Keine Verbindung zum lokalen Server':e.message
 $('notice').words='Daten konnten nicht geladen werden. '+broken
 kioskStamp();wallStamp()
}

// --- Hinweisfeld ----------------------------------------------------------
function tip(el,x,y,text){
 const t=$('tip')
 const host=document.fullscreenElement||document.body
 if(t.parentNode!==host)host.append(t)
 t.words=text;t.hidden=false
 t.style.left=0  // Am rechten Rand gemessen wäre der Text sonst schon umgebrochen.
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
 if(!isFeatureEnabled(A.layer==='vorfall'?'ransomware':'news'))A.layer=A.layer==='vorfall'?'bericht':'vorfall'
 if(!isFeatureEnabled(A.layer==='vorfall'?'ransomware':'news'))return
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
 const layers=A_LAYERS.filter(([v])=>isFeatureEnabled(v==='vorfall'?'ransomware':'news'))
 const segment=(id,list,key)=>fill(id,list.map(([v,t])=>h('button',{type:'button',data:{key:key+v},'aria-pressed':String(S[key]===v&&!(key==='days'&&S.day)),onclick:()=>{Object.assign(A,key==='layer'?{layer:v,group:'',topic:''}:{days:v,day:''});loadAttacks()},text:t})))
 segment('aLayer',layers.length>1?layers:[],'layer');segment('aDays',[['7','7 Tage'],['14','14 Tage'],['30','30 Tage']],'days')
 const chosen=[['country',S.country&&flagged(S.country)],['day',S.day&&date(S.day)],['group',S.group],['topic',S.topic],['sector',S.sector]].filter(c=>c[1])
 $('aTitle').words=chosen.length?(inc?'Vorfälle: ':'Berichte: ')+chosen.map(c=>c[1]).join(' · '):'Angriffe weltweit'
 const reported=inc?d.total-(d.statuses.behauptet||0):0
 $('aInfo').words=!d.total?'In dieser Auswahl ist nichts gemeldet.':inc?plural(d.total,'Vorfall','Vorfälle')+', '+num(reported)+' belegt, der Rest nur von Tätern behauptet':plural(d.total,'Pressebericht','Presseberichte')
 fill('aPath',h('button',{type:'button',cls:'linkish',data:{key:'welt'},disabled:!chosen.length,onclick:()=>{Object.assign(A,{country:'',day:'',group:'',sector:'',topic:''});loadAttacks();$('aTitle').focus({preventScroll:true})},text:'Welt'}),
  chosen.length?chosen.map(([key,text])=>[h('span',{'aria-hidden':'true',text:'›'}),h('button',{type:'button',cls:'chip',data:{key:'weg '+key},'aria-label':'Auswahl aufheben: '+text,onclick:()=>attackSet({[key]:S[key]})},text,h('span',{'aria-hidden':'true',text:' ✕'}))]):h('span',{cls:'caption',text:'Land oder Säule wählen, um einzusteigen'}))
 const color=inc?'var(--t-violet)':'var(--mention)',pick=code=>attackSet({country:code})
 if(isFeatureEnabled('worldMap'))worldMap('aMap',{locations:d.around,color,selected:S.country,unit,focus:S.country,pick})
 ranking('aRank',d.around,S.country,pick)
 $('aRankTitle').words=unit+' nach Land'
 $('aMapInfo').words=(inc?'Sitz der Organisation, soweit bekannt':'Land, Ort oder bekannte Firma in der Überschrift, kein Nachweis des Angriffsorts')+' · '+plural(Object.keys(d.around).length,'Land','Länder')
 const days=dayList(d.start,d.end),of=c=>days.map(x=>c[x]||0)
 const series=inc?[{name:'mit Bericht oder Bestätigung',short:'belegt',color:'var(--s1)',values:of(d.daily_reported)},{name:'unbestätigt',color:'var(--axis)',values:days.map(x=>(d.daily[x]||0)-(d.daily_reported[x]||0))}]:[{name:'Berichte',color:'var(--s1)',values:of(d.daily)}]
 fill('aLegend',inc?series.map(s=>h('span',null,h('i',{style:'background:'+s.color}),s.name)):null)
 $('aChartTitle').words=unit+' pro Tag'+(S.country?' · '+flagged(S.country):'')
 columns('aColumns',{days,series,chosen:d.day,unit,table:false,pick:day=>attackSet({day})})
 // Zweite Ebene
 $('aDetail').hidden=!chosen.length
 if(!chosen.length)return
 $('aFirstTitle').words=inc?'Gruppen':'Themen'
 bars('aFirst',(inc?d.groups:Object.entries(d.topics).filter(([t])=>t!=='Analyse')).slice(0,8),{pick:v=>attackSet(inc?{group:v}:{topic:v}),active:inc?S.group:S.topic})
 bars('aSectors',(inc?d.sectors:Object.entries(d.sectors)).slice(0,8),{pick:v=>attackSet({sector:v}),active:S.sector})
 $('aListTitle').words=d.total>8?'Die neuesten 8 von '+num(d.total):plural(d.total,inc?'Vorfall':'Bericht',unit)
 $('aAll').words='Alle im Radar öffnen';if(!inc)$('aAll').words='Alle unter Meldungen öffnen'
 $('aRows').className='grid article'
 fill('aRows',d.rows.length?d.rows.slice(0,8).map(inc?incidentRow:articleRow):h('p',{cls:'empty',text:'Keine '+unit+' in dieser Auswahl.'}))
}
// --- Wichtige Meldungen ---------------------------------------------------
const IMPORTANCE={'sehr hoch':'red',hoch:'orange'}
const topPlace=r=>r.where==='Europa'?'Europa':r.where?flagged(r.where):''
const topRow=r=>{
 const lead=EN?r.en:r.de
 return fresh(h('button',{type:'button',cls:'row topRow',onclick:()=>showTop(r)},symbol(r.area),h('span',{cls:'title'},h('b',null,raw(lead.title)),h('small',{text:[r.area,r.effect,topPlace(r),plural(r.papers,'Quelle','Quellen')].filter(Boolean).join(' · ')})),
  h('span',{cls:'topSide'},nameTags(r.names),tag(r.level,IMPORTANCE[r.level]),h('time',{text:date(r.day)}))),lead.title,r.state)
}
function showTop(r){
 const p=r.parts
 dialog(raw((EN?r.en:r.de).title),h('div',{cls:'tags'},tag('Wichtigkeit '+r.level,IMPORTANCE[r.level]),tag(num(r.score)+' von 100 Punkten')),
  table(['Merkmal','Befund','Punkte'],[['Betroffener Bereich',r.area,num(p.area)],['Folge',r.effect,num(p.effect)],['Betroffene Menschen',r.hurt?num(r.hurt):'keine große Zahl genannt',num(p.size)],['Nähe',topPlace(r)||'weltweit oder nicht genannt',num(p.near)],['Belege',plural(r.papers,'Quelle','Quellen')+(r.confirmed?' · Bestätigung liegt vor':''),num(p.proof)]]),
  h('h3',{text:'Berichte'}),h('ul',null,r.reports.map(a=>h('li',null,link(raw(a.title),a.url),h('br'),h('small',null,raw(a.source),' · '+date(a.day))))),
  h('p',{cls:'caption',text:'Bewertet werden nur die Überschriften, nach festen Regeln und ohne KI. Das ist eine Orientierung, keine amtliche Einstufung.'}))
}
const showRules=()=>dialog('So wird die Wichtigkeit bewertet',h('p',{text:'Jeder Vorfall erhält Punkte für fünf Merkmale. Ab 60 Punkten ist die Wichtigkeit hoch, ab 80 sehr hoch. Mehr als 100 Punkte gibt es nicht. Mehrere Berichte über denselben Vorfall zählen als eine Meldung.'}),
 table(['Merkmal','Punkte'],[['Betroffener Bereich','Krankenhäuser und Gesundheit 40; Strom, Gas und Wasser 40; Verkehr 35; Staat und Verwaltung 30; Banken und Versicherungen 30; Wirtschaft 20; IT und Telefon 20; Schulen und Forschung 20; Medien 15; Sonstiges 10'],
  ['Folge','Betrieb gestört 35; Erpressung 25; Daten gestohlen 20; sonstiger Angriff 15'],['Betroffene Menschen','5 ab 10.000; 10 ab 100.000; 15 ab 1 Million'],['Nähe','Deutschland 15; Österreich und Schweiz 10; übriges Europa 5'],['Belege','zwei Quellen 5; ab drei Quellen 10; Bestätigung 5 zusätzlich']]),
 h('p',{cls:'caption',text:'Bewertet werden nur die Überschriften, nach festen Regeln und ohne KI. Das ist eine Orientierung, keine amtliche Einstufung.'}))

$('aAll').onclick=()=>{
 const time=A.day?{day:A.day}:{days:A.days}
 if(A.layer==='bericht'){openList('news',{country:A.country,topic:A.topic||'!Analyse'});range.set(time);if(A.sector){options('sector','Alle Branchen',[A.sector]);$('sector').value=A.sector}return}
 for(const id of R)$(id).selectedIndex=0
 $('rSearch').value=''
 // Die Auswahllisten füllen sich erst mit den Daten, deshalb hier den gewählten Wert ergänzen.
 for(const [id,v,text] of [['rCountry',A.country,A.country&&countryChoice(A.country)],['rGroup',A.group,A.group],['rSector',A.sector,A.sector]])if(v){if(![...$(id).options].some(o=>o.value===v))$(id).add(option(text,v));$(id).value=v}
 rRange.set(time);rLine.reset();location.hash='ransomware'
}

// --- Bedrohungsstufe ------------------------------------------------------
const LEVELS=[['Niedrig','--good'],['Erhöht','--warning'],['Hoch','--serious'],['Kritisch','--critical']], EDGES=[0,30,55,75,100]
let lastAngle=null
function gauge(t,drivers,name='Bedrohungsstufe'){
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
  svg('svg',{viewBox:'0 0 220 134',role:'img','aria-label':T(name)+' '+T(t.level)+(t.score==null?'':', '+t.score+' von 100 Punkten')},arcs,needle,
   svg('text',{x:8,y:130,fill:'var(--muted)','font-size':11},'Niedrig'),svg('text',{x:212,y:130,fill:'var(--muted)','font-size':11,'text-anchor':'end'},'Kritisch')),
  h('div',null,h('div',{cls:'level'},t.step?[h('i',{'aria-hidden':'true',style:'color:var('+LEVELS[t.step-1][1]+')',text:['●','▲','▲','■'][t.step-1]}),T(t.level)]:'? '+t.level,' ',t.score==null?null:h('small',{cls:'caption',text:t.score+' / 100'})),
   // Auf der Startseite zeigen Balken, was die Stufe treibt, statt eines Satzes.
   drivers?h('div',{cls:'drivers'},t.factors.filter(f=>f.share).sort((a,b)=>b.share-a.share).slice(0,3).map(f=>h('div',{title:f.value},h('span',{text:f.name}),h('div',{cls:'track'},h('div',{style:'width:'+Math.min(100,f.score)+'%'}))))):h('p',{text:t.reason}),
   t.partial?tag('Eine Quelle fällt aus','orange'):null,drivers&&t.coverage>=100?null:tag('Datenabdeckung '+t.coverage+' %',t.coverage<100?'orange':tone&&'plain')))
}
// Eigene Betroffenheit: getrennt von der weltweiten Lage, damit ein Produkt ohne Treffer diese nicht senkt.
const OWN_TONES=['plain','green','orange','red']
const ownPart=o=>o?h('div',{cls:'own'},h('h3',{text:'Eigene Betroffenheit'}),tag(['? ','● ','▲ ','■ '][o.step]+T(o.level),OWN_TONES[o.step]),h('ul',null,o.parts.map(p=>h('li',{text:p})))):null
function threatDetails(t,created){
 return h('details',null,h('summary',{text:'Einflussfaktoren, Gewichtung und Datenstand'}),
  table(['Faktor','Gewicht','Punkte','Beitrag','Grundlage'],t.factors.map(f=>[f.name,num(f.weight),f.score==null?'–':num(f.score),f.share==null?'–':f.share.toLocaleString(LOCALE),[f.value,h('br'),h('small',{text:f.rule})]])),
  h('p',{cls:'caption',text:'Stufen: Niedrig unter 30, Erhöht ab 30, Hoch ab 55, Kritisch ab 75 Punkten. Fehlende Faktoren werden nicht geschätzt, die übrigen Gewichte zählen entsprechend mehr. Unter 70 % Abdeckung oder ohne aktuellen KEV-Katalog lautet die Stufe „Unbekannt“. Die Stufe beschreibt die weltweite Lage, eigene Produkte und Systeme stehen getrennt unter „Eigene Betroffenheit“. Die Anzeige ist eine Orientierung, keine amtliche Einstufung. Letzte Auswertung: '+stamp(created)}))
}

// --- Aussehen --------------------------------------------------------------
// Sofort sichtbar, danach beim Konto gespeichert.
function setLook(change){
 applyLook(change);still=look.bewegung==='aus'
 for(const key of ['theme','bewegung'])localStorage.removeItem?.(key)
 SET.aussehen={...SET.aussehen,...change};tellTheme();recolor()
 return sendSettings('speichern',{aussehen:change}).catch(()=>false)
}
// Diagramme messen ihre Schrift beim Zeichnen. Nach einer neuen Dichte entstehen sie noch einmal.
const recolor=()=>{resized();if(page==='meldungen')drawTrend();if(page==='ransomware')drawRansom()}
const tellTheme=()=>tellApp({hell:isLight(),system:look.thema==='system',design:shownTheme()})
// Andere offene Fenster ziehen mit.
addEventListener('storage',e=>{if(e.key==='aussehen'&&e.newValue){applyLook(parsed(e.newValue));still=look.bewegung==='aus'}})

// --- Seiten ---------------------------------------------------------------
const PAGES={uebersicht:'Lage auf einen Blick',risikoprofil:'Risikoprofil',radar:'Branchenradar',empfehlungen:'Empfehlungen',hinweise:'Hinweise',massnahmen:'Maßnahmen',gruppen:'Angreifergruppen',verlauf:'Verlauf',briefing:'Briefing',meldungen:'Meldungen',ransomware:'Ransomware-Radar',auswertung:'Auswertung',lieferketten:'Lieferketten',watchlist:'Watchlist',tenable:'Eigene Systeme',ki:'KI-Zusammenfassungen',quellen:'Datenquellen',zugang:'Zugang',suche:'Suche',einstellungen:'Einstellungen'}
let page='',P_OFF='',world={},state=null,stale=false,finished=null,seen=null,poll
// Alte und neue Seite blenden ineinander, sofern der Browser das kann.
// Adresse -> [Seite, Teil]. Die früheren Seiten der Einrichtung stehen jetzt in den Einstellungen, ihre Adressen gelten weiter.
const MOVED={ki:'ki',zugang:'sicherheit',quellen:'datenquellen'}
function target(){
 const [name,part='']=location.hash.slice(1).split('/')
 if(Object.hasOwn(MOVED,name))return ['einstellungen',MOVED[name]]
 const known=name&&Object.hasOwn(PAGES,name)?name:homePage()
 return [pageEnabled(known)?known:'aus',part,known]
}
function route(focus){
 const change=target()[0]!==page
 if(change&&page&&focus===true&&moving()&&document.startViewTransition){
  const t=document.startViewTransition(()=>showPage(focus));t.ready.catch(()=>{});t.finished.catch(()=>{})
 }else showPage(focus)
}
function showPage(focus){
 const [known,part,wanted]=target(),moved=known!==page||known==='aus'&&P_OFF!==wanted
 page=known;P_OFF=known==='aus'?wanted:''
 if(moved)hideTip()
 if(page!=='uebersicht')leaveBoards()
 if(moved&&!taskDirty())closeTask(true)
 for(const p of [...PAGE_IDS,'aus'])$('page-'+p).hidden=p!==page
 const title=page==='aus'?pageName(P_OFF):page==='meldungen'||page==='einstellungen'||page==='tenable'?pageName(page)||PAGES[page]:PAGES[page]
 $('pageTitle').words=title
 document.title=T(title)+' · '+APP_NAME
 drawSide()
 if(page==='einstellungen')settingsPart(part,moved)
 if(page==='aus')offPage(P_OFF)
 if(moved&&page!=='suche')clearTimeout(qWait)
 if(moved)animateIn($('page-'+page))
 if(moved&&focus===true){scrollTo(0,0);if(document.activeElement!==$('qInput'))$('pageTitle').focus({preventScroll:true})} // Wer gerade sucht, tippt weiter.
 if(page==='meldungen')load(true)
 if(page==='ransomware')loadRansom(true)
 if(page==='tenable')loadSystems(true)
 if(page==='suche'&&moved)runSearch()
 if(state)render()
}

// Die früheren Seiten der Einrichtung haben kein eigenes Element mehr.
const PAGE_IDS=Object.keys(PAGES).filter(p=>!Object.hasOwn(MOVED,p))
// Eine abgeschaltete Seite unter ihrer Adresse: sagen, was los ist, und den Weg zurück zeigen.
function offPage(p){
 const keys=pageFeatures(p),key=keys.find(isFeatureAvailable),home=homePage(),blocked=!key&&whyIdle(keys[0])
 fill('page-aus',h('article',{cls:'panel offPage'},shape(REG.seiten[p]?.symbol||'lupe'),h('h2',{text:'„'+T(PAGES[p])+'“ ist ausgeschaltet'}),
  h('p',{text:key?'Diese Funktion ist in deinen Einstellungen ausgeschaltet. Die Daten sind noch da.':blocked}),
  h('div',{cls:'flex'},key?h('button',{type:'button',cls:'primary',onclick:()=>setFeatureEnabled(key,true),text:'Wieder einschalten'}):FACTS.verwalter&&p==='tenable'?h('a',{cls:'button primary',href:'#einstellungen/integrationen',text:'Einrichten'}):null,h('a',{cls:'button',href:'#'+home,text:'Zur Startseite'}),h('a',{cls:'button',href:'#einstellungen/module',text:'Module und Funktionen'}))))
}

function render(){
 const d=state
 stampLine()
 versionLine(d.version)
 tellApp({own:levelLine('Eigene Stufe',d.mine),world:levelLine('Weltweit',d.threat)})
 for(const el of document.querySelectorAll('[data-admin]'))el.hidden=!d.me.admin
 aiBoxes(d)
 if(page==='einstellungen')settingsPage(d)
 if(page==='tenable')scanPage(d)
 if(page==='uebersicht')boardPage(d)
 if(page==='briefing')briefingPage(d)
 if(page==='auswertung')analysisPage(d)
 if(page==='lieferketten'){chainPage();if(isFeatureEnabled('supplyChain.dependencies'))dependencyPanel()}
 if(page==='watchlist')watchPage(d)
 if(page==='risikoprofil')profilePage()
 if(page==='radar')radarPage()
 if(page==='empfehlungen')guidePage()
 if(page==='hinweise')alertPage()
 if(page==='massnahmen')taskPage()
 if(page==='gruppen')groupPage()
 if(page==='verlauf')coursePage()
 if(!$('kiosk').hidden)kioskPage(d)
}
// Ausgeblendet bleibt nur diese eine Version, die nächste meldet sich wieder.
function versionLine(v){
 $('version').words=' · Version '+v.now
 const box=$('update'),show=!!v.new&&localStorage.getItem('versionAus')!==v.new
 box.hidden=!show
 if(show)fill('update',h('span',{text:'Version '+v.new+' ist da, hier läuft '+v.now+'.'}),link('Was ist neu?',v.notes),link('So aktualisieren',v.guide),
  h('button',{type:'button',cls:'linkish',onclick:()=>{localStorage.setItem('versionAus',v.new);box.hidden=true},text:'Ausblenden'}))
}
// Nur wo die Seite Daten aus einem Zeitraum zeigt
const WITH_SPAN=['uebersicht','briefing','meldungen','ransomware','auswertung']
function stampLine(){
 $('stamp').hidden=!WITH_SPAN.includes(page)
 const d=page==='meldungen'?current:page==='ransomware'?rCurrent:state
 if(!d)return
 const until=d.to||d.end
 $('stamp').words=d.day?'Nur '+date(d.day)+' UTC':until<d.end?date(d.start)+' – '+date(until)+' UTC':'Letzte '+dayList(d.start,d.end).length+' Tage · '+date(d.start)+' – '+date(d.end)+' UTC'
}
// In der macOS-App zeigt das Symbol in der Menüleiste diesen Stand, siehe macos/DarkPulse.swift. In einem Browser geschieht hier nichts.
const told={signedIn:true},macApp=globalThis.webkit?.messageHandlers?.lagebild
const tellApp=change=>{Object.assign(told,change);macApp?.postMessage(told)}
const levelLine=(name,l)=>T(name)+': '+T(l.level)+(l.score==null?'':' ('+l.score+')')
let stateSeq=0
// „stale“ behält den Grund, denn jede andere gelungene Abfrage leert „broken“, ohne dass die Übersicht wieder da wäre.
async function refreshOverview(){
 const token=++stateSeq
 try{const d=await get('/overview');if(token!==stateSeq)return;state=d;stale=false;noticeSettings(d);render();loadTaskLinks();tellAll(d)}catch(e){if(token!==stateSeq)return;fail(e);stale=broken}
}

// --- Übersicht ------------------------------------------------------------
const METRICS=[['critical','Kritische Schwachstellen','CVSS ab 9,0',{score:'9'}],['kev','Wird bereits ausgenutzt','laut CISA-Katalog',{kev:'yes'}],
 ['updates','Update verfügbar','vom Hersteller dokumentiert',{patch:'update'}],['new','Neu seit gestern','Meldungen zu deinen Produkten']]
// Ohne Version lässt sich nicht prüfen, ob ein Produkt betroffen ist. Dann steht das vorn, statt eine große Zahl ohne Aussage zu zeigen.
function metricCards(d,quiet){
 return METRICS.filter(([key])=>key==='new'?isFeatureEnabled('activity')&&isFeatureEnabled('briefing'):isFeatureEnabled('cves')).map(([key,name,info,filters])=>{
  const m=d.metrics[key],any=d.watch.length>0,open=m.total-m.confirmed,blind=Math.min(m.no_version,open),state=!any?'leer':key==='new'?'neu':m.confirmed?'betroffen':blind?'offen':open?'moeglich':'gut'
  const [n,label]={leer:['–','Watchlist ist leer'],neu:[num(m.total),m.total===1?'Meldung':'Meldungen'],betroffen:[num(m.confirmed),'betreffen dich'],offen:[num(open),blind===open?'nicht prüfbar':'möglicherweise'],moeglich:[num(open),'möglicherweise'],gut:['0','keine Treffer']}[state]
  const parts=[symbol(key),h('span',{cls:'metricName',text:name}),h('strong',{text:n}),h('span',{cls:'metricLabel',text:label}),h('small',{text:info}),
   state==='betroffen'&&open?h('small',{text:'dazu '+num(open)+(blind?' ungeprüft, weil die Version fehlt':' mögliche')}):state==='offen'?h('small',{text:blind===open?'Produkt oder Version fehlt':'Bei '+num(blind)+' fehlt die Version'}):null]
  if(quiet)return h('div',{cls:'metric '+state},parts)
  return h('button',{type:'button',cls:'metric '+state,disabled:!any,onclick:()=>{
   if(key==='new'){$('onlyWatch').checked=true;location.hash='#briefing';return}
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
 const only=$('onlyWatch').checked&&isFeatureEnabled('watchlist'),c=only?d.watch_changes:d.changes
 const first=d.fetches.some(f=>f.ok)&&!d.fetches.some(f=>f.previous)
 $('newInfo').words=!d.fetches.some(f=>f.ok)?'Noch kein erfolgreicher Abruf in dieser Version.':
  num(c.total)+' neu, '+num(c.changed)+' geändert in den letzten 24 Stunden.'+(first?' Der erste Abruf legt nur den Vergleichsstand an.':'')+(c.listed>c.items.length?' Angezeigt werden die wichtigsten '+num(c.items.length)+'.':'')
 fill('newItems',c.items.length?[c.items.some(i=>i.state==='new')?h('p',{cls:'flex'},h('span',{cls:'freshKey'},h('i'),'Neu und noch nicht angesehen. Beim Überfahren gilt es als gelesen.'),h('button',{type:'button',cls:'right',data:{key:'gelesen'},onclick:()=>{for(const i of c.items)READ.add(i.kind==='cve'||i.kind==='advisory'?i.id:i.kind+i.id);localStorage.setItem('gelesen',JSON.stringify([...READ].slice(-1500)));newList(state)},text:'Alles gelesen'})):null,tiles('neu',c.items.map(i=>tile({id:i.kind==='cve'||i.kind==='advisory'?i.id:i.kind+i.id,state:i.state,sign:KIND[i.kind],title:h('button',{type:'button',cls:'linkish',onclick:()=>openItem(i),text:i.title}),tags:[badges(i),nameTags(i.names)],
   foot:h('small',{text:[KIND[i.kind],i.kind==='cve'?i.id:'',i.sources.map(nameOf).join(', '),date(i.day)].filter(Boolean).join(' · ')})})),6)]
  :h('p',{cls:'caption',text:only&&!d.watch.length?'Deine Watchlist ist leer.':'Keine neuen oder geänderten Meldungen.'}))
}
$('onlyWatch').onchange=()=>newList(state)
function watchMetrics(d){
 const bare=d.watch.filter(unchecked)
 fill('metrics',metricCards(d))
 fill('metricInfo',!d.watch.length?'Trage unten die Produkte ein, die ihr einsetzt.':bare.length?[h('b',{text:plural(bare.length,'Eintrag hat','Einträge haben')+' kein Produkt oder keine prüfbare Version. '}),'Erst damit kann Lagebild sagen, ob ihr betroffen seid.']:plural(d.watch.length,'Eintrag','Einträge')+', alle prüfbar')
}
function briefingPage(d){scanPanel(d);if(isFeatureEnabled('ticker'))ticker($('tickerView'),d.ticker);if(isFeatureEnabled('activity'))newList(d);briefing(d);if(isFeatureEnabled('briefing.personal'))personalDraw()}
// Kleine Verlaufslinie der letzten 30 Tage, ohne Achsen. Die Zahl daneben trägt die Aussage.
function sparkLine(values){
 const max=Math.max(1,...values),x=i=>i*100/(values.length-1),y=v=>30-26*v/max,line=values.map((v,i)=>x(i).toFixed(1)+' '+y(v).toFixed(1)).join('L')
 return svg('svg',{cls:'spark',viewBox:'0 0 100 32',preserveAspectRatio:'none','aria-hidden':'true'},svg('path',{cls:'fill',d:'M0 32L'+line+'L100 32Z'}),svg('path',{cls:'trendLine',d:'M'+line,'vector-effect':'non-scaling-stroke'}))
}
// Karte mit Kennzahl, Verlauf und Sprung auf die passende Seite.
const jump=({sign,name,value,label,values,tone,go,trend,parts,title})=>h('button',{type:'button',cls:'jump '+(tone||''),title,data:{key:'sprung '+name},onclick:go},h('span',{cls:'jumpHead'},symbol(sign),h('span',{cls:'metricName',text:name}),h('i',{cls:'arrow','aria-hidden':'true',text:'→'})),
 h('strong',{text:value}),h('span',{cls:'metricLabel '+(trend||'')},label),values&&isFeatureEnabled('trends')?sparkLine(values):parts?shares(parts):null)
// Anteile als Balken mit Beschriftung.
const shares=parts=>{const some=parts.filter(p=>p[1]);return some.length?h('span',{cls:'shares'},h('span',{cls:'shareBar','aria-hidden':'true'},some.map(([,n,color])=>h('i',{style:'flex:'+n+';background:'+color}))),h('small',null,some.map(([name,n,color],i)=>[i?' ':'',h('span',null,h('i',{cls:'mark',style:'background:'+color}),num(n)+' '+name)]))):null}
// Die Zahl gilt für die letzten 7 Tage mit heute. Verglichen werden nur volle Tage: die 7 bis gestern mit den 7 davor.
function trendOf(values){
 const sum=(a,b)=>values.slice(a,b).reduce((x,y)=>x+y,0),now=sum(-7),before=sum(-15,-8),change=before?Math.round((sum(-8,-1)/before-1)*100):null
 return {now,trend:change>0?'steigt':change<0?'sinkt':'',text:change==null?'in 7 Tagen':change?(change>0?'▲ ':'▼ ')+num(Math.abs(change))+' % zur Vorwoche':'wie in der Vorwoche',
  title:change==null?null:'Die Zahl umfasst die letzten 7 Tage mit heute. Der Vergleich stellt die 7 vollen Tage bis gestern den 7 Tagen davor gegenüber. Tage nach UTC.'}
}
let hot=null,hotKey='',hotSeq=0
function supplierCard(){
 const named=hot?.alerts||[],sure=named.filter(a=>a.warned==='berichtet').length
 return jump({sign:'Lieferant',name:'Lieferanten im Fokus',value:hot?num(named.length):'–',label:hot?'als Opfer genannt':'wird geladen',tone:sure?'betroffen':'',parts:[['belegt',sure,'var(--critical)'],['nur behauptet',named.length-sure,'var(--serious)']],go:()=>{location.hash='#lieferketten'}})
}
function jumps(d){
 const row=name=>d.heatmap.rows.find(r=>r.name===name)?.values||[],to=page=>()=>{location.hash='#'+page},cards=[]
 const week=(sign,name,source,go)=>{const values=row(source),t=trendOf(values);if(!isFeatureEnabled('trends'))Object.assign(t,{text:'in 7 Tagen',trend:'',title:null});cards.push(jump({sign,name,value:num(t.now),label:t.text,trend:t.trend,title:t.title,values,go}))}
 if(isFeatureEnabled('ransomware'))week('Ransomware','Ransomware-Vorfälle','Ransomware-Vorfälle',to('ransomware'))
 const cves=isFeatureEnabled('cves')
 if(cves)week('kritisch','Kritische Schwachstellen','Davon kritisch',()=>openList('critical',{}))
 if(cves)week('Ausnutzung','Neu ausgenutzt','KEV-Aufnahmen',()=>openList('kev',{}))
 if(isFeatureEnabled('supplyChain.awards'))cards.push(supplierCard())
 const total=k=>d.watch.reduce((n,w)=>n+w[k],0),open=d.watch.filter(unchecked).length,own=total('confirmed')
 if(isFeatureEnabled('watchlist'))cards.push(jump({sign:'kev',name:'Unsere Produkte',value:d.watch.length?num(own):'–',tone:own?'betroffen':open||!d.watch.length?'offen':'gut',label:!d.watch.length?'Noch nichts hinterlegt':own?'sicher betroffen':open?plural(open,'Eintrag','Einträge')+' nicht prüfbar':'keine bestätigten Treffer',parts:[['betroffen',own,'var(--critical)'],['offen',total('possible'),'var(--serious)'],['nicht betroffen',total('excluded'),'var(--good)']],go:to('watchlist')}))
 const s=d.scan
 if(isFeatureEnabled('tenable')&&s.ok)cards.push(jump({sign:'System',name:'Eigene Systeme',value:num(s.levels[2]),tone:s.levels[2]?'betroffen':'gut',label:'sofort handeln',go:to('tenable')}))
 else if(isFeatureEnabled('activity')&&isFeatureEnabled('briefing'))cards.push(jump({sign:'new',name:'Neu seit gestern',value:num(d.changes.total),label:'Meldungen aus allen Quellen',parts:Object.entries(d.changes.items.filter(i=>i.state==='new').reduce((n,i)=>({...n,[i.kind]:(n[i.kind]||0)+1}),{})).sort((a,b)=>b[1]-a[1]).slice(0,3).map(([k,n])=>[KIND[k],n,SYMBOLS[KIND[k]][1]]),go:to('briefing')}))
 // Sind die meisten Bereiche ausgeschaltet, etwa im Profil „Management“, stehen hier die beiden Stufen. Leer ist die Reihe nie.
 const level=(name,l,page)=>jump({sign:'kritisch',name,value:l.score==null?'?':num(l.score),label:'Stufe '+l.level,tone:['','gut','offen','betroffen','betroffen'][l.step],go:to(page)})
 if(cards.length<3){if(isFeatureEnabled('riskProfile'))cards.unshift(level('Eigene Bedrohungsstufe',d.mine,'risikoprofil'));cards.push(level('Globale Bedrohungsstufe',d.threat,pageEnabled('briefing')?'briefing':homePage()))}
 fill('jumps',cards)
}
// Zuerst belegte Vorfälle, darin die Lieferanten mit den meisten Auftraggebern.
const weight=a=>a.current*(a.warned==='berichtet'?4:1)
async function hotSuppliers(){
 if(!isFeatureEnabled('supplyChain.awards'))return
 const token=++hotSeq
 try{
  const list=await get('/supply',{part:'firms',country:C.country,sector:C.sector})
  if(token!==hotSeq)return
  hot={alerts:list.alerts.filter(a=>a.part==='firms').sort((a,b)=>weight(b)-weight(a))}
  // Nur diese Karte tauschen. Würden alle neu gezeichnet, bräche das Hochzählen der anderen ab.
  const card=supplierCard(),old=$('jumps').querySelector('[data-key="'+card.dataset.key+'"]')
  if(old&&old.querySelector('strong').textContent!==card.querySelector('strong').textContent){const held=old===document.activeElement;old.replaceWith(card);if(held)card.focus({preventScroll:true});animateIn(card)}
  if(!hot.alerts.some(a=>a.key===hotKey))hotKey=hot.alerts[0]?.key||''
  fill('hotInfo',hotKey?null:'Kein Lieferant wurde in den letzten 30 Tagen als Opfer genannt.')
  if(hotKey)await hotShow(hotKey,token)
 }catch(e){if(token===hotSeq){$('hotInfo').words='Die Lieferanten konnten nicht geladen werden. '+e.message}}
}
async function hotShow(key,token=++hotSeq){
 hotKey=key
 fill('hotTabs',hot.alerts.slice(0,5).map(a=>h('button',{type:'button',cls:a.warned,data:{key:'heiss '+a.key},'aria-pressed':String(a.key===key),onclick:()=>hotShow(a.key).catch(fail)},h('i',{cls:'dot'}),a.name,h('small',{text:num(a.current)}))))
 const d=await get('/supply',{part:'firms',id:key,country:C.country,sector:C.sector})
 if(token!==hotSeq||page!=='uebersicht')return
 const draw=()=>chainMap($('hotMap'),d,{firm:true,scope:'',size:[6,5],open:toChain,redraw:draw,plain:true})
 draw()
 const a=d.alerts[0]
 fill('hotInfo',a?[claimTag(a),' '+date(a.day)+' · ',a.sources[0]?link(a.sources[0].source||a.sources[0].name||'Quelle',a.sources[0].url):null]:null)
}
function briefing(d){
 const b=d.briefing
 fill('threatWhy',threatDetails(d.threat,b?.created))
 for(const a of document.querySelectorAll('a[href^="/briefing.pdf"]'))a.hidden=!b
 if(!b)return fill('briefing',h('p',{cls:'caption',text:'Das Briefing entsteht mit der ersten Aktualisierung.'}))
 const point=p=>h('li',null,p.text,p.url?[' ',link(p.source,p.url)]:null)
 fill('briefing',h('p',{cls:'caption',text:'Datenabruf '+stamp(b.data_to)+(Date.parse(b.data_to)-Date.parse(b.data_from)>864e5?', älteste Quelle '+stamp(b.data_from):'')+' · Text erzeugt '+stamp(b.created)+' nach festen Regeln'}),
  h('p',{cls:'leadText'},h('b',{text:'Stufe '+b.threat.level+'. '}),b.threat.reason),ownPart(b.own),
  h('div',{cls:'briefingParts'},h('section',null,h('h3',{text:'Relevante Änderungen'}),h('ul',{cls:'points'},b.points.map(point))),
   h('section',null,h('h3',{text:'Beobachtungspunkte'}),b.observe.length?h('ul',{cls:'points'},b.observe.map(point)):h('p',{cls:'caption',text:'Keine besonderen Beobachtungspunkte.'}))),
  !isFeatureEnabled('watchlist')?null:[h('h3',{text:'Betroffene Produkte aus der Watchlist'}),
  b.products.length?h('div',{cls:'tiles'},b.products.map(p=>tile({title:p.name,tone:p.confirmed?'berichtet':'',tags:p.version?null:tag('Version fehlt','orange'),facts:[['Bestätigt',num(p.confirmed)],['Möglich',num(p.possible)],['Im KEV',num(p.kev)]]}))):h('p',{cls:'caption',text:'Keine Produkte hinterlegt.'})],
  !isFeatureEnabled('advice')?null:[h('h3',{text:'Priorisierte Updates'}),
  b.updates.length?h('div',{cls:'tiles'},b.updates.map((u,i)=>tile({sign:'updates',key:'update '+u.id,title:cveButton(u.id,(i+1)+'. '+u.title),tags:u.hosts?tag('Auf '+plural(u.hosts,'eigenem System','eigenen Systemen'),'red'):null,
    facts:[u.products.length&&['Betrifft',u.products.join(', ')+(u.versions?' ('+u.versions+')':'')],u.finding&&['Watchlist',u.finding]],foot:[h('b',{text:u.advice}),link(u.url.split('/')[2]||'Quelle',u.url)]},h('p',{cls:'caption',text:u.id+' · '+u.why}),u.note?h('p',{text:u.note}):null))):h('p',{cls:'caption',text:'Keine Einträge mit hoher Dringlichkeit.'})])
}

// --- Ticker ---------------------------------------------------------------
let paused=localStorage.getItem('ticker')==='paused'
const tickerKeys=new WeakMap()
function ticker(view,items){
 const key=JSON.stringify([items.map(i=>i.id),calm.matches])
 if(tickerKeys.get(view)===key)return
 tickerKeys.set(view,key)
 const list=copy=>h('ul',copy?{'aria-hidden':'true',inert:true}:null,items.map(i=>h('li',null,
  h('small',{text:(i.at?new Date(i.at).toLocaleString(LOCALE,{day:EN?'numeric':'2-digit',month:EN?'short':'2-digit',hour:'2-digit',minute:'2-digit'}):date(i.day))+' · '},raw(i.source)),h('a',{href:i.url,target:'_blank',rel:'noopener noreferrer',text:i.title}))))
 if(!items.length)return fill(view,h('p',{cls:'caption',style:'padding:0 14px',text:'Noch keine Meldungen.'}))
 const row=h('div',{cls:'tickerRow'},list(false),calm.matches?null:list(true))
 fill(view,row)
 if(!calm.matches){row.style.setProperty('--duration',Math.max(40,items.reduce((s,i)=>s+i.title.length,0)/9)+'s');row.classList.add('moving')}
 tickerState()
}
function tickerState(){
 document.body.classList.toggle('paused',paused)
 $('tickerToggle').words=paused?'Fortsetzen':'Pause'
 $('tickerToggle').hidden=calm.matches
}
$('tickerToggle').onclick=()=>{paused=!paused;localStorage.setItem('ticker',paused?'paused':'');tickerState()}
calm.onchange=()=>state&&render()

// --- Diagramme ------------------------------------------------------------
const dayList=(start,end)=>Array.from({length:Math.round((Date.parse(end)-Date.parse(start))/864e5)+1},(_,i)=>new Date(Date.parse(start)+864e5*i).toISOString().slice(0,10))
// Runde Achse mit vier gleichen Schritten, etwa 0, 40.000, 80.000 statt krummer Werte.
function axisMax(values){
 const raw=Math.max(1,...values)/4,p=10**Math.floor(Math.log10(raw))
 return 4*([1,1.5,2,2.5,3,4,5,6,8,10].map(m=>m*p).find(s=>s>=raw-1e-9&&Number.isInteger(s))??Math.ceil(raw))
}
function trend(target,{daily,start,end,to,day,color,unit,pick}){
 // Gezeichnet wird in Einheiten zu 14 Punkt je rem. So wächst das Diagramm mit der Schrift.
 const el=$(target),unitSize=parseFloat(getComputedStyle(document.documentElement).fontSize)/14,w=el.clientWidth/unitSize
 if(!w)return
 const days=dayList(start,end),last=days.length-1,shown=day||days.indexOf(to)<0?last:days.indexOf(to),chosen=days.indexOf(day)
 const values=days.map(day=>daily[day]||0),max=axisMax(values)
 const left=49,x=i=>left+i*(w-left-20)/last,y=v=>174-155*v/max
 const points=values.slice(0,shown+1).map((v,i)=>x(i)+','+y(v)).join(' ')
 const dot=svg('g',{visibility:'hidden'},svg('path',{stroke:'var(--axis)',d:'M0 19V174'}),svg('circle',{r:5,fill:color,stroke:'var(--box)','stroke-width':2}))
 const ticks=Array.from({length:w<480?4:7},(_,i)=>Math.round(i*last/(w<480?3:6)))
 const chart=svg('svg',{viewBox:`0 0 ${w} 205`,role:'img','aria-label':'Tagesverlauf, '+num(values.reduce((a,b)=>a+b,0))+' '+unit},
  [0,1,2,3,4].map(i=>[svg('path',{stroke:'var(--gridline)',d:`M${left} ${y(max*i/4)}H${x(last)}`}),svg('text',{x:40,y:y(max*i/4)+4,'text-anchor':'end'},num(max*i/4))]),
  [...new Set(ticks)].map(i=>svg('text',{x:x(i),y:198,'text-anchor':'middle'},shortDate(days[i]))),
  chosen<0?null:svg('rect',{x:x(chosen)-6,y:19,width:12,height:155,rx:3,fill:color,opacity:.35}),
  svg('polygon',{points:`${left},174 ${points} ${x(shown)},174`,fill:color,opacity:.12}),
  svg('polyline',{cls:'trendLine',points,stroke:color,'stroke-width':2,'stroke-linejoin':'round','stroke-linecap':'round',fill:'none'}),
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
 fill(el,chart,Object.assign(numbers('Tag',days.slice(0,shown+1),[{name:unit,values}]),{open}))
}
function bars(target,rows,{pick,active,empty='Keine Daten in dieser Auswahl.',note}={}){
 const max=Math.max(1,...rows.map(r=>r[1]))
 fill(target,rows.length?rows.map(([name,n,extra])=>h('div',{cls:'bar'},h('div',{cls:'flex'},SYMBOLS[name]?symbol(name,'small'):null,
  pick?h('button',{type:'button',cls:'linkish name',title:name,data:{key:name},'aria-pressed':String(active===name),onclick:()=>pick(name),text:(active===name?'✓ ':'')+name}):h('span',{cls:'name',title:name,text:name}),
  h('b',{cls:'right',text:num(n)}),extra?h('small',{text:extra}):null),h('div',{cls:'track'},h('div',{style:'width:'+100*n/max+'%'})))):h('p',{cls:'caption',text:empty}),note?h('p',{cls:'caption',text:note}):null)
}

// Säulen je Tag, gestapelt. Jede Säule ist mit Maus und Tastatur wählbar, die Pfeiltasten wechseln den Tag.
function columns(target,{days,series,chosen,pick,unit,per='Tag',table=true}){
 const el=typeof target==='string'?$(target):target,unitSize=parseFloat(getComputedStyle(document.documentElement).fontSize)/14,w=el.clientWidth/unitSize,H=262,base=226,top=14
 if(!w)return
 const totals=days.map((_,i)=>series.reduce((a,s)=>a+s.values[i],0)),max=axisMax(totals),left=Math.max(40,num(max).length*8+12)
 const step=(w-left-4)/days.length,bw=Math.min(24,Math.max(3,step-Math.max(2,step*.28))),y=v=>(base-top)*v/max
 const every=Math.ceil(46/step),start=Math.max(0,days.indexOf(chosen)<0?days.length-1:days.indexOf(chosen))
 const bars=days.map((day,i)=>{
  const x=left+i*step+(step-bw)/2,parts=[]
  let foot=base
  series.forEach((s,k)=>{
   const v=s.values[i]
   if(!v)return
   // Der Abstand zwischen den Teilen geht vom Teil selbst ab, damit die Säule nicht höher wird als ihr Wert.
   const full=Math.max(1.5,y(v)),height=full>4?full-2:full,last=!series.slice(k+1).some(o=>o.values[i]),r=last?Math.min(4,bw/2,height):0
   parts.push(svg('path',{d:`M${x} ${foot}V${foot-height+r}q0 ${-r} ${r} ${-r}H${x+bw-r}q${r} 0 ${r} ${r}V${foot}Z`,fill:s.color}))
   foot-=full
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
 const chart=svg('svg',{viewBox:`0 0 ${w} ${H}`,role:'group','aria-label':'Säulendiagramm je '+per+', '+num(totals.reduce((a,b)=>a+b,0))+' '+unit},
  [0,1,2,3,4].map(i=>[svg('path',{stroke:'var(--gridline)',d:`M${left} ${base-y(max*i/4)}H${w}`}),svg('text',{x:left-8,y:base-y(max*i/4)+4,'text-anchor':'end'},num(max*i/4))]),
  bars,days.map((d,i)=>(days.length-1-i)%every?null:svg('text',{x:left+i*step+step/2,y:base+22,'text-anchor':'middle'},shortDate(d))))
 fill(el,h('div',{cls:'columnChart'},chart),table?numbers(per,days,series):null)
}

// --- Weltkarte ------------------------------------------------------------
const regions=new Intl.DisplayNames([LANG],{type:'region'})
const country=code=>{if(world[code])return world[code][EN?1:0];try{return regions.of(code)}catch{return code}}
// Flaggen sind Schriftzeichen aus dem zweistelligen Ländercode. Länder, die auf der Karte fehlen, etwa Malta, kommen schon mit ihm an. Windows zeigt statt der Flagge die beiden Buchstaben.
const flag=code=>String.fromCodePoint(...[...world[code]?.[5]??(/^[A-Z]{2}$/.test(code)?code:'')].map(c=>c.charCodeAt(0)+127397))
const flagged=code=>(flag(code)+'\u00a0'+country(code)).trim()
// In Auswahllisten steht die Flagge hinten, sonst findet das Tippen des Anfangsbuchstabens kein Land mehr.
const countryChoice=code=>(country(code)+' '+flag(code)).trim()
const views={}
function worldMap(target,{locations,color,selected,pick,unit,focus}){
 const el=$(target),view=views[target]??={x:0,y:0,k:1}
 const max=Math.max(1,...Object.values(locations)),shapes=[],marks=[]
 for(const [code,[,,x,y,path]] of Object.entries(world)){
  const name=flagged(code)
  const n=locations[code]||0,hit=n||code===selected?{code}:null
  const shape=svg('path',{d:path,data:hit,stroke:code===selected?'var(--ink)':'var(--coast)','stroke-width':code===selected?2:1,'vector-effect':'non-scaling-stroke',fill:n?'var(--land-on)':'var(--land)'})
  shape.onpointermove=e=>tip(shape,e.clientX,e.clientY,name+' · '+num(n)+' '+unit)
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
 // Die am stärksten betroffenen Länder senden Wellen aus.
 const pings=marks.slice(0,6).map(([,dot],i)=>Object.assign(svg('circle',{cls:'ping',cx:dot.getAttribute('cx'),cy:dot.getAttribute('cy'),stroke:color,'stroke-width':1.5,'vector-effect':'non-scaling-stroke',style:'--i:'+i}),{size:dot.size}))
 const map=svg('svg',{role:'img','aria-label':'Weltkarte: '+num(Object.keys(locations).length)+' Länder, Werte stehen in der Liste daneben'},shapes,pings,marks.map(m=>m[1]))
 const apply=()=>{
  view.k=Math.min(12,Math.max(1,view.k))
  const w=1080/view.k,t=440/view.k
  view.x=Math.min(1080-w,Math.max(0,view.x));view.y=Math.min(440-t,Math.max(0,view.y))
  map.setAttribute('viewBox',[view.x,view.y,w,t].join(' '))
  map.style.touchAction=view.k>1?'none':'pan-y'
  for(const dot of [...marks.map(m=>m[1]),...pings])dot.setAttribute('r',dot.size/Math.sqrt(view.k))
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
 fill(target,rows.length?rows.map(([code,n],i)=>h('button',{type:'button',data:{key:code},'aria-pressed':String(selected===code),onclick:()=>pick(code)},h('span',{text:String(i+1).padStart(2,'0')}),flagged(code),h('strong',{cls:'right',text:num(n)}))):h('p',{cls:'caption',text:'Keine Länder in dieser Auswahl.'}))
}

// --- Zeitraum -------------------------------------------------------------
const PRESETS=[['Heute',{day:'heute'}],['Gestern',{day:'gestern'}],['7 Tage',{days:'7'}],['14 Tage',{days:'14'}],['30 Tage',{days:'30'}]]
function picker(target,reload){
 let mode={days:'30'},before=mode,shown=''
 const same=(a,b)=>a.day===b.day&&a.days===b.days
 const buttons=PRESETS.map(([text,value])=>h('button',{type:'button',text,onclick:()=>choose(value)}))
 const input=h('input',{type:'date'})
 const show=()=>{buttons.forEach((b,i)=>b.setAttribute('aria-pressed',String(same(mode,PRESETS[i][1]))));input.value=shown;input.classList.toggle('leer',!shown)}
 const choose=value=>{set(value);reload()}
 const set=value=>{if(!mode.day)before=mode;mode=value;shown=value.day?.includes('-')?value.day:'';show()}
 // Während des Tippens entstehen kurz ungültige Daten. Sie werden beim Verlassen des Feldes verworfen.
 input.onchange=()=>{if(!input.value)choose(before);else if(input.checkValidity())choose({day:input.value})}
 input.oninput=()=>input.classList.toggle('leer',!input.value) // siehe dayInput() in aufgabe.js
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
 const label=()=>{const d=range[input.value],end=+input.value===range.length-1;out.words=end?'Bis heute, '+date(d):'Bis '+date(d);input.setAttribute('aria-valuetext',out.textContent)}
 const stop=()=>{clearTimeout(timer);timer=null;button.words='▶ Verlauf'}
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
  label();button.words='❚❚ Anhalten';timer=setTimeout(step,450);await reload()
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
const COLORS=['var(--s1)','var(--critical)','var(--serious)','var(--t-violet)','var(--t-cyan)','var(--warning)'],KIND_FEATURE={news:'news',advisory:'advisories'},kindAllowed=k=>isFeatureEnabled(KIND_FEATURE[k]||'cves')
const FIELDS=['country','topic','sector','source','severity','score','epss','kev','patch','watch','scan','newness','relevance','sort','layer']
let filter=4,offset=0,shown=0,seq=0,timer,vendorFilter='',current
const line=slider('timeline','days',()=>load(true))
const range=picker('range',()=>{line.reset();return load(true)})
const LAYERS={mention:['Länder in den Schlagzeilen','Land, Ort oder bekannte Firma in der Überschrift, kein Nachweis des Angriffsorts','Artikel','var(--mention)'],
 incident:['Gemeldete Vorfälle nach Land','Ransomware-Vorfälle mit öffentlichem Bericht, Land laut Quelle · nur der Zeitraum filtert, Auswahl öffnet den Radar','Vorfälle','var(--serious)'],
 origin:['Zugeschriebene Herkunft','Formulierungen wie „Russian hackers“ in Titeln · Zuschreibung, kein Beweis','Artikel','var(--s1)']}
for(const id of FIELDS)$(id).onchange=()=>{if(id==='layer')$('country').value='';load(true)}
function resetFilters(){
 for(const id of FIELDS)$(id).selectedIndex=0
 $('search').value='';vendorFilter='';range.reset();line.reset()
}
function choose(code){
 if($('layer').value==='incident'){
  for(const id of R)$(id).selectedIndex=0
  $('rSearch').value='';rRange.set(range.params());rLine.reset()
  if(!$('rCountry').querySelector('[value="'+code+'"]'))$('rCountry').add(option(countryChoice(code),code))
  $('rCountry').value=code;$('rStatus').value='belegt';location.hash='ransomware';return
 }
 $('country').value=$('country').value===code?'':code;load(true)
}
// Ein Filter, der mit seiner Funktion ausgeblendet ist, wirkte sonst unsichtbar weiter.
function dropHidden(ids){for(const id of ids){const el=$(id);if(el.closest('[data-off]')||el.selectedOptions?.[0]?.matches('[data-off]'))el.selectedIndex=0}}
async function load(reset=false){
 dropHidden(FIELDS)
 if(reset)offset=0
 if(!kindAllowed(KEYS[filter]))filter=KEYS.findIndex(kindAllowed)
 if(filter<0){filter=4;return}
 const token=++seq,kind=KEYS[filter],group=kind==='news'?'news':kind==='advisory'?'advisory':'cve'
 for(const el of document.querySelectorAll('#tools [data-for]')){el.hidden=!el.dataset.for.split(' ').includes(group);if(el.tagName==='OPTION')el.disabled=el.hidden}
 if(!state?.tenable.active){$('scan').hidden=true;if(state)$('scan').value=''}
 if(group!=='cve'&&$('watch').value==='excluded')$('watch').value=''
 if(group!=='cve'&&['score','epss'].includes($('sort').value))$('sort').value=''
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
  $('mapPanel').hidden=!news||!isFeatureEnabled('worldMap')&&!isFeatureEnabled('rankings');$('topicPanel').hidden=!news
  $('vendorNote').hidden=!vendorFilter||group!=='cve'
  fill('vendorNote','Hersteller: ',h('b',{text:vendorFilter}),' ',h('button',{type:'button',cls:'linkish',onclick:()=>{vendorFilter='';load(true)},text:'Filter entfernen'}))
  if(news){
   options('source','Alle Medien',d.publishers,true);options('sector','Alle Branchen',d.all_sectors)
   mapView(d)
   $('topicCount').words=num(d.counts[4])+' Artikel · automatisch zugeordnet'
   bars('topics',Object.entries(d.topics),{pick:t=>{$('topic').value=$('topic').value===t?'':t;load(true)},active:$('topic').value})
  }else if(group==='advisory')options('source','Alle Quellen',['AWS','BSI / CERT-Bund','CERT@VDE','CERT-EU','CERT-FR','CERT.at','Cisco','Fortinet','GitHub Advisories','NHS England'])
  drawTrend()
  fill('cards',LABELS.map((l,i)=>!kindAllowed(KEYS[i])?null:h('button',{type:'button',data:{key:KEYS[i]},cls:filter===i?'active':'',style:'--tone:'+COLORS[i],'aria-pressed':String(filter===i),onclick:()=>{filter=i;$('source').value='';load(true)}},h('span',{text:l}),h('strong',{text:num(i===5?d.advisory_count:d.counts[i])}),h('small',{text:NOTES[i]}))))
  $('list').words=LABELS[filter]
  $('brief').words=news?'Das Datum zeigt die Veröffentlichung. Mehrere Artikel können denselben Vorfall beschreiben.':group==='advisory'?'Das Datum zeigt die letzte Aktualisierung des Hinweises.':
   'Schwere (CVSS), Prognose (EPSS) und bestätigte Ausnutzung (KEV) sind getrennte Bewertungen. In der Auswahl sind '+num(d.counts[1])+' CVEs mit bestätigter Ausnutzung, davon '+num(d.counts[3])+' mit Ransomware-Bezug.'+(d.epss_day?' EPSS-Bewertung vom '+date(d.epss_day)+'.':'')
  const rows=d.rows.map(news?articleRow:group==='advisory'?advisoryRow:cveRow)
  $('rows').className='grid '+(group==='cve'?'cve':'article')
  fill('rows',group==='cve'?h('div',{cls:'row head','aria-hidden':'true'},['CVE-ID','Schwachstelle','CVSS','EPSS','CISA KEV'].map(t=>h('span',{text:t})),h('span',{cls:'patch',text:'Update'}),h('span',{text:'Datum'})):null,rows.length?rows:h('p',{cls:'empty',text:d.day?'Am '+date(d.day)+' gibt es keine Treffer in dieser Auswahl.':'Keine Treffer in dieser Auswahl.'}))
  $('total').words=d.total?num(offset*30+1)+'–'+num(offset*30+d.rows.length)+' von '+num(d.total):'Keine Treffer'
  $('prev').disabled=!offset;$('next').disabled=(offset+1)*30>=d.total
 }catch(e){if(token===seq){offset=shown;$('prev').disabled=!offset;$('next').disabled=false;fail(e)}}
}
// Namen von Medien bleiben, wie sie sind: „Heute“ ist eine Zeitung.
function options(id,all,values,names=false){
 const old=$(id).value
 $(id).replaceChildren(option(all,''),...[...new Set([...values,...(old?[old]:[])])].map(v=>names?new Option(v,v):option(v,v)))
 $(id).value=old
}
function drawTrend(){
 if(!current||!isFeatureEnabled('charts'))return
 const unit=filter===4?'Artikel':filter===5?'Sicherheitshinweise':'CVEs'
 $('chartTitle').words=LABELS[filter]+' im Zeitverlauf'
 $('legend').words=num(current.total)+' '+unit+' · '+(filter===4?'Veröffentlichung':filter===5?'letzte Aktualisierung':'Veröffentlichung oder KEV-Aufnahme')+(current.day?' · zweiter Klick auf den Tag hebt die Auswahl auf':' · Klick auf einen Tag zeigt nur diesen')
 trend('trend',{...current,color:COLORS[filter],unit,pick:range.toggle})
}
function mapView(d){
 const [title,caption,unit,color]=LAYERS[$('layer').value],selected=$('country').value
 $('mapTitle').words=title;$('mapCaption').words=caption
 $('mapInfo').words=plural(Object.keys(d.locations).length,'Land','Länder')+' · Zählung in '+unit+($('layer').value==='incident'?'n':'n, Mehrfachnennungen möglich')
 if(isFeatureEnabled('worldMap'))worldMap('map',{locations:d.locations,color,unit,selected,pick:choose})
 ranking('rank',d.locations,selected,choose)
 const c=d.country_info
 fill('countryInfo',c?[h('b',{text:flagged(selected)}),h('dl',null,[['Artikel mit Bezug zum Land',c.mentions],['Artikel mit Herkunftszuschreibung',c.origins],['Vorfälle mit Medienbericht',c.reported],['Unbestätigte Behauptungen',c.claimed]].map(([t,n])=>[h('dt',{text:t}),h('dd',{text:num(n)})])),d.day?null:spark(c,d)]:null)
}
function spark(c,d){
 const days=dayList(d.start,d.end),total=days.map(x=>(c.daily[x]||0)+(c.incident_daily[x]||0)),max=Math.max(1,...total)
 return h('div',null,h('small',{text:'Verlauf: Nennungen und Vorfälle je Tag'}),svg('svg',{viewBox:'0 0 300 44',style:'width:100%;display:block',role:'img','aria-label':'Höchster Tageswert '+max},total.map((v,i)=>hover(svg('g',null,svg('rect',{x:i*300/days.length,y:0,width:300/days.length,height:44,fill:'transparent'}),svg('rect',{x:i*300/days.length+1,y:42-40*v/max,width:Math.min(24,300/days.length-2),height:40*v/max+(v?1:0),rx:1.5,fill:'var(--s1)'})),num(v)+' · '+date(days[i])))))
}
const cveRow=r=>fresh(h('button',{type:'button',cls:'row',onclick:()=>showCve(r.id)},h('span',{cls:'id'},symbol(r.score>=9?'kritisch':'CVE'),r.id),h('span',{cls:'title'},h('span',{cls:'cut',text:r.title||r.name||r.description||'Keine Beschreibung'}),badges(r),taskTag('cve',r.id)),
 h('span',{data:{label:'CVSS'}},h('span',{cls:'tag '+(r.score>=9?'red':r.score>=7?'orange':'plain'),'aria-label':'CVSS '+cvss(r.score),text:cvss(r.score)})),h('span',{data:{label:'EPSS'},'aria-label':'EPSS '+percent(r.epss),title:r.epss_day?'Bewertung vom '+date(r.epss_day):null,text:percent(r.epss)}),
 h('span',{data:{label:'KEV'}},r.added?tag(r.ransom?'Ransomware':'Ausgenutzt',r.ransom?'purple':'red'):'–'),h('span',{cls:'patch',data:{label:'Update'}},r.patch===1?tag('Update','green'):r.patch===2?tag('Workaround'):r.patch===3?h('small',{text:'Nur Hinweis'}):h('small',{text:'–'})),h('time',{text:date(r.added||r.pub)})),r.id,r.state)
const articleRow=r=>fresh(h('button',{type:'button',cls:'row article',onclick:()=>showArticle(r)},symbol(r.topic),h('span',{cls:'title'},h('b',null,raw(r.title)),h('br'),h('small',{text:[r.topic,r.sector==='Unbekannt'?'':r.sector,...r.codes.map(flagged)].filter(Boolean).join(' · ')+' '}),badges(r),taskTag('meldung',r.url)),h('small',null,raw(r.source)),h('time',{text:r.published?new Date(r.published).toLocaleString(LOCALE,{day:EN?'numeric':'2-digit',month:EN?'short':'2-digit',year:'2-digit',hour:'2-digit',minute:'2-digit'}):date(r.day)})),r.title,r.state)
const TONE={kritisch:'red',hoch:'orange'}
const advisoryRow=r=>fresh(h('button',{type:'button',cls:'row article',onclick:()=>showAdvisory(r)},symbol(r.severity in SYMBOLS?r.severity:'ohne Stufe'),h('span',{cls:'title'},h('b',{text:r.title}),h('br'),h('small',{text:'Stufe '+(r.severity||'unbekannt')+' · '+r.id+(r.cves.length?' · '+plural(r.cves.length,'CVE','CVEs'):'')+' '}),badges(r),taskTag('meldung',r.id),r.unpatched?tag('Ohne Update','red'):null),h('small',{text:r.source}),h('time',{text:date(r.updated)})),r.id,r.state)
$('search').oninput=()=>{clearTimeout(timer);timer=setTimeout(()=>load(true),350)}
$('reset').onclick=()=>{resetFilters();load(true)}
for(const [id,by] of [['next',1],['prev',-1]])$(id).onclick=async()=>{offset=Math.max(0,offset+by);await load();$('list').scrollIntoView({block:'start'});$('list').focus({preventScroll:true})}

// --- Einzelansicht --------------------------------------------------------
if(!('closedBy' in HTMLDialogElement.prototype)){
 const outside=e=>{if($('detail').getAttribute('closedby')!=='any')return false;const r=$('detail').getBoundingClientRect();return e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom}
 let pressed=false
 $('detail').addEventListener('pointerdown',e=>{pressed=outside(e)})
 $('detail').addEventListener('pointerup',e=>{if(pressed&&outside(e))$('detail').close()})
}
// Eine späte Antwort darf keinen neueren Dialog ersetzen und keinen geschlossenen wieder öffnen.
let dSeq=0
$('detail').addEventListener('close',()=>{dSeq++})
function dialog(title,...content){
 dSeq++
 $('detail').setAttribute('closedby','any')
 fill('info',h('h1',{id:'detailTitle'},title),content)
 if(!$('detail').open)$('detail').showModal()
 $('detail').scrollTop=0
}
function showArticle(r){
 dialog(raw(r.title),h('p',{cls:'caption'},raw(r.source),' · '+(r.published?stamp(r.published):date(r.day))),badges(r),relevancePart(r.relevance),taskSource('tasks.fromNews',{titel:CHECK+r.title,prioritaet:relevancePriority(r.relevance),bezug:[refOf('meldung',r.url,r.title,r.url)]}),h('h3',{text:'Thema und Branche'}),h('p',{text:r.topic+' · Branche: '+r.sector}),
  h('h3',{text:'Erkannte Länder'}),h('p',{text:r.codes.map(flagged).join(', ')||'Kein Land erkannt'}),r.origins.length?[h('h3',{text:'Zugeschriebene Herkunft'}),h('p',{text:r.origins.map(flagged).join(', ')})]:null,
  h('p',{cls:'caption',text:'Das Datum bezieht sich auf die Veröffentlichung. Thema, Branche und Länder sind automatisch aus der Überschrift abgeleitet.'}),h('p',null,link('Originalartikel lesen',r.url)))
}
function showAdvisory(r){
 dialog(r.title,h('p',{cls:'caption',text:r.source+' · '+r.id+' · aktualisiert '+date(r.updated)}),h('p',{cls:'tags'},tag(r.severity||'ohne Stufe',TONE[r.severity]||'plain'),r.unpatched?tag('Ohne Update','red'):null,badges(r)),h('p',{text:r.summary}),relevancePart(r.relevance),taskSource('tasks.fromNews',{titel:CHECK+r.title,prioritaet:r.severity==='kritisch'?'hoch':relevancePriority(r.relevance),beschreibung:(r.summary||'').slice(0,2000),bezug:[refOf('meldung',r.id,r.title,r.url)]}),
  r.cves.length?[h('h3',{text:'Enthaltene CVEs'}),h('p',{cls:'flex'},r.cves.slice(0,60).map(id=>cveButton(id)),r.cves.length>60?h('small',{text:'und '+num(r.cves.length-60)+' weitere'}):null)]:h('p',{cls:'caption',text:'Keine CVE-Zuordnung in der Quelle gefunden.'}),h('p',null,link('Hinweis öffnen',r.url)))
}
async function showCve(id){
 const token=++dSeq,own=()=>isFeatureEnabled('tenable')?[h('h3',{text:'Betroffene eigene Systeme'}),systemsOf(id)]:null
 let r
 try{r=await get('/cve',{id})}catch(e){return token===dSeq&&dialog(id,h('p',{text:e.message==='CVE nicht im Zeitraum'?'Diese CVE liegt außerhalb der gespeicherten 30 Tage.':e.message}),h('p',null,link('In der NVD öffnen','https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(id))),own())}
 if(token!==dSeq)return
 const kinds=(k,title,empty)=>{const list=r.actions.filter(a=>a.kind===k);return list.length?[h('h3',{text:title}),h('ul',null,list.slice(0,12).map(a=>h('li',null,a.text+' ',link(a.source,a.url))))]:empty?[h('h3',{text:title}),h('p',{cls:'caption',text:empty})]:null}
 const key=encodeURIComponent(r.id)
 dialog(r.title||r.name||r.id,h('p',{cls:'caption',text:r.id+' · veröffentlicht '+date(r.pub)}),r.changes.length?h('p',{cls:'tags'},r.changes.map(c=>tag((c.state==='new'?'Neu in ':'Geändert in ')+nameOf(c.source),c.state==='new'?'green':''))):null,
  h('div',{cls:'ratings'},h('div',null,h('small',{text:'Technische Schwere'}),h('strong',{text:cvss(r.score)}),h('small',{text:'CVSS-Basiswert, höchstens 10'})),
   h('div',null,h('small',{text:'Prognose'}),h('strong',{text:percent(r.epss)}),h('small',{text:r.epss==null?'Kein EPSS-Wert vorhanden':'EPSS, Ausnutzung in 30 Tagen. Höher als '+num(Math.floor(r.percentile*100))+' % aller CVEs. Bewertung vom '+date(r.epss_day)})),
   h('div',null,h('small',{text:'Bestätigte Ausnutzung'}),h('strong',{text:r.added?'Ja':'Nicht gelistet'}),h('small',{text:r.added?'CISA KEV seit '+date(r.added)+(r.ransom?', mit Ransomware':''):'Kein Eintrag im CISA-KEV-Katalog'}))),
  h('p',{text:r.summary||r.description||'Keine Beschreibung'}),relevancePart(r.relevance),taskSource('tasks.fromCves',cveTask(r)),
  r.matches.length&&isFeatureEnabled('watchlist')?[h('h3',{text:'Abgleich mit deiner Watchlist'}),h('ul',null,r.matches.map(m=>h('li',null,h('b',{text:[m.vendor,m.product,m.version].filter(Boolean).join(' ')+' '}),tag(...WATCH[m.status]),' '+m.reason)))]:null,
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
const R=['rGroup','rSector','rCountry','rStatus','rNew','rRelevance','rSort'],STATUS={behauptet:['Unbestätigte Behauptung','orange'],berichtet:['Medienbericht vorhanden',''],bestaetigt:['Laut Bericht bestätigt','red']}
let rOffset=0,rShown=0,rSeq=0,rTimer,rCurrent
const rLine=slider('rTimeline','rDays',()=>loadRansom(true))
const rRange=picker('rRange',()=>{rLine.reset();return loadRansom(true)})
for(const id of R)$(id).onchange=()=>loadRansom(true)
const pickCountry=code=>{$('rCountry').value=$('rCountry').value===code?'':code;loadRansom(true)}
function facet(id,all,rows,label=v=>v,extra=[]){
 const old=$(id).value
 $(id).replaceChildren(option(all,''),...extra,...rows.map(([v,n])=>option(label(v)+' ('+num(n)+')',v)))
 if(old&&![...$(id).options].some(o=>o.value===old))$(id).add(option(label(old)+' (0)',old))
 $(id).value=old
}
async function loadRansom(reset=false){
 dropHidden(R)
 if(reset)rOffset=0
 const token=++rSeq
 $('rPrev').disabled=$('rNext').disabled=true
 try{
  const d=await get('/ransomware',{...rRange.params(),group:$('rGroup').value,sector:$('rSector').value,country:$('rCountry').value,status:$('rStatus').value,state:$('rNew').value,relevance:$('rRelevance').value,sort:$('rSort').value,q:$('rSearch').value,page:rOffset,to:rRange.isDay()?'':rLine.value()})
  if(token!==rSeq)return
  rShown=rOffset
  if(rOffset&&rOffset*30>=d.total){rOffset=Math.max(0,Math.ceil(d.total/30)-1);return loadRansom()}
  rCurrent=d;rRange.sync(d);$('rTimeline').hidden=!!d.day
  if(!d.day)rLine.sync(d.start,d.end)
  stampLine()
  facet('rGroup','Alle Gruppen',d.facets.groups);facet('rSector','Alle Branchen',d.facets.sectors);facet('rCountry','Alle Länder',d.facets.countries,countryChoice,[option('Ohne Angabe','none')])
  if(isFeatureEnabled('worldMap'))worldMap('rMap',{locations:d.locations,color:'var(--t-violet)',unit:'Vorfälle',selected:$('rCountry').value,pick:pickCountry})
  ranking('rRank',d.locations,$('rCountry').value,pickCountry)
  $('rMapInfo').words=num(d.located)+' von '+num(d.total)+' Vorfällen mit Länderangabe'
  $('rLegend').words=plural(d.total,'Vorfall','Vorfälle')+' · letzter bekannter Meldetag'+(d.day?' · zweiter Klick auf den Tag hebt die Auswahl auf':' · Klick auf einen Tag zeigt nur diesen')
  drawRansom()
  bars('rGroups',d.groups,{pick:g=>{$('rGroup').value=$('rGroup').value===g?'':g;loadRansom(true)},active:$('rGroup').value})
  bars('rSectors',d.sectors,{pick:s=>{$('rSector').value=$('rSector').value===s?'':s;loadRansom(true)},active:$('rSector').value})
  const s=d.statuses
  $('rInfo').words=plural(d.total,'Vorfall','Vorfälle')+' aus '+plural(d.sources,'Einzelmeldung','Einzelmeldungen')+' gebündelt: '+num(s.behauptet)+' unbestätigt, '+num(s.berichtet)+' mit Medienbericht, '+num(s.bestaetigt)+' laut Bericht bestätigt.'
  $('rRows').className='grid article'
  fill('rRows',d.rows.length?d.rows.map(incidentRow):h('p',{cls:'empty',text:d.day?'Am '+date(d.day)+' gibt es keine Vorfälle in dieser Auswahl.':'Keine Vorfälle in dieser Auswahl.'}))
  $('rTotal').words=d.total?num(rOffset*30+1)+'–'+num(rOffset*30+d.rows.length)+' von '+num(d.total):'Keine Treffer'
  $('rPrev').disabled=!rOffset;$('rNext').disabled=(rOffset+1)*30>=d.total
 }catch(e){if(token===rSeq){rOffset=rShown;$('rPrev').disabled=!rOffset;$('rNext').disabled=false;fail(e)}}
}
const incidentRow=i=>fresh(h('button',{type:'button',cls:'row article',onclick:()=>showIncident(i)},symbol(i.sector),h('span',{cls:'title'},h('b',{text:i.victim}),h('br'),h('small',{text:[i.groups.join(', ')||'Gruppe unbekannt',i.sector==='Unbekannt'?'Branche unbekannt':i.sector,i.country?flagged(i.country):'Land unbekannt',plural(i.sources.length+i.reports.length,'Quelle','Quellen')].join(' · ')+' '}),badges(i),taskTag('meldung',i.sources[0]?.id||i.victim)),tag(...STATUS[i.status]),h('time',{text:date(i.day)})),i.victim+i.first,i.state)
function drawRansom(){if(rCurrent&&isFeatureEnabled('charts'))trend('rTrend',{...rCurrent,color:'var(--t-violet)',unit:'Vorfälle',pick:rRange.toggle})}
function showIncident(i){
 dialog(dots(i.victim),h('p',{cls:'tags'},tag(...STATUS[i.status])),i.status==='behauptet'?h('p',{text:'Bisher ist das nur eine Behauptung der Gruppe. Lagebild hat keinen unabhängigen Bericht zugeordnet.'}):h('p',{text:i.status==='bestaetigt'?'Mindestens eine Überschrift spricht von einer Bestätigung. Bitte im Artikel prüfen.':'Es gibt einen öffentlichen Bericht. Er kann sich auf die Behauptung der Gruppe stützen.'}),relevancePart(i.relevance),taskSource('tasks.fromNews',{titel:CHECK+i.victim,prioritaet:relevancePriority(i.relevance),bezug:[refOf('meldung',i.sources[0]?.id||i.victim,i.victim,i.reports[0]?.url)]}),h('p',{cls:'flex'},!isFeatureEnabled('threatActors')?null:i.groups.map(g=>h('button',{type:'button',onclick:()=>{$('detail').close();groupOpen(g)}},T('Profil'),': ',raw(g)))),
  table(['Angabe','Wert'],[['Gruppe',i.groups.join(', ')||'Unbekannt'],['Branche',i.sector],['Land',i.country?flagged(i.country)+' ('+i.country_origin+')':'Unbekannt'],['Zeitraum der Meldungen',date(i.first)+(i.first===i.day?'':' – '+date(i.day))]]),
  i.sources.length?[h('h3',{text:'Einträge aus Leak-Beobachtung'}),h('ul',null,i.sources.map(s=>h('li',null,date(s.day)+' · '+s.group+' · ',link(s.name,s.url),s.press?[' · ',link('Bericht',s.press)]:null)))]:null,
  i.reports.length?[h('h3',{text:'Medienberichte'}),h('ul',null,i.reports.map(r=>h('li',null,date(r.day)+' · ',raw(r.title+' '),link(raw(r.source),r.url))))]:null)
}
$('rSearch').oninput=()=>{clearTimeout(rTimer);rTimer=setTimeout(()=>loadRansom(true),350)}
$('rReset').onclick=()=>{for(const id of R)$(id).selectedIndex=0;$('rSearch').value='';rRange.reset();rLine.reset();loadRansom(true)}
for(const [id,by] of [['rNext',1],['rPrev',-1]])$(id).onclick=async()=>{rOffset=Math.max(0,rOffset+by);await loadRansom();$('rList').scrollIntoView({block:'start'});$('rList').focus({preventScroll:true})}

// --- Statistik seit 1999 ---------------------------------------------------
const SEVERITY=[['kritisch','var(--critical)'],['hoch','var(--serious)'],['mittel','var(--warning)'],['niedrig','var(--low)'],['ohne Wertung','var(--axis)']]
const KINDS={16:'Fehlkonfiguration',20:'Fehlende Eingabeprüfung',22:'Zugriff auf fremde Pfade',59:'Unsichere Verknüpfungen',74:'Einschleusung allgemein',77:'Befehle einschleusen',78:'Systembefehle einschleusen',79:'Cross-Site-Scripting',89:'SQL einschleusen',94:'Code einschleusen',119:'Speicherfehler allgemein',120:'Pufferüberlauf',121:'Überlauf auf dem Stack',122:'Überlauf auf dem Heap',125:'Lesen außerhalb des Speichers',189:'Rechenfehler',190:'Ganzzahlüberlauf',200:'Preisgabe von Daten',254:'Schutzfunktionen',255:'Umgang mit Zugangsdaten',264:'Rechteverwaltung',269:'Falsche Rechtevergabe',276:'Falsche Standardrechte',284:'Mangelnde Zugriffskontrolle',287:'Schwache Anmeldung',306:'Fehlende Anmeldung',310:'Kryptografie',352:'Gefälschte Anfragen (CSRF)',362:'Gleichzeitiger Zugriff',399:'Umgang mit Ressourcen',400:'Überlastung',401:'Speicherleck',416:'Nutzung freigegebenen Speichers',434:'Gefährliche Datei-Uploads',476:'Nullzeiger',502:'Unsichere Deserialisierung',639:'Zugriff über fremde Kennung',770:'Ressourcen ohne Grenze',787:'Schreiben außerhalb des Speichers',862:'Fehlende Rechteprüfung',863:'Falsche Rechteprüfung',918:'Server ruft fremde Ziele auf (SSRF)'}
for(const [form,color,ids] of CWE_SYMBOLS)for(const id of ids)SYMBOLS[KINDS[id]||'CWE-'+id]=[form,color]
const L={year:'',vendor:''}
let lData=null,lCourse=null,lSeq=0
async function historyVendor(name){
 const token=++lSeq
 $('yearError').words=''
 if(!name){L.vendor='';lCourse=null;return drawHistory()}
 try{
  const d=await get('/history',{vendor:name})
  if(token!==lSeq)return
  if(!Object.keys(d.years).length){$('yearError').words=d.vendor?'Für '+d.vendor+' gibt es weniger als 10 CVEs, daher keinen Verlauf.':'Zu diesem Namen gibt es keinen Verlauf. Vielleicht steht der Hersteller unter einer kürzeren Schreibweise in den Vorschlägen.';return}
  L.vendor=d.vendor;lCourse=d.years;$('lVendor').value='';drawHistory()
 }catch(e){if(token===lSeq)$('yearError').words='Der Verlauf konnte nicht geladen werden. '+e.message}
}
async function historyPage(){
 if(!lData)try{lData=await get('/history');$('yearError').words=''}catch(e){$('yearError').words='Die Statistik konnte nicht geladen werden. '+e.message;return}
 drawHistory()
}
function drawHistory(){
 if(!lData||page!=='auswertung')return
 hideTip()
 const years=Object.keys(lData.years).filter(y=>y!=='alle'),last=years[years.length-1],sum=p=>p.levels.reduce((a,b)=>a+b,0)
 const part=lData.years[L.year||'alle'],total=sum(part),own=y=>lCourse?.[y]||0
 const series=L.vendor?[{name:'CVEs von '+L.vendor,color:'var(--s1)',values:years.map(own)}]:SEVERITY.map(([name,color],i)=>({name,color,values:years.map(y=>lData.years[y].levels[i])}))
 const before=L.year&&lData.years[L.year-1],change=before?total/sum(before)-1:0
 $('lInfo').words=L.vendor?L.vendor+': '+(L.year?plural(own(L.year),'CVE','CVEs')+' im Jahr '+L.year:plural(years.reduce((a,y)=>a+own(y),0),'CVE','CVEs')+' seit '+years[0])+', '+percent((L.year?own(L.year):years.reduce((a,y)=>a+own(y),0))/total)+' aller CVEs.'
  :(L.year?L.year+(L.year===last?' (bis '+date(lData.stand)+')':'')+': ':'Seit '+years[0]+': ')+num(total)+' CVEs, davon '+num(part.levels[0])+' kritisch. '+num(part.kev)+' stehen im Katalog der nachweislich ausgenutzten Lücken (CISA KEV).'+(before?' Gegenüber '+(L.year-1)+' sind das '+Math.abs(Math.round(change*100)).toLocaleString('de-DE')+' % '+(change<0?'weniger.':'mehr.'):'')
 fill('lPath',h('button',{type:'button',cls:'linkish',data:{key:'alles'},disabled:!L.year&&!L.vendor,onclick:()=>{L.year='';historyVendor('');$('lTitle').focus({preventScroll:true})},text:'Alle Jahre und Hersteller'}),
  [['year',L.year],['vendor',L.vendor]].filter(c=>c[1]).map(([key,text])=>[h('span',{'aria-hidden':'true',text:'›'}),h('button',{type:'button',cls:'chip',data:{key:'weg '+key},'aria-label':'Auswahl aufheben: '+text,onclick:()=>{if(key==='year'){L.year='';drawHistory()}else historyVendor('');$('lTitle').focus({preventScroll:true})}},text,h('span',{'aria-hidden':'true',text:' ✕'}))]))
 fill('lLegend',L.vendor?null:series.map(s=>h('span',null,h('i',{style:'background:'+s.color}),s.name)))
 columns('lColumns',{days:years,series,chosen:L.year,unit:'CVEs',per:'Jahr',pick:y=>{L.year=L.year===y?'':y;drawHistory()}})
 const when=L.year?' '+L.year:' seit '+years[0]
 $('lVendorsTitle').words='Hersteller'+when;$('lKindsTitle').words='Schwachstellenarten'+when+(L.vendor?' (alle Hersteller)':'')
 bars('lVendors',part.vendors.slice(0,10),{pick:v=>historyVendor(L.vendor===v?'':v),active:L.vendor})
 bars('lKinds',part.kinds.slice(0,10).map(([id,n])=>[KINDS[id.slice(4)]||id,n,id]))
}
$('yearForm').onsubmit=e=>{e.preventDefault();historyVendor($('lVendor').value.trim())}

// --- Auswertung -----------------------------------------------------------
const RAMP=[0,1,2,3,4,5].map(i=>'var(--r'+i+')')
let heatPick=''
function analysisPage(d){
 if(isFeatureEnabled('analytics.statistics'))historyPage()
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
 fill('heatmap',h('div',{cls:'scroll'},h('div',{cls:'heat'},h('span'),m.days.map((day,i)=>h('span',{text:i%5===0||i===29?EN?shortDate(day):date(day).slice(0,5):''})),cells)),
  h('div',{cls:'scale'},'0 ',RAMP.map(c=>h('i',{style:'background:'+c})),' Zeilenhöchstwert'),out,numbers('Tag',m.days,m.rows,false))
 $('vendorInfo').words='Eindeutige CVEs mit CVSS ab 9,0 aus 30 Tagen. Die Anzahl allein sagt nichts über die Sicherheit eines Herstellers. Sie hängt auch von Produktzahl und Meldepraxis ab. Bei '+num(d.vendors_missing)+' von '+num(d.critical)+' CVEs fehlt der Hersteller.'
 bars('vendors',d.vendors.map(v=>[v.vendor,v.count,v.kev?num(v.kev)+' im KEV':'']),{pick:v=>openList('all',{score:'9'},v)})
 if(isFeatureEnabled('rankings')&&isFeatureEnabled('news'))get('/data',{filter:'news'}).then(n=>bars('sectors',Object.entries(n.sectors).sort((a,b)=>(a[0]==='Unbekannt')-(b[0]==='Unbekannt')||b[1]-a[1]),{pick:s=>{options('sector','Alle Branchen',[s]);openList('news',{});$('sector').value=s;load(true)}})).catch(fail)
 fill('breaches',d.breaches.length?tiles('pannen',d.breaches.map(b=>tile({sign:'Datenpanne',id:'panne'+b.id,state:b.state,title:link(b.title,b.url),tags:[tag(b.status==='bestätigt'?'Bestätigt':b.status==='erfunden'?'Vermutlich erfunden':'Nicht bestätigt',b.status==='bestätigt'?'green':'orange'),badges(b),nameTags(b.names)],figure:num(b.accounts),unit:'Konten',
   facts:[['Dienst',b.domain],['Aufgenommen',date(b.added)],['Vorfall',date(b.happened)],['Art',b.kind]]},h('p',{text:b.data}))),6):h('p',{cls:'caption',text:'Im Zeitraum wurden keine Datenpannen aufgenommen.'}))
 fill('zerodays',d.zero_days.length?tiles('zeroday',d.zero_days.map(z=>tile({sign:'Ausnutzung',title:cveButton(z.id,z.title),tags:badges(z),facts:[['CVE',z.id],['Veröffentlicht',date(z.pub)],['CVSS',cvss(z.score)],['EPSS',percent(z.epss)],['Update',z.patch?link(z.patch.source,z.patch.url):'Nicht dokumentiert']]},
   h('ul',{cls:'points'},z.evidence.slice(0,4).map(e=>h('li',null,e.text+' ',link(e.source,e.url)))))),6):h('p',{cls:'caption',text:'Im Zeitraum sind keine Fälle dokumentiert.'}),
  d.zero_headlines.length?[h('h3',{text:'Berichte über Zero-Days ohne eindeutige CVE'}),h('div',{cls:'tiles'},d.zero_headlines.map(z=>tile({title:link(z.title,z.url),foot:h('small',{text:date(z.day)+' · '+z.source})})))]:null)
}

// --- Lieferketten ---------------------------------------------------------
// C ist die gewünschte Auswahl, cShown die zu den gezeigten Daten gehörende. Scheitert ein Abruf, gilt wieder die gezeigte.
const C={part:'firms',country:'DACH',sector:localStorage.getItem('branche')||'',trail:[]},C_PARTS=[['firms','Lieferanten'],['houses','Auftraggeber']],C_AREAS=[['DACH','DE, AT, CH'],['','Ganz Europa']]
let cList=null,cChain=null,cShown=null,cSeq=0,cWait
const claimTag=a=>tag(...(STATUS[a.status]||[a.status]))
// „behauptet“ sagen nur die Täter. Das darf nicht aussehen wie ein gemeldeter Vorfall.
const WARN={behauptet:['⚠ Unbestätigte Behauptung','orange'],berichtet:['⚠ Vorfall gemeldet','red']},warnText=w=>w?WARN[w][0].slice(2):''
const warned=w=>w?tag(...WARN[w]):null
// Welche Einträge offen sind, steht im Pfad. Der letzte ist der gezeigte.
function chainOpen(part,key,name){C.trail=[...C.trail.slice(-5),{part,key,name}];loadChain(true)}
async function loadChain(jump,quiet){
 const token=++cSeq,want={...C,trail:[...C.trail],q:$('cSearch').value.trim()},at=want.trail[want.trail.length-1]
 const filter={country:want.country,sector:want.sector}
 if(!quiet)$('cCount').words='Wird geladen …'
 try{
  const [list,chain]=await Promise.all([get('/supply',{part:want.part,q:want.q,...filter}),at?get('/supply',{part:at.part,id:at.key,...filter}):null])
  if(token!==cSeq)return
  // Beim Aktualisieren im Hintergrund bleiben nachgeladene Zeilen stehen.
  const same=quiet&&cShown&&['part','country','sector','q'].every(k=>cShown[k]===want[k])
  if(same){const seen=new Set(list.rows.map(x=>x.key));list.rows=[...list.rows,...cList.rows.filter(x=>!seen.has(x.key))]}
  cList=list;cChain=chain;cShown=want;drawChain()
  if(jump){$('chain').scrollIntoView({block:'start'});$('cTitle').focus({preventScroll:true})}
 }catch(e){
  if(token!==cSeq)return
  if(cShown){Object.assign(C,{part:cShown.part,country:cShown.country,sector:cShown.sector,trail:[...cShown.trail]});$('cSearch').value=cShown.q;drawChain()}
  $('cCount').words='Die Lieferbeziehungen konnten nicht geladen werden. '+e.message
 }
}
let cJump=false
const chainPage=()=>{const jump=cJump;cJump=false;if(isFeatureEnabled('supplyChain.own'))loadOwn();if(isFeatureEnabled('supplyChain.awards'))return loadChain(jump,!jump&&!!cList)}
function chainRow(r){
 const firm=r.part==='firms'
 return tile({sign:firm?'Lieferant':'Auftraggeber',key:r.part+r.key,tone:r.warned,title:h('button',{type:'button',cls:'linkish',data:{key:r.part+' '+r.key},onclick:()=>chainOpen(r.part,r.key,r.name),text:r.name}),tags:warned(r.warned),figure:num(r.count?r.current:r.helping),unit:!r.count?'Unteraufträge':firm?'aktuelle Auftraggeber':r.current===1?'aktueller Lieferant':'aktuelle Lieferanten',
  facts:[r.partners>r.current?['Seit 2018',num(r.partners)]:null,['Vergaben',num(r.count)],['Zuletzt',date(r.last)],['Bereiche',r.kinds.join(', ')],r.critical?['Kritische CVEs',num(r.critical)+' in 30 Tagen']:null],foot:firm?ownAdd(r.key,r.name):null})
}
// Vorfälle eines Eintrags, je Zeile Datum, Wortlaut und Quelle.
const caseList=(alerts,n)=>h('ul',{cls:'cases'},alerts.slice(0,n).map(a=>h('li',null,h('time',{text:date(a.day)}),h('span',null,raw((EN?'“':'„')+a.title+(EN?'”':'“')),(a.country?' ('+flagged(a.country)+')':'')+(a.groups.length?' durch '+a.groups.join(', '):'')+' '),a.sources[0]?link(a.sources[0].source||a.sources[0].name||'Quelle',a.sources[0].url):null,a.unsure?h('small',{text:'Nur der Name stimmt überein. Bitte prüfen, ob es dieselbe Firma ist.'}):null)))
function drawChain(){
 if(!cList||page!=='lieferketten')return
 hideTip()
 const V=cShown,at=V.trail[V.trail.length-1],d=at?cChain:cList
 // Aufgeklapptes gehört zum vorigen Eintrag, nicht zur selben Stelle im neuen.
 const drawn=at?at.part+at.key:'';if($('cRows').dataset.of!==drawn)$('cRows').replaceChildren();$('cRows').dataset.of=drawn
 fill('cAlerts',cList.alerts.length?tiles('opfer',cList.alerts.map(a=>tile({sign:a.part==='firms'?'Lieferant':'Auftraggeber',key:a.part+a.key,tone:a.warned,title:h('button',{type:'button',cls:'linkish',data:{key:'warnung '+a.part+a.key},onclick:()=>chainOpen(a.part,a.key,a.name),text:a.name}),tags:claimTag(a.alerts[0]),
   figure:num(a.current),unit:a.part==='firms'?'aktuelle Auftraggeber möglicherweise betroffen':a.current===1?'aktueller Lieferant':'aktuelle Lieferanten',foot:h('button',{type:'button',onclick:()=>chainOpen(a.part,a.key,a.name),text:'Kette ansehen'})},caseList(a.alerts,1),a.alerts.length>1?h('p',{cls:'caption',text:'und '+plural(a.alerts.length-1,'weitere Meldung','weitere Meldungen')}):null)),6):h('p',{cls:'caption',text:'In dieser Auswahl ist kein Lieferant als Opfer genannt. Das heißt nicht, dass es keinen Vorfall gab.'}))
 fill('cNews',cList.news_total>cList.news.length?h('p',{cls:'caption',text:'Gezeigt werden '+num(cList.news.length)+' von '+num(cList.news_total)+' Meldungen, solche mit genanntem Namen gehen vor.'}):null,cList.news.length?tiles('meldungen',cList.news.map(n=>tile({sign:n.sector&&n.sector!=='Unbekannt'?n.sector:n.topic,title:link(n.title,n.url),foot:h('small',null,date(n.day)+' · ',raw(n.source))},n.names.length?h('p',{cls:'tags'},n.names.map(x=>h('button',{type:'button',cls:'chip',data:{key:'meldung '+n.title+x.part+x.key},onclick:()=>chainOpen(x.part,x.key,x.name),text:x.name}))):null)),6):h('p',{cls:'caption',text:'Keine passenden Meldungen im Zeitraum.'}))
 fill('cFigures',[['Vergaben',cList.notices],['Auftraggeber',cList.houses],['Lieferanten',cList.firms],['Als Opfer genannt',cList.alerts.length]].map(([t,n])=>h('div',null,h('strong',{data:{count:num(n)},text:num(n)}),h('span',{text:t}))))
 $('cInfo').words=(V.sector||'Alle Branchen')+', Stand '+date(cList.until)+'.'+(!V.country&&V.sector!=='Gesundheitswesen'?' Außerhalb von DE, AT und CH liegen nur Vergaben des Gesundheitswesens vor.':'')
 const options=[['','Alle Branchen'],...cList.sectors.map(([n,c])=>[n,n+' ('+num(c)+')'])];if(V.sector&&!options.some(o=>o[0]===V.sector))options.push([V.sector,V.sector+' (0)'])
 fill('cSector',options.map(([v,t])=>h('option',{value:v,text:t})));$('cSector').value=V.sector
 const buttons=(id,list,key)=>fill(id,list.map(([v,t])=>h('button',{type:'button',data:{key:key+v},'aria-pressed':String(V[key]===v),onclick:()=>{C[key]=v;loadChain()},text:t})))
 buttons('cPart',C_PARTS,'part');buttons('cArea',C_AREAS,'country')
 $('cPart').hidden=!!at;document.querySelector('#cTools .vendorSearch').hidden=!!at
 fill('cPath',at?[h('button',{type:'button',cls:'linkish',data:{key:'suche'},onclick:()=>{C.trail=[];loadChain(true)},text:'Suche'}),V.trail.map((t,i)=>[h('span',{'aria-hidden':'true',text:'›'}),h('button',{type:'button',cls:i===V.trail.length-1?'chip':'linkish',data:{key:'pfad'+i},'aria-current':i===V.trail.length-1?'true':null,onclick:()=>{C.trail=V.trail.slice(0,i+1);loadChain()},text:t.name})])]:null)
 if(!at){
  $('cTitle').words='Wer beliefert wen?';fill('cMap')
  $('cCount').words=d.total?plural(d.total,V.part==='firms'?'Lieferant':'Auftraggeber',V.part==='firms'?'Lieferanten':'Auftraggeber')+(d.rows.length<d.total?', '+num(d.rows.length)+' angezeigt':''):'Nichts gefunden.'+(V.sector?' Vielleicht hilft „Alle Branchen“.':V.country?' Vielleicht hilft die Suche in ganz Europa.':'')
  return fill('cRows',h('div',{cls:'tiles'},d.rows.map(chainRow)),d.rows.length<d.total?h('button',{type:'button',cls:'moreTiles',data:{key:'mehr'},onclick:moreChain,text:'Weitere anzeigen'}):null)
 }
 const firm=d.part==='firms'
 $('cTitle').words=d.name
 $('cCount').words=!d.count?(d.everywhere?'In dieser Auswahl gibt es keine Vergabe, insgesamt aber '+num(d.everywhere)+'. Wähle „Alle Branchen“ und „Ganz Europa“.':'Keine eigene Vergabe, nur als Unterauftragnehmer genannt.'):(firm?'Lieferant von '+num(d.current)+' aktuellen Auftraggebern':'Auftraggeber mit '+num(d.current)+' aktuellen Lieferanten')+(d.partners>d.current?', '+num(d.partners)+' seit 2018':'')+'. '+plural(d.count,'Vergabe','Vergaben')+', zuletzt '+date(d.last)+'.'+(d.spellings.length>1?' Zusammengefasst aus: '+d.spellings.join('; ')+'.':'')
 chainMap($('cMap'),d,{firm,scope:V.country+'|'+V.sector})
 fill('cRows',firm?h('p',{cls:'ownHere'},ownAdd(d.key,d.name)):null,d.alerts.length?h('div',{cls:'warning'},h('p',null,claimTag(d.alerts[0]),firm&&d.current?d.current===1?' Mögliche Folgen für den aktuellen Auftraggeber unten.':' Mögliche Folgen für die '+num(d.current)+' aktuellen Auftraggeber unten.':''),caseList(d.alerts,6)):null,
  [[d.helpers,'Unterauftragnehmer'],[d.leads,'Arbeitet als Unterauftragnehmer für']].map(([list,title])=>list.length?h('section',{cls:'chips'},h('h3',{text:title}),h('div',{cls:'tags'},list.map(x=>h('button',{type:'button',cls:'chip',data:{key:title+x.key},onclick:()=>chainOpen('firms',x.key,x.name),'aria-label':x.name+(x.warned?', '+warnText(x.warned):''),title:x.warned?warnText(x.warned):null,text:(x.warned?'⚠ ':'')+x.name})))):null),
  d.rows.length?h('h3',{text:firm?'Auftraggeber':'Lieferanten'}):null,
  h('div',null,tiles('partner '+d.part+d.key,d.rows.map(r=>tile({key:'p'+r.key,tone:r.warned,title:h('button',{type:'button',cls:'linkish',data:{key:'weiter '+r.key},onclick:()=>chainOpen(firm?'houses':'firms',r.key,r.name),text:r.name}),tags:[warned(r.warned),r.old?tag('Früher','plain'):null],figure:num(r.count),unit:(r.count===1?'Vergabe':'Vergaben')+', zuletzt '+date(r.last),foot:firm?null:ownAdd(r.key,r.name)},
   r.old?h('p',{cls:'caption',text:'Letzte Vergabe vor über vier Jahren. Ob der Vertrag noch läuft, ist nicht bekannt.'}):null,
   h('details',null,h('summary',{text:r.count>r.notices.length?'Die neuesten '+r.notices.length+' Vergaben':'Vergaben ansehen'}),h('ul',{cls:'cases'},r.notices.map(n=>h('li',null,h('time',{text:date(n.day)}),link(n.title||'Bekanntmachung '+n.id,n.url),h('small',{text:n.kind+(n.joint?' · gemeinsame Vergabe an mehrere Firmen, Zuordnung siehe Bekanntmachung':'')}))))))),12)),
  d.more?h('p',{cls:'caption',text:'Weitere '+num(d.more)+' sind nicht aufgeführt.'}):null)
}
async function moreChain(){
 const token=++cSeq,list=cList,V=cShown
 try{
  const d=await get('/supply',{part:V.part,q:V.q,country:V.country,sector:V.sector,offset:list.rows.length})
  if(token!==cSeq)return
  const seen=new Set(list.rows.map(x=>x.key));cList={...d,rows:[...list.rows,...d.rows.filter(x=>!seen.has(x.key))]};drawChain()
 }catch(e){if(token===cSeq)$('cCount').words='Mehr konnte nicht geladen werden. '+e.message}
}
// Kette als Bild: links der gewählte Eintrag, in der Mitte die Partner, rechts wer über mehrere Partner ebenfalls verbunden ist.
// Die Karten sind HTML und brechen selbst um. Die Verbindungen misst wire() erst danach aus.
let mapSize=null,mapOnly=false
function chainMap(box,d,{firm,scope,size:[many,few]=[10,8],open=chainOpen,redraw=drawChain,plain}){
 const now=d.rows.filter(r=>!r.old),middle=(plain&&now.length?now:d.rows).slice(0,many),right=d.second.filter(s=>s.through.some(k=>middle.some(m=>m.key===k))).slice(0,few)
 mapSize?.disconnect()
 if(!middle.length){box.dataset.of='';return fill(box)}
 // Der Aufbau läuft nur bei einem neuen Eintrag, nicht bei jeder Aktualisierung im Hintergrund.
 const of=[d.part,d.key,scope].join('|'),fresh=box.dataset.of!==of
 if(fresh)mapOnly=false
 box.dataset.of=of
 const hit=x=>right.filter(s=>s.warned&&s.through.includes(x.key))
 const card=(item,part,i,detail,extra)=>{
  const id=part+' '+item.key,note=item.warned?warnText(item.warned):''
  const el=h('button',{type:'button',cls:'flowCard '+(item.warned||''),style:'--i:'+i,data:{key:'bild '+id,id},'aria-label':[item.name,detail,note,extra].filter(Boolean).join(', ')+', öffnen',onclick:()=>open(part,item.key,item.name)},
   h('i',{cls:'dot'}),h('span',null,h('b',{text:item.name}),h('small',{text:detail})),extra?h('i',{cls:'via','aria-hidden':'true',text:'⚠'}):null)
  hover(el,[item.name,detail,note,extra].filter(Boolean).join(' · '))
  el.addEventListener('pointerenter',()=>mapLight(box,id));el.addEventListener('pointerleave',()=>mapLight(box))
  el.addEventListener('focus',()=>mapLight(box,id));el.addEventListener('blur',()=>mapLight(box))
  return el
 }
 const partner=firm?'houses':'firms'
 const edges=[...middle.map(m=>({a:'start',b:partner+' '+m.key,width:Math.min(7,1.5+Math.sqrt(m.count)),state:(!m.old&&d.warned)==='berichtet'||m.warned==='berichtet'?'berichtet':!m.old&&d.warned||m.warned||''})),
  ...right.flatMap(s=>s.through.filter(k=>middle.some(m=>m.key===k)).map(k=>({a:partner+' '+k,b:d.part+' '+s.key,second:true,width:1.5,state:s.warned||''})))]
 const touched=edges.some(e=>e.state)
 const column=(title,cards)=>h('div',{cls:'flowColumn'},h('h3',{text:title}),cards)
 const stage=h('div',{cls:'flow'+(fresh?' enter':'')},svg('svg',{cls:'wires','aria-hidden':'true'}),
  h('div',{cls:'flowColumn'},h('h3',{text:firm?'Lieferant':EN?'Customer':'Auftraggeber'}),h('div',{cls:'hub '+(d.warned||''),data:{id:'start'}},h('i',{cls:'dot'}),h('b',{text:d.name}),h('strong',{text:num(d.current)}),h('small',{text:firm?'aktuelle Auftraggeber':d.current===1?'aktueller Lieferant':'aktuelle Lieferanten'}),d.partners>d.current?h('small',{text:num(d.partners)+' seit 2018'}):null,h('small',{text:plural(d.count,'Vergabe','Vergaben')}),warned(d.warned))),
  column(firm?'Auftraggeber':'Lieferanten',middle.map((m,i)=>{const via=hit(m);return card(m,partner,i,plural(m.count,'Vergabe','Vergaben')+' · zuletzt '+m.last.slice(0,4)+(m.old?' · Früher':''),via.length?'beauftragt auch '+via.map(s=>s.name+' ('+warnText(s.warned)+')').join(', '):'')})),
  right.length?column(firm?'Weitere Lieferanten dieser Auftraggeber':'Auftraggeber mit denselben Lieferanten',right.map((s,i)=>card(s,d.part,i+3,num(s.count)+' gemeinsame'))):null)
 const toggle=(key,on,text,act)=>h('button',{type:'button',data:{key},'aria-pressed':String(on),onclick:act,text})
 fill(box,stage,h('div',{cls:'flowFoot'},
  h('div',{cls:'legend'},touched?[['berichtet','Vorfall gemeldet'],['behauptet','Nur von Tätern behauptet']].map(([c,t])=>h('span',null,h('i',{cls:'dot '+c}),t)):null,edges.some(e=>e.second&&e.state)?h('span',null,h('i',{cls:'via',text:'⚠ '}),'beauftragt auch einen betroffenen Lieferanten'):null,plain?null:h('span',null,'Dicke Linie: viele Vergaben')),
  h('div',{cls:'segments'},touched?toggle('bild wege',mapOnly,'Betroffene Wege',()=>{mapOnly=!mapOnly;redraw()}):null,calm.matches||!isClassic()?null:toggle('bild still',still,'Bewegung anhalten',()=>{setStill(!still);redraw()}))),
  right.length&&!plain?h('p',{cls:'caption',text:firm?'Rechts stehen Firmen mit denselben Auftraggebern. Das belegt keine Zusammenarbeit.':'Rechts stehen Auftraggeber mit denselben Lieferanten.'}):null,
  d.partners>middle.length&&!plain?h('p',{cls:'caption',text:'Das Bild zeigt '+middle.length+' von '+num(d.partners)+', die vollständige Liste steht darunter.'}):null)
 stage.edges=edges
 mapSize=new ResizeObserver(()=>wire(stage));mapSize.observe(stage)
 wire(stage)
}
// Verbindungen zwischen den Karten. Jede beginnt und endet genau am Kartenrand, mehrere fächern sich dort auf.
function wire(stage){
 const edges=stage.edges,color='verlauf-'+stage.parentNode.id
 // offset… statt getBoundingClientRect, damit eine laufende Einblendung die Maße nicht verschiebt.
 const area={width:stage.clientWidth,height:stage.clientHeight}
 if(!area.width)return
 const at=new Map([...stage.querySelectorAll('[data-id]')].map(e=>[e.dataset.id,{left:e.offsetLeft,right:e.offsetLeft+e.offsetWidth,top:e.offsetTop,height:e.offsetHeight}])),fan=new Map()
 for(const e of edges)for(const k of ['>'+e.a,'<'+e.b])fan.set(k,[...(fan.get(k)||[]),e])
 const port=(key,e,r)=>{const all=fan.get(key),room=Math.min(r.height*.6,all.length*7);return r.top+r.height/2+(all.length>1?(all.indexOf(e)/(all.length-1)-.5)*room:0)}
 const wires=stage.querySelector('.wires')
 wires.setAttribute('viewBox',`0 0 ${area.width} ${area.height}`)
 wires.replaceChildren(svg('defs',null,svg('linearGradient',{id:color,gradientUnits:'userSpaceOnUse',x1:0,x2:area.width},svg('stop',{offset:0,'stop-color':'var(--s1)'}),svg('stop',{offset:1,'stop-color':'var(--accent)'}))),
  ...edges.map((e,i)=>{
   const a=at.get(e.a),b=at.get(e.b),x1=a.right,x2=b.left,y1=port('>'+e.a,e,a),y2=port('<'+e.b,e,b),m=(x1+x2)/2
   const d=`M${x1} ${y1}C${m} ${y1} ${m} ${y2} ${x2} ${y2}`,line=(cls,width)=>svg('path',{cls,d,pathLength:100,stroke:'url(#'+color+')','stroke-width':width})
   e.el=svg('g',{cls:'wire '+e.state+(e.second?' second':''),style:'--i:'+i%12},line('base',e.width),line('pulse',Math.max(2,e.width*.45)))
   return e.el
  }))
 mapLight(stage.parentNode)
}
// Hebt die Wege einer Karte hervor. Ohne Karte gilt „Betroffene Wege“, sonst leuchtet alles gleich.
function mapLight(box,id){
 const stage=box.querySelector('.flow')
 if(!stage)return
 const edges=stage.edges
 const lit=new Set(),keep=e=>{lit.add(e);lit.add(e.a);lit.add(e.b)}
 if(id){
  for(const e of edges)if(e.a===id||e.b===id)keep(e)
  for(const e of edges)if(!e.second&&lit.has(e.b)&&(lit.has(e.a)||[...lit].some(x=>x.second&&x.a===e.b)))keep(e)
 }else if(mapOnly){
  for(const e of edges)if(e.state)keep(e)
  for(const e of edges)if(!e.second&&lit.has(e.b))keep(e)
 }
 stage.classList.toggle('focus',!!lit.size)
 for(const e of edges)e.el?.classList.toggle('on',lit.has(e))
 for(const c of stage.querySelectorAll('[data-id]'))c.classList.toggle('on',lit.has(c.dataset.id))
}
$('cSearch').addEventListener('input',()=>{clearTimeout(cWait);cWait=setTimeout(loadChain,220)})
$('cSector').onchange=e=>{C.sector=e.currentTarget.value;localStorage.setItem('branche',C.sector);loadChain()}

// --- Eigene Lieferanten ---------------------------------------------------
// „ruhig“ und „zuordnen“ bleiben grau: Keine Meldung heißt nicht, dass bei der Firma nichts war.
const O_STATES={gemeldet:['⚠ Vorfall gemeldet','red'],behauptet:['⚠ Unbestätigte Behauptung','orange'],pruefen:['Vielleicht eine andere Firma','orange'],zuordnen:['Noch nicht zugeordnet','plain'],ruhig:['Keine offene Meldung','plain']}
const O_CHOICES={weight:['Wie wichtig ist die Firma für euch?',[['hoch','Hoch'],['mittel','Mittel'],['gering','Gering']]],access:['Hat sie Fernzugang?',[['keiner','Nein'],['anfrage','Nur auf Anfrage'],['dauernd','Dauernd']]],data:['Sieht sie vertrauliche Daten?',[['ja','Ja'],['nein','Nein']]]}
const O_TEXTS=[['service','Was liefert sie?',200,'z. B. Laborsoftware'],['products','Welche Produkte nutzt ihr?',400,''],['parent','Gehört zu welchem Konzern?',120,''],['until','Vertrag bis',20,'31.12.2027 oder unbefristet'],['contact','Zuständig bei uns',80,'z. B. Medizintechnik'],['instead','Wer könnte einspringen?',120,''],['number','Eure Lieferantennummer',40,'']]
let own=null,oSeq=0,oFilter='',oJump=0
async function loadOwn(){
 const token=++oSeq
 try{const d=await get('/eigene');if(token!==oSeq)return;own=d;pool=new Map();drawOwn();drawChain()
  // Aus der Suche: die Karte des gemeinten Lieferanten zeigen.
  if(oJump&&page==='lieferketten'){const key='eigener '+oJump;oJump=0;oFilter='';openTiles.add('eigene ');drawOwn();const el=$('oRows').querySelector('[data-key="'+key+'"]');el?.focus({preventScroll:true});el?.closest('.tile').scrollIntoView({block:'center'})}}
 catch(e){if(token===oSeq)$('oInfo').words='Eure Lieferanten konnten nicht geladen werden. '+e.message}
}
// Jede Änderung lädt die Liste neu, damit Fälle und Vorschläge zusammenpassen.
async function ownPost(path,data,button){
 const card=button?.closest('#oRows .tile')?.dataset.tile
 $('oError').words=''
 if(button)button.disabled=true
 try{const d=await post('/eigene/'+path,data);await loadOwn();
  // Verschwindet der gedrückte Knopf, bleibt der Fokus beim Lieferanten.
  if(button&&!button.isConnected&&document.activeElement===document.body)((card&&$('oRows').querySelector('[data-tile="'+CSS.escape(card)+'"] h3 button'))||document.querySelector('#own h2')).focus({preventScroll:true})
  return d}
 catch(e){$('oError').words=e.message;if(page==='lieferketten')$('oError').scrollIntoView({block:'nearest'});else fail(e);return null}
 finally{if(button)button.disabled=false}
}
const ownHas=key=>own?.rows.some(r=>r.links.some(l=>l.key===key))
// Knopf auf den Karten öffentlicher Lieferanten. Eingetragenes bleibt sichtbar, damit klar ist, was schon in der Liste steht.
const ownAdd=(key,name)=>!own||!isFeatureEnabled('supplyChain.own')?null:ownHas(key)?h('small',{cls:'owned',text:'✓ In eurer Liste'}):h('button',{type:'button',data:{key:'eigen '+key},onclick:e=>ownPost('speichern',{name,ref:key},e.currentTarget),text:'+ Zu unseren Lieferanten'})
function ownCase(c,short,mark){
 const act=(action,text,cls)=>h('button',{type:'button',cls,data:{key:action+c.id},onclick:e=>ownPost('fall',{case:c.id,action},e.currentTarget),text})
 return h('div',{cls:'ownCase'},mark?h('p',{cls:'tags'},tag(...O_STATES[c.kind])):null,c.again?h('p',{cls:'caption',text:'Neue Meldung nach dem Klären.'}):null,
  h('ul',{cls:'cases'},c.proofs.slice(0,short?1:3).map(p=>h('li',null,h('time',{text:date(p.day)}),h('span',null,p.medium?raw((EN?'“':'„')+p.title+(EN?'”':'“')+' '):p.title+' ',p.url?link(p.medium?raw(p.medium):'Quelle',p.url):null)))),
  c.count>(short?1:3)?h('p',{cls:'caption',text:'und '+plural(c.count-(short?1:3),'weitere Meldung','weitere Meldungen')}):null,
  short?null:[c.sure?null:h('p',{cls:'caption',text:'Der Name passt, ist aber nicht eindeutig. Bitte prüfen, ob eure Firma gemeint ist.'}),
   h('div',{cls:'tags'},c.sure?null:act('unsere','Ja, unsere Firma'),act('geklaert','Geklärt'),act('falsch','Falsche Firma'))])
}
// Eine Zuordnung hilft nur bei kurzen Namen. Ein Allerweltswort zählt in Schlagzeilen höchstens samt Rechtsform.
const tooVague=r=>'Der Name ist zu allgemein, um Meldungen sicher zu erkennen.'+(r.domain?'':' Eine Webseite hilft.')
function ownTile(r){
 const send=(ref,state)=>e=>ownPost('zuordnen',{id:r.id,ref,state},e.currentTarget),last=r.past.find(c=>c.state==='geklaert')
 return tile({key:'eigen'+r.id,sign:'Lieferant',tone:r.state==='gemeldet'?'berichtet':r.state==='behauptet'?'behauptet':'',title:h('button',{type:'button',cls:'linkish',data:{key:'eigener '+r.id},onclick:()=>ownForm(r)},raw(r.name)),
  tags:[tag(...O_STATES[r.state]),r.weight?tag('Wichtigkeit: '+r.weight,r.weight==='hoch'?'orange':'plain'):null],
  foot:[h('button',{type:'button',data:{key:'bearbeiten '+r.id},onclick:()=>ownForm(r),text:'Bearbeiten'}),r.links.filter(l=>l.key&&isFeatureEnabled('supplyChain.awards')).slice(0,2).map(l=>h('button',{type:'button',cls:'chip',data:{key:'kette '+r.id+l.key},onclick:()=>chainOpen('firms',l.key,l.name),text:'Lieferkette'}))]},
  r.service?h('p',{cls:'caption'},raw(r.service)):null,r.open.map(c=>ownCase(c,false,c.kind!==r.state)),
  r.links.some(l=>!l.key)?h('p',{cls:'caption',text:'Der zugeordnete Eintrag ist nicht mehr zu finden. Bitte neu zuordnen.'}):null,
  !r.matched&&r.proposals.length?h('div',{cls:'ownMatch'},h('h4',{text:'Ist das eure Firma?'}),h('ul',null,r.proposals.map(p=>h('li',null,h('span',null,raw(p.name),h('small',{text:[p.country?flagged(p.country):'',p.count?plural(p.count,'Vergabe','Vergaben'):'nur Unteraufträge'].filter(Boolean).join(' · ')}),p.customers.length?h('small',{cls:'cut',title:p.customers.join(', ')},'Beliefert ',raw(p.customers[0])):null,p.group?h('small',{text:'Fasst mehrere Firmen des Konzerns zusammen'}):null),
    h('span',{cls:'pair'},h('button',{type:'button',cls:'primary',data:{key:'ja'+r.id+p.ref},'aria-label':'Ja, '+p.name+' ist die Firma',onclick:send(p.ref,'ja'),text:'Ja'}),h('button',{type:'button',data:{key:'nein'+r.id+p.ref},'aria-label':'Nein, '+p.name+' ist sie nicht',onclick:send(p.ref,'nein'),text:'Nein'}))))),
   h('button',{type:'button',cls:'linkish',data:{key:'keine'+r.id},onclick:e=>ownPost('zuordnen',{id:r.id,unlisted:true},e.currentTarget),text:'Keine davon'})):null,
  !r.matched&&!r.proposals.length||r.vague?h('p',{cls:'caption',text:tooVague(r)}):null,
  r.state==='ruhig'&&last?h('p',{cls:'caption',text:'Vorfall vom '+date(last.first)+' am '+date(last.settled)+' geklärt.'}):null)
}
function drawOwn(){
 if(!own||page!=='lieferketten')return
 const d=own,n=d.counts,open=n.gemeldet+n.behauptet+n.pruefen,admin=isFeatureEnabled('supplyChain.import')
 const filters=[['','Alle',d.total],['offen','Mit Meldung',open],['zuordnen','Zuordnen',n.zuordnen]].filter(f=>!f[0]||f[2])
 if(!filters.some(f=>f[0]===oFilter))oFilter=''
 const rows=d.rows.filter(r=>!oFilter||(oFilter==='offen'?r.open.length:r.state==='zuordnen')),exact=d.rows.filter(r=>r.proposals.some(p=>p.exact)).length
 $('oInfo').words=d.total?plural(d.total,'Lieferant','Lieferanten')+', '+(open?plural(open,'mit offener Meldung','mit offenen Meldungen'):'keine offene Meldung')+'.':'Trage ein, von wem ihr abhängt. Lagebild zeigt dann, wenn eine dieser Firmen in einem Vorfall genannt wird.'
 fill('oStale',d.total&&d.stale.length?h('p',{cls:'warning',text:'Diese Quellen liefern gerade keine aktuellen Daten: '+d.stale.join(', ')+'. Es können Meldungen fehlen.'}):null)
 fill('oTools',h('button',{type:'button',cls:'primary',data:{key:'neu'},onclick:()=>ownForm(),text:'+ Lieferant hinzufügen'}),admin?h('button',{type:'button',data:{key:'einlesen'},onclick:()=>ownImport(),text:'Aus Excel einfügen'}):null,
  admin&&d.total?[h('a',{cls:'button',href:'/eigene.csv',title:'Die Datei ist nicht verschlüsselt.',text:'Als Tabelle speichern'}),h('button',{type:'button',data:{key:'leeren'},onclick:ownClear,text:'Liste löschen'})]:null,
  exact>1?h('button',{type:'button',data:{key:'eindeutige'},onclick:e=>ownPost('zuordnen',{all:true},e.currentTarget),text:'Alle '+num(exact)+' eindeutigen zuordnen'}):null)
 fill('oFilter',filters.length>1?filters.map(([k,t,c])=>h('button',{type:'button',data:{key:'sicht'+k},'aria-pressed':String(oFilter===k),onclick:()=>{oFilter=k;drawOwn()}},t+' ',h('small',{text:num(c)}))):null)
 fill('oRows',rows.length?tiles('eigene '+oFilter,rows.map(ownTile),6):null)
}
// Solange ein Formular offen ist, schließt ein Klick daneben den Dialog nicht. Sonst wäre die Eingabe weg.
function formDialog(title,...content){dialog(title,...content);$('detail').setAttribute('closedby','closerequest')}
function ownForm(r){
 const error=h('p',{cls:'errorText',role:'alert'}),v=k=>r?.[k]||''
 const input=(key,label,limit,placeholder,extra)=>h('label',null,label,h('input',{name:key,maxlength:limit,placeholder,autocomplete:'off',value:key==='until'?v(key).split('-').reverse().join('.'):v(key),...extra}))
 const select=key=>h('label',null,O_CHOICES[key][0],h('select',{name:key},[['','Weiß ich nicht'],...O_CHOICES[key][1]].map(([value,text])=>h('option',{value,text,selected:v(key)===value}))))
 let sure=false,asked=''
 const save=h('button',{type:'submit',cls:'primary',text:'Speichern'})
 // Fehler stehen im Dialog. Ungespeicherte Eingaben gehen nicht verloren.
 const stay=async(e,path,data)=>{
  const form=$('info').querySelector('form'),values=()=>JSON.stringify([...new FormData(form)]);error.words=''
  if(values()!==first)return void(error.words='Bitte zuerst speichern.')
  if(await ownPost(path,data,e.currentTarget))$('detail').close();else error.words=$('oError').textContent
 }
 const more=O_TEXTS.some(([k])=>v(k))||v('access')||v('data')
 formDialog(r?r.name:'Lieferant hinzufügen',h('form',{cls:'ownForm',onsubmit:async e=>{
   e.preventDefault();error.words=''
   const button=e.submitter,data=Object.fromEntries(new FormData(e.target))
   button.disabled=true
   let wait=0
   try{await post('/eigene/speichern',r?{...data,id:r.id,changed:r.changed,...(asked===data.name?{andere:true}:{})}:data);$('detail').close();loadOwn()}
   catch(x){error.words=x.message;loadOwn()
    // Eine andere Firma im selben Eintrag: Das Ja gilt nur für diesen Namen.
    if(x.status===409){asked=data.name;save.words='Ja, andere Firma';wait=1000}}
   // Der zweite Klick eines Doppelklicks ist keine Antwort auf die Frage.
   if(wait)setTimeout(()=>{button.disabled=false},wait);else button.disabled=false
  }},input('name','Firma',120,'z. B. Muster Laborsoftware GmbH',{required:true,oninput:()=>{if(asked){asked=error.words='';save.words='Speichern'}}}),input('domain','Webseite',200,'muster.de'),select('weight'),
  h('details',{open:!!more},h('summary',{text:'Mehr Angaben'}),h('div',{cls:'fields'},select('access'),select('data'),O_TEXTS.map(x=>input(...x)))),
  error,h('div',{cls:'flex'},save,
   r?h('button',{type:'button',onclick:async e=>{const b=e.currentTarget;if(!sure){sure=true;b.words='Wirklich löschen?';return}b.disabled=true;try{await post('/eigene/loeschen',{id:r.id});$('detail').close();loadOwn()}catch(x){error.words=x.message;b.disabled=false}},text:'Löschen'}):null)),
  r?[h('h3',{text:'Zuordnung'}),r.links.length?h('ul',{cls:'ownLines'},r.links.map(l=>h('li',null,raw(l.name),' ',h('button',{type:'button',cls:'linkish',onclick:e=>stay(e,'zuordnen',{id:r.id,ref:l.ref,state:'nein'}),text:'Lösen'})))):h('p',{cls:'caption',text:r.proposals.length?'Noch keine. Vorschläge stehen auf der Karte.':'Kein öffentlicher Eintrag. '+(r.named?r.domain?'Beobachtet werden Name und Webseite.':'Beobachtet wird nur der Name.':r.domain?'Beobachtet wird nur die Webseite, der Name ist zu allgemein.':tooVague(r))}),r.vague?h('p',{cls:'caption',text:tooVague(r)}):null,
   h('h3',{text:'Meldungen'}),h('button',{type:'button',onclick:e=>stay(e,'fall',{id:r.id,action:'melden'}),text:'Der Lieferant hat uns einen Vorfall gemeldet'}),
   r.past.length?h('ul',{cls:'cases'},r.past.map(c=>h('li',null,h('time',{text:date(c.first)}),h('span',null,raw(c.proofs[0]?.title||''),' · ',(c.state==='falsch'?'falsche Firma':'geklärt')+' am '+date(c.settled)+(c.settled_by?' von ':''),raw(c.settled_by),' '),h('button',{type:'button',cls:'linkish',onclick:e=>stay(e,'fall',{case:c.id,action:'offen'}),text:'Wieder öffnen'})))):null]:null)
 const first=r&&JSON.stringify([...new FormData($('info').querySelector('form'))])
}
function ownClear(){
 const error=h('p',{cls:'errorText',role:'alert'})
 formDialog('Liste löschen',h('p',{text:'Alle eingetragenen Lieferanten, Zuordnungen und Meldungen werden gelöscht, ihre Namen auch im Verlauf. Hinweise und Maßnahmen bleiben. Das lässt sich nicht rückgängig machen.'}),error,
  h('button',{type:'button',cls:'primary',onclick:async()=>{try{await post('/eigene/leeren',{sure:true});$('detail').close();loadOwn()}catch(x){error.words=x.message}},text:'Alle '+num(own.total)+' löschen'}))
}
// Excel speichert CSV-Dateien oft im alten Windows-Zeichensatz. Passt UTF-8 nicht, gilt dieser.
async function readTable(file){
 const bytes=new Uint8Array(await file.arrayBuffer())
 if(bytes[0]===0x50&&bytes[1]===0x4b)throw Error('Excel-Dateien liest Lagebild nicht direkt. Bitte die Zellen in Excel markieren, kopieren und hier einfügen.')
 if(bytes.length>1e6)throw Error('Die Datei ist zu groß.')
 if(bytes[0]===0xff&&bytes[1]===0xfe||bytes[0]===0xfe&&bytes[1]===0xff)return new TextDecoder(bytes[0]===0xff?'utf-16le':'utf-16be').decode(bytes)
 try{return new TextDecoder('utf-8',{fatal:true}).decode(bytes)}catch{return new TextDecoder('windows-1252').decode(bytes)}
}
function ownImport(){
 const error=h('p',{cls:'errorText',role:'alert'}),area=h('textarea',{rows:8,oninput:()=>fill(preview),'aria-label':'Tabelle',spellcheck:'false'}),preview=h('div',{'aria-live':'polite'})
 const names={neu:['Neu','green'],geaendert:['Geändert','orange'],gleich:['Unverändert','plain'],aehnlich:['Ähnlich','orange'],fehler:['Fehler','red']}
 const run=async(button,act)=>{error.words='';button.disabled=true;try{await act()}catch(x){error.words=x.message}finally{button.disabled=false}}
 const check=async()=>{
  const text=area.value;fill(preview)
  const d=await post('/eigene/pruefen',{text});if(area.value!==text)return
  const rank=['fehler','aehnlich','geaendert','neu'],list=d.rows.filter(r=>r.state!=='gleich').sort((a,b)=>rank.indexOf(a.state)-rank.indexOf(b.state)),count=s=>d.rows.filter(r=>r.state===s).length,similar=h('input',{type:'checkbox',onchange:()=>label()})
  const total=()=>count('neu')+count('geaendert')+(similar.checked?count('aehnlich'):0),go=h('button',{type:'button',cls:'primary',onclick:e=>run(e.currentTarget,async()=>{
    const done=await post('/eigene/import',{text,digest:d.digest,similar:similar.checked});$('detail').close();oFilter='';await loadOwn();$('oError').words=''
    $('oDone').words=[plural(done.new,'Lieferant neu','Lieferanten neu'),num(done.changed)+' geändert'].join(', ')+'.'})})
  const label=()=>{go.words=total()?plural(total(),'Zeile übernehmen','Zeilen übernehmen'):'Nichts zu übernehmen';go.disabled=!total()}
  label()
  fill(preview,h('h3',{text:'Vorschau'}),h('p',{cls:'tags'},Object.entries(names).filter(([k])=>count(k)).map(([k,[t,c]])=>tag(t+': '+num(count(k)),c))),
   h('p',{cls:'caption',text:'Erkannte Spalten: '+d.columns.join(', ')+'.'}),d.unknown.length?h('p',{cls:'caption'},'Nicht übernommen: ',raw(d.unknown.join(', ')),'.'):null,
   d.missing?h('p',{cls:'caption',text:plural(d.missing,'vorhandener Lieferant fehlt in der Tabelle und bleibt erhalten.','vorhandene Lieferanten fehlen in der Tabelle und bleiben erhalten.')}):null,
   h('ul',{cls:'ownLines importRows'},list.slice(0,200).map(r=>h('li',null,tag(...names[r.state]),h('span',null,raw(r.name||'–')),r.note?h('small',{text:'Zeile '+r.row+': '+r.note}):null))),
   list.length>200?h('p',{cls:'caption',text:'und '+plural(list.length-200,'weitere Zeile','weitere Zeilen')}):null,
   count('aehnlich')?h('label',{cls:'check'},similar,'Auch die ähnlichen übernehmen'):null,go)
 }
 formDialog('Lieferanten aus Excel einfügen',h('p',{text:'Markiere die Zellen in Excel samt Überschrift, kopiere sie und füge sie hier ein. Eine Spalte mit Firmennamen genügt.'}),area,
  h('p',{cls:'flex'},h('label',{cls:'button'},'CSV-Datei wählen',h('input',{type:'file',accept:'.csv,.txt,.tsv,text/csv',cls:'sr',onchange:e=>{const f=e.target.files[0];if(f)readTable(f).then(t=>{area.value=t;error.words='';fill(preview)},x=>{error.words=x.message})}})),h('button',{type:'button',cls:'primary',onclick:e=>run(e.currentTarget,check),text:'Prüfen'})),
  h('p',{cls:'caption',text:'Erkannt werden auch Webseite, Lieferantennummer, Leistung, Produkte, Wichtigkeit, Fernzugang, Vertragsende und Ansprechpartner. Gespeichert wird erst nach der Vorschau.'}),error,preview)
}
// Startseite: nur, wenn es etwas zu tun gibt oder die Liste gefüllt ist.
// Kurzfassung für das Dashboard, siehe VIEWS in widgets.js
function ownSummary(d,most){
 const n=d.counts,figure=(count,text,tone)=>h('div',{cls:'ownFigure '+(count?tone:'')},h('strong',{text:num(count)}),h('span',{text}))
 return [h('div',{cls:'ownFigures'},figure(n.gemeldet,'mit gemeldetem Vorfall','berichtet'),figure(n.behauptet+n.pruefen,'zu prüfen','behauptet'),figure(d.unmatched,'noch nicht zugeordnet','')),
  d.rows.length?h('div',{cls:'tiles'},d.rows.slice(0,most).map(r=>tile({key:'heim'+r.id,sign:'Lieferant',tone:r.state==='gemeldet'?'berichtet':'behauptet',title:h('button',{type:'button',cls:'linkish',data:{key:'heim '+r.id},onclick:()=>{oFilter='offen';location.hash='#lieferketten'}},raw(r.name)),tags:tag(...O_STATES[r.state])},r.open.slice(0,1).map(c=>ownCase(c,true))))):h('p',{cls:'caption',text:d.stale.length?'Keine offene Meldung. Einige Quellen sind gerade nicht aktuell.':'Keine offene Meldung zu euren Lieferanten.'})]
}

// --- Volltextsuche --------------------------------------------------------
const Q={q:sessionStorage.getItem('suche')||'',kind:''},FOUND={eigener:['Unsere Lieferanten','Lieferant'],cve:['Schwachstellen','CVE'],warnung:['Warnungen','Warnung'],meldung:['Meldungen','Meldung'],vorfall:['Ransomware-Vorfälle','Vorfall'],panne:['Datenpannen','Datenpanne'],partner:['Lieferanten und Auftraggeber','Lieferkette'],vergabe:['Vergaben','Vergabe'],hersteller:['Hersteller und Produkte','Hersteller'],system:['Eigene Systeme','System']}
// Treffer zu ausgeschalteten Funktionen erscheinen nicht.
const FOUND_FEATURE={eigener:'supplyChain.own',cve:'cves',warnung:'advisories',meldung:'news',vorfall:'ransomware',panne:'analytics.breaches',partner:'supplyChain.awards',vergabe:'supplyChain.awards',hersteller:'watchlist.catalog',system:'tenable'},findable=kind=>isFeatureEnabled(FOUND_FEATURE[kind])
let qSeq=0,qWait,qData=null
const foundSign=kind=>FOUND[kind][1]==='Lieferkette'?'Lieferant':FOUND[kind][1]
const marked=parts=>parts.map((p,i)=>i%2?h('mark',null,raw(p)):raw(p))
// Ein Treffer in der Lieferkette kann außerhalb der zuletzt gewählten Branche liegen.
function toChain(part,key,name){C.country='';C.sector='';C.trail=[{part,key,name}];cJump=true;location.hash='#lieferketten'}
function toVendor(name){$('vendorSearch').value=name;location.hash='#watchlist';findVendors()}
function hitTile(kind,r){
 const d=r.data,title=marked(r.title),act=(onclick,...c)=>h('button',{type:'button',cls:'linkish',onclick},c)
 const heading={eigener:()=>act(()=>{oJump=d.id;location.hash='#lieferketten'},title),cve:()=>act(()=>showCve(r.ref),title),partner:()=>act(()=>toChain(d.part,d.key,d.name),title),hersteller:()=>act(()=>toVendor(r.ref),title),system:()=>act(()=>showSystem(r.ref),title)}[kind]
 const tags={cve:()=>[d.score!=null?tag('CVSS '+cvss(d.score),d.score>=9?'red':''):null,d.kev?tag('Ausgenutzt','red'):null],warnung:()=>d.severity?tag(d.severity,TONE[d.severity]||'plain'):null,vorfall:()=>tag(...(STATUS[d.status]||[d.status])),partner:()=>[tag(d.part==='firms'?'Lieferant':EN?'Customer':'Auftraggeber','plain'),warned(d.warned)],vergabe:()=>tag(d.sector,'plain')}[kind]
 const chips=list=>list.map(x=>h('button',{type:'button',cls:'chip',onclick:()=>toChain(x.part,x.key,x.name),text:x.name}))
 return tile({sign:kind==='vergabe'?d.sector:kind==='partner'?(d.part==='firms'?'Lieferant':'Auftraggeber'):FOUND[kind][1],key:kind+r.ref,tone:d.warned||(d.kev?'berichtet':''),title:heading?heading():/^https:/.test(d.url||'')?h('a',{href:d.url,target:'_blank',rel:'noopener noreferrer'},title,' ↗'):title,tags:tags?.(),
  foot:h('small',{text:[FOUND[kind][1],r.day?(r.day.length>4?date(r.day):'zuletzt '+r.day):'',d.source,d.count!=null?plural(d.count,...(kind==='hersteller'?['CVE','CVEs']:['Vergabe','Vergaben'])):'',d.accounts!=null?num(d.accounts)+' Konten':'',d.os].filter(Boolean).join(' · ')})},
  r.text.length?h('p',{cls:'excerpt'},marked(r.text)):null,kind==='vergabe'?h('p',{cls:'tags'},chips(d.buyers.map(x=>({...x,part:'houses'}))),h('span',{'aria-hidden':'true',text:'→'}),chips(d.winners.map(x=>({...x,part:'firms'})))):null)
}
async function runSearch(offset=0,from=false){
 const token=++qSeq,q=Q.q.trim()
 const kind=Q.kind
 if(q.length<2){qData=null;return drawSearch()}
 // Nachladen passt nur zur gezeigten Suche und Art.
 if(offset&&(qData?.q!==q||qData.kind!==kind))offset=0
 const slow=setTimeout(()=>{if(token===qSeq)$('qInfo').words='Suche läuft …'},700)
 try{
  const d=await get('/search',{q,kind,offset})
  if(token!==qSeq)return
  // Ändert sich der Index zwischen zwei Seiten, könnte ein Treffer sonst doppelt erscheinen.
  const kept=offset?qData.groups[0].rows:[],have=new Set(kept.map(x=>x.ref)),loaded=offset+(d.groups[0]?.rows.length||0)
  qData={...d,q,kind,loaded,groups:offset?[{...d.groups[0],rows:[...kept,...d.groups[0].rows.filter(x=>!have.has(x.ref))]}]:d.groups}
  drawSearch();if(!offset)animateIn($('qRows'))
  // Der gedrückte Knopf kann verschwunden sein, dann geht es beim ersten neuen Treffer weiter.
  if(from&&document.activeElement===document.body)($('qRows').querySelectorAll('.tile h3 :is(a,button)')[offset]||$('pageTitle')).focus({preventScroll:!!offset})
  // Direkt nach dem Start entsteht der Index noch. Dann später noch einmal nachsehen.
  if(!d.ready&&!d.failed)setTimeout(()=>{if(token===qSeq&&page==='suche')runSearch()},3000)
 }catch(e){if(token===qSeq){qData=null;drawSearch();$('qInfo').words='Die Suche ist fehlgeschlagen. '+e.message}}
 finally{clearTimeout(slow)}
}
function drawSearch(){
 const d=qData,all=d?(d.kind?d.total:Object.keys(FOUND).filter(findable).reduce((n,k)=>n+(d.counts[k]||0),0)):0
 $('qInfo').words=!d?'Gib mindestens zwei Zeichen ein. Durchsucht werden Schwachstellen mit Beschreibung, Warnungen, Meldungen, Vorfälle, Datenpannen, Hersteller, Produkte, Lieferketten, eure Lieferanten und deine eigenen Systeme.':(d.ready?'':d.failed?'Der Suchindex konnte nicht aufgebaut werden, es fehlen Treffer. ':'Der Suchindex entsteht gerade, es können noch Treffer fehlen. ')+(all?plural(all,'Treffer','Treffer')+' für „'+d.q+'“':'Keine Treffer für „'+d.q+'“. Prüfe die Schreibweise oder nimm weniger Wörter.')+(d.ignored?.length?' Nicht berücksichtigt: '+d.ignored.join(', ')+'.':'')
 fill('qKinds',all?[['',all],...Object.keys(FOUND).filter(findable).map(k=>[k,d.counts[k]])].filter(k=>k[1]).map(([k,n])=>h('button',{type:'button',data:{key:'art '+k},'aria-pressed':String(Q.kind===k),onclick:()=>{Q.kind=k;runSearch()}},k?symbol(foundSign(k),'small'):null,(k?FOUND[k][0]:'Alles')+' ',h('small',{text:num(n)}))):null)
 // Auch Seiten lassen sich finden, selbst wenn sie im Menü ausgeblendet sind.
 const words=Q.q.trim().toLowerCase(),places=words.length<2?[]:[...Object.keys(REG.seiten).filter(pageEnabled).map(p=>[p,pageName(p),REG.seiten[p].symbol]),...Object.entries(E_PARTS).filter(p=>!p[1][3]||ME.admin).map(([k,[n,s]])=>['einstellungen/'+k,n,s,true])].filter(([,n])=>(n+' '+T(n)).toLowerCase().includes(words))
 fill('qPages',places.length&&!Q.kind?h('div',{cls:'suggestions'},h('small',{text:'Seiten:'}),places.map(([p,n,s,own])=>h('a',{cls:'button',href:'#'+p},shape(s),(own?T('Einstellungen')+' · ':'')+T(n)))):null)
 fill('qRows',(d?.groups||[]).filter(g=>g.rows.length&&findable(g.kind)).map(g=>h('section',null,headline(FOUND[g.kind][0],SYMBOLS[foundSign(g.kind)][0]),h('div',{cls:'tiles'},g.rows.map(r=>hitTile(g.kind,r))),
  (d.kind?d.loaded:g.rows.length)<g.total?h('button',{type:'button',cls:'moreTiles',data:{key:'mehr '+g.kind},onclick:()=>{if(d.kind)return runSearch(d.loaded,true);Q.kind=g.kind;runSearch(0,true);scrollTo(0,0)},text:d.kind?'Weitere anzeigen':'Alle '+num(g.total)+' anzeigen'}):null)))
}
const qInput=$('qInput')
qInput.value=Q.q
function searchNow(now){
 clearTimeout(qWait)
 qWait=setTimeout(()=>{Q.q=qInput.value;Q.kind='';sessionStorage.setItem('suche',Q.q);if(page!=='suche'){if(Q.q.trim().length>1)location.hash='#suche'}else runSearch()},now?0:250)
}
qInput.addEventListener('input',()=>searchNow())
$('qForm').onsubmit=e=>{e.preventDefault();searchNow(true)}
addEventListener('keydown',e=>{
 if(e.key==='/'&&isFeatureEnabled('search')&&!e.ctrlKey&&!e.metaKey&&!e.altKey&&!e.target.closest('input,textarea,select,dialog,[contenteditable]')&&$('kiosk').hidden){e.preventDefault();qInput.focus();qInput.select()}
})

// --- Watchlist ------------------------------------------------------------
// Je Eintrag „Hersteller|Produkt“. Die Schreibweise folgt den CVE-Daten, damit der Abgleich trifft.
const SUGGEST={
 'Häufig':'Microsoft|365,Microsoft|Windows Server,Microsoft|Windows 11,Microsoft|Exchange Server,Google|Chrome,Adobe|Acrobat,Fortinet|,Cisco|,VMware|,Veeam|',
 'Betriebssysteme':'Microsoft|Windows Server,Microsoft|Windows 11,Microsoft|Windows 10,Apple|macOS,Apple|iOS,Google|Android,Linux|Linux Kernel,Red Hat|Enterprise Linux,Canonical|Ubuntu,Debian|,SUSE|',
 'Büro und Browser':'Microsoft|365,Microsoft|Office,Microsoft|Exchange Server,Microsoft|SharePoint,Microsoft|Teams,Google|Chrome,Mozilla|Firefox,Mozilla|Thunderbird,Microsoft|Edge,Apple|Safari,Adobe|Acrobat,Foxit|,The Document Foundation|LibreOffice,Zoom|,Zimbra|,7-Zip|,VideoLAN|VLC',
 'Netzwerk und Firewall':'Fortinet|,Fortinet|FortiOS,Fortinet|FortiManager,Cisco|,Cisco|ASA,Cisco|IOS XE,Palo Alto Networks|PAN-OS,Check Point|,Sophos|,SonicWall|,WatchGuard|,Juniper Networks|,F5|BIG-IP,Citrix|NetScaler ADC,Ivanti|,HPE|Aruba,Ubiquiti|,LANCOM|,MikroTik|,Zyxel|,TP-Link|,D-Link|,NETGEAR|,Netgate|pfSense,OPNsense|,Barracuda|',
 'Server und Datenbanken':'Apache|HTTP Server,Apache|Tomcat,F5|NGINX,PHP Group|PHP,OpenSSL|OpenSSL,OpenBSD|OpenSSH,Microsoft|SQL Server,Microsoft|.NET,Oracle|Database,Oracle|MySQL,MariaDB|MariaDB Server,PostgreSQL|PostgreSQL,MongoDB|MongoDB Server,Elastic|Elasticsearch,Elastic|Kibana',
 'Virtualisierung und Backup':'VMware|,VMware|ESXi,VMware|vCenter,Proxmox|,Nutanix|,Microsoft|Hyper-V,Docker|Docker Desktop,Red Hat|OpenShift,Portainer|,Veeam|Backup and Replication,Acronis|,Commvault|,Synology|,QNAP|,NetApp|,TrueNAS|,Dell|,Dell|iDRAC,HPE|iLO,Lenovo|',
 'Anwendungen':'SAP|,Oracle|,IBM|,Atlassian|Confluence,Atlassian|Jira,GitLab|GitLab,Jenkins|Jenkins,JetBrains|,Red Hat|Keycloak,Grafana|Grafana,Nextcloud|Nextcloud Server,TYPO3|TYPO3 CMS,Drupal|Drupal Core,Moodle|Moodle,Mattermost|,ServiceNow|,Progress|MOVEit,Siemens|SIMATIC',
 'Fernwartung und Schutz':'TeamViewer|,AnyDesk|,ConnectWise|,SolarWinds|,Zohocorp|,Checkmk|Checkmk,Zabbix|Zabbix,Paessler|PRTG,Tenable|Nessus,Splunk|Splunk Enterprise,Trend Micro|Apex One,Bitdefender|,ESET|,CrowdStrike|,Kaspersky|,Okta|,Bitwarden|,Mitel|,Yealink|,Hikvision|'}
const ALL='Alle Hersteller'
let suggestGroup='Häufig',found=null,foundSeq=0,searchState=''
function watchPage(d){
 if(!d)return
 watchMetrics(d)
 const has=(v,p)=>d.watch.some(w=>w.vendor.toLowerCase()===v.toLowerCase()&&w.product.toLowerCase()===p.toLowerCase())
 // Eingetragenes bleibt fokussierbar, sonst verlöre die Tastatur nach dem Hinzufügen ihre Stelle.
 const add=(v,p,text)=>{
  const done=has(v,p)
  return h('button',{type:'button','aria-disabled':done?'true':null,'aria-label':(done?'Schon eingetragen: ':'Hinzufügen: ')+v+(p?' '+p:', alle Produkte'),data:{key:v+'|'+p},onclick:e=>done||change('/watch',{vendor:v,product:p,version:''},e.currentTarget),text:(done?'✓ ':'+ ')+text})
 }
 const q=$('vendorSearch').value.trim(),searching=!!q
 $('suggestGroups').hidden=searching
 fill('suggestGroups',[...Object.keys(SUGGEST),ALL].map(name=>h('button',{type:'button',data:{key:name},'aria-pressed':String(name===suggestGroup),onclick:()=>{suggestGroup=name;findVendors()},text:name})))
 if(!searching&&suggestGroup!==ALL){
  $('vendorCount').words=''
  fill('suggestions',h('div',{cls:'suggestions'},SUGGEST[suggestGroup].split(',').map(e=>e.split('|')).map(([v,p])=>add(v,p,!p?v:p.toLowerCase().startsWith(v.toLowerCase())?p:v+' '+p))))
 }else if(found?.q!==q){
  // Nie Ergebnisse einer anderen Suche zeigen.
  $('vendorCount').words=searchState||'Suche läuft …';fill('suggestions')
 }else{
  $('vendorCount').words=found.total?plural(found.total,'Hersteller','Hersteller')+(searching?' gefunden':'')+(found.vendors.length<found.total?', '+num(found.vendors.length)+' angezeigt':''):'Nichts gefunden. Du kannst den Namen oben trotzdem frei eintragen.'
  fill('suggestions',h('div',{cls:'tiles wide'},found.vendors.map(v=>tile({sign:'Hersteller',key:v.name,title:v.name,figure:num(v.count),unit:(v.count===1?'CVE':'CVEs')+', zuletzt '+v.last,foot:add(v.name,'','Alle Produkte')},
   h('div',{cls:'suggestions'},v.products.map(([p])=>add(v.name,p,p)),v.more?h('button',{type:'button',cls:'linkish',data:{key:'mehr '+v.name},onclick:()=>moreProducts(v),text:plural(v.more,'weiteres Produkt','weitere Produkte')}):null)))),
   found.vendors.length<found.total?h('button',{type:'button',cls:'moreTiles',data:{key:'mehr'},onclick:()=>findVendors(found.vendors.length),text:'Weitere Hersteller anzeigen'}):null)
 }
 fill('watchRows',d.watch.length?h('div',{cls:'tiles'},d.watch.map(w=>{
  const none=!(w.confirmed+w.possible+w.excluded+w.mentions)
  return tile({key:'w'+w.id,tone:w.confirmed?'berichtet':w.possible?'behauptet':'',title:[w.vendor,w.product].filter(Boolean).join(' '),tags:w.version?tag('Version '+w.version):w.product?tag('Version fehlt','orange'):tag('Alle Produkte','plain'),
   figure:num(unchecked(w)&&!w.confirmed?w.possible:w.confirmed),unit:unchecked(w)&&!w.confirmed?w.possible===1?'CVE nicht prüfbar':'CVEs nicht prüfbar':'bestätigt betroffen',facts:[unchecked(w)&&!w.confirmed?null:['Möglich',num(w.possible)],['Nicht betroffen',num(w.excluded)],['Weitere Nennungen',num(w.mentions)]],
   foot:h('button',{type:'button','aria-label':'Entfernen: '+[w.vendor,w.product,w.version].filter(Boolean).join(' '),onclick:e=>change('/watch/delete',{id:w.id},e.currentTarget),text:'Entfernen'})},unchecked(w)?[h('p',{cls:'caption',text:yearOnly(w)?'Mit der Buildnummer (Befehl „winver“) wird daraus ein klares Ja oder Nein.':w.version?'Diese Schreibweise lässt sich nicht vergleichen. Trage die Version nur mit Zahlen und Punkten ein.':w.product?'Mit der Version wird daraus ein klares Ja oder Nein.':'So zeigt Lagebild alles von '+w.vendor+'. Nenne das Produkt, das ihr einsetzt, am besten mit Version.'}),versionForm(w)]:null,none?h('p',{cls:'caption',text:'Kein Treffer in 30 Tagen.'+(w.known?'':' Schreibweise prüfen.')}):null)
 })):h('p',{cls:'caption',text:'Noch keine Einträge. Trage die Produkte ein, die ihr wirklich einsetzt.'}))
}
// „2022“ gehört bei Windows zum Produktnamen. Prüfen lässt sich erst die Buildnummer. Ob eine Version prüfbar ist, entscheidet der Server.
const yearOnly=w=>/^(19|20)\d\d$/.test(w.version),unchecked=w=>!w.checkable
// Fehlt die Version, lässt sie sich gleich in der Karte ergänzen. Es bleibt derselbe Eintrag, samt Kritikalität und Art.
function versionForm(w){
 const field=(name,placeholder,limit,extra)=>h('input',{maxlength:limit,required:true,autocomplete:'off',placeholder,'aria-label':name+' von '+[w.vendor,w.product].filter(Boolean).join(' '),data:{key:name+w.id},...extra})
 const product=w.product?null:field('Produkt','Produkt',80,{list:'produkte'+w.id}),input=field('Version',yearOnly(w)?'Build, z. B. 20348.3091':'Version, z. B. 7.4.3',40,{required:!!w.product}),names=product&&h('datalist',{id:'produkte'+w.id})
 if(product)product.oninput=product.onfocus=async()=>{const q=product.value,{names:list}=await get('/products',{q,vendor:w.vendor}).catch(()=>({names:[]}));if(product.value===q)names.replaceChildren(...list.map(n=>option('',n)))}
 return h('form',{cls:'inlineForm',onsubmit:async e=>{
  e.preventDefault()
  const typed=[product,input].filter(Boolean).map(f=>[f,f.value]),data={id:w.id,vendor:w.vendor,product:product?product.value.trim():yearOnly(w)&&!w.product.endsWith(' '+w.version)?w.product+' '+w.version:w.product,version:input.value.trim()}
  // Vor dem Neuzeichnen leeren. Sonst stünde das Gespeicherte wieder im Feld und käme mit dem nächsten Klick noch einmal dazu.
  for(const [f] of typed)f.value=''
  if(!await change('/watch',data))for(const [f,value] of typed)f.value=value
 }},product,names,input,h('button',{type:'submit',cls:'primary',text:'Prüfen'}))
}
async function change(path,data,button){
 $('watchError').words=''
 if(button)button.disabled=true
 try{await post(path,data);await refreshOverview();return true}
 catch(e){$('watchError').words=e.message;return false}
 finally{if(button)button.disabled=false}
}
// Suchliste: Alle Wörter müssen im Hersteller oder im Produkt vorkommen. Nur die Antwort auf die letzte Eingabe zählt.
async function findVendors(offset=0){
 const token=++foundSeq,q=$('vendorSearch').value.trim()
 searchState=''
 if(found?.q!==q)offset=0
 if(!q&&suggestGroup!==ALL){found=null;return watchPage(state)}
 try{
  const d=await get('/vendors',{q,offset})
  if(token!==foundSeq)return
  found={...d,q,vendors:offset?[...found.vendors,...d.vendors]:d.vendors}
  $('watchError').words=''
  $('catalogInfo').words=num(d.known)+' Hersteller mit '+num(d.products)+' Produkten aus allen CVEs seit 1999, Stand '+date(d.stand)+', ergänzt um die laufenden Abrufe. Aufgenommen sind Hersteller ab zwei CVEs mit ihren höchstens 400 häufigsten Produkten.'
  watchPage(state)
 }catch(e){if(token!==foundSeq)return;found=null;searchState='Die Suche ist fehlgeschlagen. '+e.message;watchPage(state)}
}
async function moreProducts(v){
 const token=foundSeq
 try{
  const d=await get('/vendors',{q:$('vendorSearch').value.trim(),all:v.name})
  if(token!==foundSeq||!d.vendors.length)return
  const seen=v.products.length
  Object.assign(v,{products:d.vendors[0].products,more:0});watchPage(state)
  // Der gedrückte Knopf ist weg, der Fokus geht auf das erste neue Produkt.
  $('suggestions').querySelector('[data-key="'+CSS.escape(v.name+'|'+v.products[seen]?.[0])+'"]')?.focus({preventScroll:true})
 }catch(e){$('vendorCount').words='Die Produkte konnten nicht geladen werden. '+e.message}
}
let searchWait
$('vendorSearch').addEventListener('input',()=>{clearTimeout(searchWait);searchWait=setTimeout(findVendors,200)})
// Eingabehilfe: Namen aus den CVE-Daten, beim Produkt passend zum Hersteller.
for(const [id,list] of [['wVendor','vendorList'],['wProduct','productList'],['lVendor','historyList']]){
 let wait,seq=0
 const ask=()=>{
  clearTimeout(wait)
  wait=setTimeout(async()=>{
   const token=++seq,vendor=id==='wProduct'?$('wVendor').value.trim():''
   if(id==='wProduct'&&!vendor)return $(list).replaceChildren()
   // Die Hilfe ist entbehrlich: Scheitert sie, bleibt die freie Eingabe möglich.
   const {names}=await get('/products',{q:$(id).value,vendor,...(id==='lVendor'&&{history:1})}).catch(()=>({names:[]}))
   if(token===seq)$(list).replaceChildren(...names.map(n=>option('',n)))
  },150)
 }
 $(id).addEventListener('input',ask);$(id).addEventListener('focus',ask)
}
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
 el.hidden=!isFeatureEnabled('tenable')
 if(el.hidden)return
 fill(el,h('div',{cls:'flex'},headline('Eigene Systeme','server'),s.levels[2]?tag(plural(s.levels[2],'System','Systeme')+': sofort handeln','red'):s.levels[1]?tag(plural(s.levels[1],'System','Systeme')+': dringend','orange'):null,h('a',{cls:'button right',href:'#tenable',text:'Alle anzeigen'})),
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
   h('span',{cls:'title'},h('b',null,s.name||s.ip?dots(s.name||s.ip):'Ohne Namen'),h('br'),h('small',{text:[s.name?s.ip:'',s.os,s.repository,s.acr==null?'':'Wichtigkeit '+cvss(s.acr)+' von 10'].filter(Boolean).join(' · ')})),
   h('span',{cls:'title'},s.worst.title,h('br'),h('small',{text:s.worst.cve+' · '+impactText(s.worst)})),
   h('span',{cls:'tags'},s.exploited?tag(num(s.exploited)+' ausgenutzt','red'):null,s.ransom?tag(num(s.ransom)+' Ransomware','purple'):null,h('small',{text:plural(s.total,'Fund','Funde')})))):h('p',{cls:'empty',text:d.reported?'Tenable meldet '+d.cve+' auf '+plural(d.reported,'System','Systemen')+'. Einzeln liest Lagebild sie nur für ausgenutzte und aktuelle schwere Schwachstellen ein, der Rest steht im Security Center.':$('sSearch').value?'Keine Treffer. Durchsucht werden nur Systeme mit ausgenutzten oder aktuellen schweren Schwachstellen, alles andere zeigt das Security Center.':$('sLevel').value?'Keine Systeme in dieser Auswahl.':state&&scanGap(state.scan)||'Keine Systeme mit ausgenutzten oder aktuellen schweren Schwachstellen gemeldet.'}))
  $('sTotal').words=d.total?num(sOffset*30+1)+'–'+num(sOffset*30+d.rows.length)+' von '+num(d.total):'Keine Treffer'
  $('sPrev').disabled=!sOffset;$('sNext').disabled=(sOffset+1)*30>=d.total
 }catch(e){if(token===sSeq){sOffset=sShown;$('sPrev').disabled=!sOffset;$('sNext').disabled=false;fail(e)}}
}
async function showSystem(id){
 const token=++dSeq
 let s
 try{s=await get('/tenable/system',{id})}catch(e){return token===dSeq&&dialog('System',h('p',{text:e.message}))}
 if(token!==dSeq)return
 dialog(s.name||s.ip?dots(s.name||s.ip):'Ohne Namen',h('p',{cls:'caption',text:[s.name?s.ip:'',s.os,s.repository,s.acr==null?'':'Wichtigkeit laut Tenable '+cvss(s.acr)+' von 10','zuletzt gesehen '+unix(s.seen)].filter(Boolean).join(' · ')}),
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
 $('scanResults').hidden=!isFeatureEnabled('tenable')
 if(!tDirty){$('tUrl').value=t.url;$('tDays').value=t.days;$('tEnabled').checked=t.enabled||!t.key;$('tAccess').value=$('tSecret').value=''}
 $('tAccess').placeholder=$('tSecret').placeholder=t.key?T('Gespeichert (leer = behalten)'):''
 $('tForget').hidden=!t.url;$('tRun').disabled=!t.active||d.job==='Tenable'
 $('tStatus').words=!t.active?'Nicht verbunden.':(s.ok?'Letzter Abgleich '+stamp(s.ok)+'.':s.error?'':'Der erste Abgleich läuft noch.')+(s.error?' Letzter Versuch gescheitert: '+s.error+'.':'')
 if(!t.active)return
 $('scanBody').hidden=!s.ok
 fill('scanWarn',s.ok?[scanGap(s),...scanWarnings(s)].filter(Boolean).map(text=>h('p',{cls:'errorText',text})):null)
 $('scanStand').words=(s.ok?'Stand '+stamp(s.ok):'Noch kein Ergebnis')+' · '+num(s.cves)+' CVEs in den Scan-Ergebnissen'+(!s.ok&&s.error?' · Abgleich gescheitert: '+s.error:'')
 fill('scanCards',scanCounts(s).map(([name,n,info,level],i)=>h('button',{type:'button',data:{key:'level'+level},cls:$('sLevel').value===level?'active':'',style:'--tone:var(--'+['s1','critical','serious','warning'][i]+')','aria-pressed':String($('sLevel').value===level),onclick:()=>{$('sLevel').value=level;scanPage(state);loadSystems(true)}},h('span',{text:name}),h('strong',{text:num(n)}),h('small',{text:info}))))
 const more=(shown,total)=>total>shown?' Angezeigt werden die ersten '+num(shown)+'.':''
 $('sExploitedInfo').words='Im CISA-Katalog, unabhängig vom Alter: '+num(s.exploited_total)+', davon '+num(s.ransom)+' mit Ransomware-Bezug.'+more(s.exploited.length,s.exploited_total)
 fill('sExploited',s.exploited.length?tiles('ausgenutzt',s.exploited.map(r=>tile({title:r.known?cveButton(r.id,r.title):r.title,tone:'berichtet',tags:r.ransom?tag('Ransomware','purple'):null,facts:[['CVE',r.known?r.id:nvd(r.id)],['Produkt',r.product],['Ausgenutzt seit',date(r.added)],['Systeme',whoHas(r)]]})),6):h('p',{cls:'caption',text:'Keine gefunden.'}))
 $('sRecentInfo').words='Aus den letzten 30 Tagen: '+num(s.recent_total)+', davon '+num(s.critical)+' mit CVSS ab 9,0.'+more(s.recent.length,s.recent_total)
 fill('sRecent',s.recent.length?tiles('neueste',s.recent.map(r=>tile({title:cveButton(r.id,r.title),tone:r.added?'berichtet':'',tags:r.added?tag('Ausgenutzt','red'):null,facts:[['CVE',r.id],['CVSS',cvss(r.score)],['EPSS',percent(r.epss)],['Systeme',whoHas(r)]]})),6):h('p',{cls:'caption',text:'Keine gefunden.'}))
}
const tForm=()=>({url:$('tUrl').value,access:$('tAccess').value,secret:$('tSecret').value,days:+$('tDays').value,enabled:$('tEnabled').checked})
$('tForm').oninput=()=>{tDirty=true;$('tCert').hidden=true}
async function scanSend(path,data){
 $('tError').words='';$('tCert').hidden=true;$('tSave').disabled=$('tForget').disabled=true
 if(path==='/tenable'&&!data.forget)$('tStatus').words='Verbindung wird geprüft …'
 try{
  const r=await post(path,data)
  if(r.fingerprint){
   fill('tCert',h('p',null,h('b',{text:r.changed?'Das Zertifikat des Servers hat sich geändert.':'Dieses Zertifikat stammt von keiner bekannten Stelle.'}),' Das ist bei eigenen Servern üblich, kann aber auch auf einen Mitleser hinweisen. Vergleiche den SHA-256-Fingerabdruck mit dem Zertifikat auf dem Server, bevor du bestätigst. Bisher wurden keine Schlüssel gesendet.'),
    h('p',null,h('code',{text:r.fingerprint.toUpperCase().match(/../g).join(':')})),h('button',{type:'button',onclick:()=>scanSend('/tenable',{...tForm(),pin:r.fingerprint}),text:'Fingerabdruck stimmt, verbinden'}))
   $('tCert').hidden=false;$('tStatus').words='Noch nicht gespeichert.'
   return
  }
  if(path==='/tenable')tDirty=false
  await refreshOverview();watchJob()
 }catch(e){tDirty=tDirty||path==='/tenable';$('tError').words=e.message;if(state)scanPage(state)}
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
 $('peopleBox').hidden=!me.microsoft
 $('pBox').hidden=!me.local||!!ME.app
 $('pName').value=me.local?me.name:''
 $('lStatus').words=(me.microsoft?'Eingeschaltet.':'Ausgeschaltet. Nur das Admin-Konto kommt hinein.')+' Du bist angemeldet als '+[me.name,me.mail].filter(Boolean).join(', ')+'.'
 $('lRedirect').textContent=loginSite()+'/login/antwort'
 $('iLocal').hidden=!isLocal||!!me.public
 $('lMove').hidden=loginSite()===location.origin
 fill('lMove',isLocal?'Microsoft erlaubt ohne https nur „localhost“. ':'Unter diesem Namen braucht die Anmeldung https. ',h('a',{href:loginSite()+'/#zugang',text:'Lagebild unter '+loginSite()+' öffnen'}))
 $('lMailBox').hidden=!me.local;$('lMail').required=me.local;$('lOff').hidden=!me.microsoft
 $('lSecret').placeholder=me.microsoft?T('Gespeichert (leer = behalten)'):'';$('lSecret').required=!me.microsoft
 if(!lDirty){$('lTenant').value=me.tenant;$('lClient').value=me.client}
}
async function loadPeople(){
 if(state&&!(state.me.microsoft&&state.me.admin))return
 try{
  const {people}=await get('/people')
  fill('people',h('div',{cls:'tiles'},people.map(p=>tile({key:p.mail,title:p.name||p.mail,tags:tag(...PERSON[p.state]),facts:[['Mail',p.name?p.mail:''],['Eingeladen',date(p.invited)+(p.invited_by&&p.invited_by!==p.mail?' von '+p.invited_by:'')],['Zuletzt angemeldet',p.seen?stamp(p.seen):'Noch nie'],['Konto',p.guest?'Gast aus anderer Organisation':'']],
   foot:[h('select',{'aria-label':'Rolle von '+p.mail,onchange:e=>changePerson({action:'role',mail:p.mail,role:e.target.value})},[['mitglied','Mitglied'],['verwalter','Verwalter']].map(([v,t])=>h('option',{value:v,selected:p.role===v,text:t}))),
    p.state==='wartet'?h('button',{type:'button',cls:'primary','aria-label':'Bestätigen: '+p.mail,onclick:()=>changePerson({action:'confirm',mail:p.mail}),text:'Bestätigen'}):null,
    h('button',{type:'button','aria-label':'Entfernen: '+p.mail,onclick:()=>{if(confirm(T((p.mail===state?.me.mail?'Du entfernst dich selbst und verlierst sofort den Zugang. ':'')+p.mail+' entfernen?')))changePerson({action:'delete',mail:p.mail})},text:'Entfernen'})]}))))
 }catch(e){$('iError').words=e.message}
}
async function changePerson(data){
 $('iError').words=''
 try{await post('/people',data);await loadPeople();await refreshOverview();return true}catch(e){$('iError').words=e.message;loadPeople();return false}
}
$('inviteForm').onsubmit=async e=>{
 e.preventDefault()
 const mail=$('iMail').value.trim(),link=$('iMailto')
 link.hidden=true
 if(!await changePerson({action:'invite',mail,role:$('iRole').value}))return
 $('inviteForm').reset()
 const target=isLocal?state?.me.public:loginSite()
 if(!target)return
 link.href='mailto:'+encodeURIComponent(mail)+'?subject='+encodeURIComponent(EN?'Invitation to Lagebild':'Einladung zu Lagebild')+'&body='+encodeURIComponent(EN?'Hello,\n\nyou now have access to Lagebild, our IT security overview:\n'+target+'/\n\nSign in there with your Microsoft account '+mail+'.\n':'Hallo,\n\ndu hast Zugang zu Lagebild, unserem Überblick zur IT-Sicherheit:\n'+target+'/\n\nMelde dich dort mit deinem Microsoft-Konto '+mail+' an.\n')
 link.hidden=false
}
$('lForm').oninput=()=>{lDirty=true}
$('lForm').onsubmit=async e=>{
 e.preventDefault();$('lError').words=''
 try{const {url}=await post('/login/setup',{tenant:$('lTenant').value,client:$('lClient').value,secret:$('lSecret').value,mail:$('lMail').value});location.assign(url)}catch(x){$('lError').words=x.message}
}
$('lOff').onclick=async()=>{
 if(!confirm(T('Anmeldung mit Microsoft ausschalten? Danach kommt nur noch das Admin-Konto hinein. Die Liste der Personen bleibt erhalten.')))return
 try{await post('/login/off');location.reload()}catch(e){$('lError').words=e.message}
}
$('pForm').onsubmit=async e=>{
 e.preventDefault();$('pError').words='';$('pDone').words=''
 if($('pNew').value!==$('pAgain').value){$('pError').words='Die beiden neuen Passwörter sind verschieden.';return}
 try{await post('/login/passwort',{old:$('pOld').value,password:$('pNew').value});$('pForm').reset();$('pName').value=state.me.name;$('pDone').words='Gespeichert. Alle anderen Sitzungen des Admin-Kontos sind beendet.'}catch(x){$('pError').words=x.message}
}

// --- KI-Zusammenfassungen -------------------------------------------------
const AI_SCOPE={uebersicht:'letzte 7 Tage',meldungen:'neueste Berichte und kritische Hinweise, unabhängig von den Filtern',ransomware:'letzte 7 Tage, unabhängig von den Filtern',auswertung:'letzte 30 Tage',watchlist:'letzte 30 Tage'}
function aiBoxes({ai,watch}){
 for(const el of document.querySelectorAll('[data-ai]')){
  const part=el.dataset.ai,t=ai.texts[part],error=ai.error||ai.errors[part]
  el.hidden=!isFeatureEnabled('ai.summaries')||part==='watchlist'&&!(ai.watch&&watch.length)||!t&&!ai.running&&!error
  if(el.hidden)continue
  fill(el,h('div',{cls:'flex'},headline('KI-Zusammenfassung','funke'),tag('KI-generiert','purple')),
   t?t.text.split('\n').map(p=>h('p',{text:p})):h('p',{text:ai.running?'Der Text wird gerade erzeugt …':'Noch kein Text vorhanden.'}),
   t?h('p',{cls:'caption',text:'Zeitraum: '+AI_SCOPE[part]+' · erzeugt '+stamp(t.created)+' mit '+t.model+' · kann Fehler enthalten'},state?.me.admin?[' · ',promptLink(part)]:null):null,
   error?h('p',{cls:'caption'},'Letzter Versuch gescheitert: '+error+'. ',state?.me.admin?h('a',{href:'#einstellungen/ki',text:'KI-Einstellungen'}):null):null)
 }
}
let aiDirty=false,promptWanted='',promptSeq=0
// Vom KI-Text direkt zu seinem Prompt in den Einstellungen
const promptLink=part=>h('a',{href:'#einstellungen/ki',onclick:()=>{promptWanted=part},text:'Prompt anpassen'})
const PROMPTS={regeln:['Grundregeln','Stil, Länge und Sprache. Sie gehen bei jeder Anfrage voran.'],uebersicht:['Übersicht','Zusammenfassung für die Leitung, auch im Dashboard.'],meldungen:['Meldungen','Zusammenfassung über der Liste der Meldungen.'],ransomware:['Ransomware','Zusammenfassung auf der Seite Ransomware.'],
 auswertung:['Auswertung','Zusammenfassung auf der Seite Auswertung.'],watchlist:['Watchlist','Nur wenn Angaben aus der Watchlist mitgesendet werden.'],persoenlich:['Persönliches Morgenbriefing','Nur mit einem Modell im eigenen Netz.']}
function promptForm({part,text,own},most){
 const [name,where]=PROMPTS[part],box=h('textarea',{id:'prompt-'+part,rows:part==='regeln'?8:4,maxlength:most,translate:'no',oninput:()=>{form.dataset.neu='1'}}),say=h('p',{role:'status',cls:'caption'}),bad=h('p',{role:'alert',cls:'errorText'})
 box.value=text
 const send=async value=>{
  say.textContent=bad.textContent=''
  try{const d=await post('/ki/prompts/speichern',{teil:part,text:value}),now=d.prompts.find(p=>p.part===part);box.value=now.text;delete form.dataset.neu;mark(now.own);say.words='Gespeichert. Der Text entsteht beim nächsten Durchlauf neu.';await refreshOverview();watchJob()}catch(e){bad.words=e.message}
 }
 const state=h('span',{cls:'tag'}),back=h('button',{type:'button',onclick:()=>sure('Zurück zur Vorgabe?','Dein eigener Text für „'+T(name)+'“ geht dabei verloren.','Zurücksetzen',()=>send('')),text:'Zurück zur Vorgabe'})
 const mark=on=>{state.words=on?'Angepasst':'Vorgabe';state.className='tag'+(on?'':' plain');back.hidden=!on}
 const form=h('form',{cls:'promptForm',onsubmit:e=>{e.preventDefault();send(box.value)}},h('label',{for:'prompt-'+part},h('b',{text:name}),' ',state),h('p',{cls:'caption',text:where}),box,h('div',{cls:'flex'},h('button',{type:'submit',text:'Speichern'}),back),say,bad)
 mark(own)
 return form
}
async function promptPage(){
 const token=++promptSeq,box=$('aiPrompts')
 // Angefangene Änderungen bleiben stehen, auch wenn die Übersicht inzwischen neu geladen wird.
 if(!box.childElementCount){
  try{const d=await get('/ki/prompts');if(token!==promptSeq)return;box.replaceChildren(...d.prompts.map(p=>promptForm(p,d.most)));$('aiAlways').textContent=d.always}catch(e){if(token===promptSeq)$('aiError').words=e.message;return}
 }
 if(promptWanted){const field=$('prompt-'+promptWanted);promptWanted='';field?.scrollIntoView({block:'center'});field?.focus({preventScroll:true})}
}
function aiPage({ai}){
 if(!aiDirty){$('aiUrl').value=ai.url;$('aiModel').value=ai.model;$('aiEnabled').checked=ai.enabled;$('aiWatch').checked=ai.watch;$('aiPersonal').checked=ai.personal;$('aiKey').value=''}
 $('aiKey').placeholder=T(ai.key?'Gespeichert (leer = behalten)':'Bei lokalen Modellen oft unnötig')
 $('aiForget').hidden=!ai.key;$('aiRun').disabled=!ai.active||ai.running
 const texts=Object.values(ai.texts),last=texts.map(t=>t.checked).sort().at(-1)
 $('aiStatus').words=!ai.active?'Ausgeschaltet. Es werden keine Daten an einen KI-Dienst gesendet.':ai.running?'Zusammenfassungen werden erzeugt …':texts.length?plural(texts.length,'Zusammenfassung','Zusammenfassungen')+' vorhanden, zuletzt geprüft '+stamp(last)+'.':'Eingeschaltet.'
 const errors=ai.error?[ai.error]:Object.entries(ai.errors).map(([part,text])=>PAGES[part]+': '+text)
 if(errors.length)$('aiStatus').textContent+=T(' Letzter Versuch gescheitert:')+' '+errors.map(T).join(' · ')+'.'
}
$('aiForm').oninput=()=>{aiDirty=true}
async function aiSend(path,data){
 $('aiError').words=''
 // Nur nach dem Speichern darf das Formular neu gefüllt werden. Sonst gingen angefangene Eingaben verloren.
 try{await post(path,data);if(path==='/ai'&&!data.forget)aiDirty=false;await refreshOverview();watchJob()}
 catch(e){aiDirty=aiDirty||path==='/ai';$('aiError').words=e.message}
}
const aiForm=()=>({url:$('aiUrl').value,model:$('aiModel').value,key:$('aiKey').value,enabled:$('aiEnabled').checked,watch:$('aiWatch').checked,personal:$('aiPersonal').checked})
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
 'CERT.at':['Österreichische Warnungen und Tagesbericht','bei schweren Fällen, Bericht an Werktagen','Keine ausdrückliche Lizenz gefunden','https://www.cert.at/de/services/feeds/'],
 'CERT-FR':['Französische Warnungen und Hinweise','an Werktagen','Licence Ouverte 2.0 (Etalab), Quelle und Datum nennen','https://www.cert.cyber.gouv.fr/'],'CERT@VDE':['Warnungen zu Industrieanlagen','bei Bedarf','Keine ausdrückliche Lizenz gefunden','https://certvde.com/de/advisories/'],
 AWS:['Warnungen zu Amazon Web Services, nur Titel, CVE und Link','bei Bedarf','Nur Eigengebrauch','https://aws.amazon.com/security/security-bulletins/'],'NHS England':['Britische Warnungen für das Gesundheitswesen','bei Bedarf','Open Government Licence, Information from NHS England','https://digital.nhs.uk/cyber-alerts'],
 'Have I Been Pwned':['Datenpannen ohne Personenbezug','bei neuen Vorfällen',CC+', Quelle nennen','https://haveibeenpwned.com/API/v3#License'],
 'TED':['IT-Vergaben öffentlicher Auftraggeber','an Werktagen','Frei nachnutzbar, Inhalte CC BY 4.0','https://ted.europa.eu/de/legal-notice'],'BornCity':['Deutschsprachige Meldungen zu Sicherheitsvorfällen','täglich','Urheberrechtlich geschützt, nur Überschrift und Link','https://borncity.com/blog/'],'CISA ICS Medical':['Warnungen zu Medizingeräten','unregelmäßig','US-Behörde, gemeinfrei','https://www.cisa.gov/news-events/cybersecurity-advisories'],
 'SANS ISC':['Technische Analysen','fast täglich','CC BY-NC-SA 4.0, nur Überschrift und Link','https://isc.sans.edu/'],'CERT-EU Analysen':['Lageberichte und Leitfäden','monatlich',CC,'https://cert.europa.eu/legal-notice'],
 BleepingComputer:['Berichte','laufend','Nur Überschrift und Link','https://www.bleepingcomputer.com/'],'The Hacker News':['Berichte','laufend','Nur Überschrift und Link','https://thehackernews.com/'],'Google News':['Berichte weiterer Medien','laufend','Nur Überschrift und Link','https://news.google.com/'],
 'NIST Kryptofristen':['Fristen für kryptografische Verfahren','bei Änderungen','US-Behörde, Quelle nennen','https://www.nist.gov/copyrights-disclaimers'],'NIST CSRC':['Neue Veröffentlichungen zur IT-Sicherheit','bei Bedarf','US-Behörde, Quelle nennen','https://www.nist.gov/copyrights-disclaimers'],
 'BSI Meldungen':['Meldungen und Empfehlungen des BSI','bei Bedarf','Nichtkommerziell, nur Überschrift und Link','https://www.bsi.bund.de/DE/Service/Nutzungsbedingungen/Nutzungsbedingungen_node.html'],
 'Google News Deutsch':['Berichte deutschsprachiger Medien','laufend','Nur Überschrift und Link','https://news.google.com/']}
function sourcePage(d){
 const at=f=>f.stamp?(f.stamp.length>10?stamp(/[zZ]|[+-]\d\d:\d\d$/.test(f.stamp)?f.stamp:f.stamp.slice(0,23)+'Z'):date(f.stamp)):'–'
 // Fehler zuerst, sonst gehen sie zwischen vielen grünen Karten unter.
 fill('sourceRows',h('div',{cls:'tiles'},[...d.fetches].sort((a,b)=>!!b.error-!!a.error).map(f=>{
  const i=INFO[f.source]||['','','','']
  return tile({key:f.source,tone:f.error?'berichtet':'',title:nameOf(f.source),tags:f.error?tag('Fehler','red'):f.ok?tag('Aktuell','green'):tag('Noch nicht abgerufen','plain'),
   facts:[['Neu',num(f.new)],['Geändert',num(f.changed)],f.read==null?null:['Im Feed',num(f.read)],f.read==null?null:['Davon passend',num(f.kept)],['Abgerufen',stamp(f.ok)],['Datenstand',at(f)],['Rhythmus',i[1]],['Nutzung',link(i[2],i[3])]]},h('p',{cls:'caption',text:i[0]}),f.error?h('p',{cls:'errorText',text:f.error+' · versucht '+stamp(f.tried)}):null,f.note?h('p',{cls:'caption',text:f.note}):null)
 })))
}

// --- Büromonitor ----------------------------------------------------------
function kioskStamp(){
 // Läuft unabhängig vom Abruf, damit ein eingefrorener Stand auf dem Monitor auffällt.
 if($('kiosk').hidden||!state)return
 const d=state
 const ok=d.fetches.map(f=>f.ok).filter(Boolean).sort(),oldest=ok[0],failed=d.fetches.filter(f=>f.error||!f.ok).length
 const old=!oldest||Date.now()-Date.parse(ok.at(-1))>864e5||failed>0||broken
 $('kioskStamp').className=old?'old':''
 $('kioskStamp').words='Datenstand '+stamp(ok.at(-1))+(failed?' · '+plural(failed,'Quelle','Quellen')+' nicht aktuell':'')+(broken?' · '+broken:'')
}
function kioskPage(d){
 kioskStamp()
 fill('kioskThreat',gauge(d.threat),isFeatureEnabled('watchlist')?ownPart(d.own):null)
 fill('kioskMetrics',isFeatureEnabled('metrics')&&isFeatureEnabled('watchlist')?metricCards(d,true):null)
 fill('kioskList',!isFeatureEnabled('advice')?null:[headline('Heute zuerst','blitz'),d.briefing?.updates.length?h('ul',{cls:'steps'},d.briefing.updates.slice(0,5).map(u=>h('li',null,h('b',{text:u.id}),h('span',null,u.title,h('br'),h('small',{text:u.why})),h('span',{text:u.advice})))):h('p',{text:'Noch kein Briefing vorhanden.'})])
 if(isFeatureEnabled('ticker'))ticker($('kioskTicker'),d.ticker)
 // Nur ganze Einträge zeigen. Am Büromonitor scrollt niemand.
 const list=$('kioskList')
 if(matchMedia('(min-width:62.51em)').matches)while(list.scrollHeight>list.clientHeight+1&&list.querySelectorAll('li').length>1)list.querySelector('li:last-child').remove()
}
const tick=()=>{kioskStamp();wallStamp();$('clock').textContent=new Date().toLocaleTimeString(LOCALE,{hour:'2-digit',minute:'2-digit'})}
function kiosk(on){
 $('kiosk').hidden=!on
 for(const part of ['main','#side','#top'])document.querySelector(part).inert=on
 if(on){tick();if(state)kioskPage(state);$('kioskClose').focus()}else $('kioskOpen').focus()
}
$('kioskOpen').onclick=()=>{kiosk(true);document.documentElement.requestFullscreen?.().catch(()=>{})}
$('kioskClose').onclick=()=>{if(document.fullscreenElement)document.exitFullscreen();kiosk(false)}
document.addEventListener('fullscreenchange',()=>{if(!document.fullscreenElement&&!$('kiosk').hidden)kiosk(false)})
addEventListener('keydown',e=>{if(e.key==='Escape'&&!$('kiosk').hidden&&!document.fullscreenElement)kiosk(false)})
setInterval(tick,5000)

// --- Aktualisierung -------------------------------------------------------
// Ein Ring je Bereich, darin ein Stück je Quelle, die in diesem Lauf an der Reihe ist. Was nicht genannt ist, sind Berichte.
const STAGES=[['Schwachstellen',BLUE,['CISA','modified','CVE List','Microsoft','FIRST EPSS']],['Warnungen',AMBER,['GitHub Advisories','Cisco','Fortinet','BSI / CERT-Bund','CERT-EU','CERT.at','CERT-FR','CERT@VDE','AWS','NHS England','NIST Kryptofristen','NIST CSRC','BSI Meldungen']],
 ['Vorfälle',VIOLET,['ransomware.live','RansomLook','Have I Been Pwned']],['Berichte',CYAN,[]],['',GREEN,['TED','Tenable','Auswertung']]]
const stageOf=name=>STAGES.find(s=>s[2].includes(name))||STAGES[3]
let ringPlan='',ringEnd=0
function arc(r,from,to){
 const at=a=>(60+r*Math.sin(a)).toFixed(2)+' '+(60-r*Math.cos(a)).toFixed(2),middle=(from+to)/2
 // Zwei Hälften, weil ein Bogen allein keinen ganzen Kreis zeichnen kann.
 return `M${at(from)}A${r} ${r} 0 0 1 ${at(middle)}A${r} ${r} 0 0 1 ${at(to)}`
}
function drawRings(plan){
 const stages=STAGES.map(s=>[s[1],plan.filter(name=>stageOf(name)===s)]).filter(s=>s[1].length)
 // Wenige Ringe werden breiter, damit der Kreis immer gleich groß bleibt.
 const pitch=Math.min(12,34/stages.length),width=pitch*.62
 $('rings').querySelector('svg').replaceChildren(
  ...stages.map(([color,names],i)=>{
   const r=57-width/2-i*pitch,part=2*Math.PI/names.length,gap=names.length>1?(width+2.2)/r:0
   return svg('g',{cls:'ring',style:`--tone:${color};--i:${i}`,'stroke-width':width.toFixed(2)},names.map((name,n)=>{
    const d=arc(r,n*part+gap/2,(n+1)*part-gap/2)
    return svg('g',{cls:'part',data:{name}},['base','full','light'].map(cls=>svg('path',{cls,d,pathLength:100})))
   }))
  }),
  svg('text',{cls:'count',x:60,y:61}),svg('text',{cls:'of',x:60,y:73}),svg('path',{cls:'check',d:'M49 60.500l8 8 15-17',pathLength:100}),svg('path',{cls:'alert',d:'M60 49v13M60 70v.01'}),
  svg('path',{cls:'again',d:'M71.500 56.500a12 12 0 1 0-.600 8.500M72.500 47v9.500H63'}))
}
// Beim Abruf zeigt der Kreis, was in diesem Lauf ansteht. Sonst steht er für alle Quellen und startet auf Klick einen Abruf.
function rings(d,busy){
 const box=$('rings'),run=d.plan||[],at=run.indexOf(d.job),over=!busy&&box.classList.contains('busy')&&run.length>0
 if(!busy&&!over&&ringEnd)return
 clearTimeout(ringEnd);ringEnd=0
 $('progress').hidden=!busy;$('ringStart').setAttribute('aria-disabled',busy)
 if(busy&&!run.length){box.className='busy';return}
 const plan=busy||over?run:[...d.sources,...(state?.tenable?.active?['Tenable']:[]),'Auswertung'],done=busy?Math.max(0,at):plan.length
 const key=plan.join('|')
 if(ringPlan!==key){ringPlan=key;drawRings(plan)}
 // Nach einem Neustart kennt nur die Übersicht die Fehler des letzten Abrufs.
 const failed=plan.filter((name,i)=>i<done&&(d.errors[name]||!busy&&!over&&state?.fetches.find(f=>f.source===name)?.error))
 box.className=busy?'busy':over?'over'+(failed.length||d.errors.Datenbank?' failed':''):''
 let late=0
 for(const part of box.querySelectorAll('.part')){
  const i=plan.indexOf(part.dataset.name),before=part.classList.contains('done')
  part.setAttribute('class','part'+(i<done?' done':busy&&i===at?' run':'')+(failed.includes(part.dataset.name)?' bad':''))
  // Was zwischen zwei Abfragen zusammen fertig wurde, füllt sich nacheinander.
  if(i<done&&!before)part.style.setProperty('--late',late++*140+'ms')
 }
 for(const ring of box.querySelectorAll('.ring'))ring.classList.toggle('now',!!ring.querySelector('.run'))
 box.querySelector('.count').textContent=num(done);box.querySelector('.of').textContent='/ '+num(plan.length)
 $('progress').max=plan.length;$('progress').value=done
 $('progress').setAttribute('aria-valuetext',T('Schritt '+Math.min(done+1,plan.length)+' von '+plan.length))
 // Der Haken bleibt kurz stehen, dann ist der Kreis wieder bereit.
 if(over)ringEnd=setTimeout(()=>{ringEnd=0;rings(d,false)},4200)
}
// Der Knopf oben nennt beim Darüberfahren denselben Stand wie der Kreis.
function refreshShow(d,busy){
 const run=d.plan||[],step=Math.max(0,run.indexOf(d.job))+1,button=$('refresh'),failed=!busy&&Object.keys(d.errors).length>0
 button.classList.toggle('failed',failed);button.disabled=busy
 const text=busy?'Aktualisiere, Schritt '+step+' von '+(run.length||1):failed?'Alles aktualisieren, zuletzt mit Fehlern':'Alles aktualisieren'
 for(const name of ['title','aria-label'])button.setAttribute(name,T(text))
}
function progress(d){
 const errors=Object.keys(d.errors).length,notes=Object.keys(d.notes||{}).length,busy=!!d.job
 $('state').className=busy?'busy':errors?'':d.finished?'done':''
 const stage=busy&&d.plan?.includes(d.job)?stageOf(d.job)[0]:''
 $('state').words=busy?(stage?stage+' · ':'')+nameOf(d.job)+(d.detail?' · '+d.detail:''):
  d.finished?(errors?'Teilweise aktualisiert, '+plural(errors,'Fehler','Fehler'):'Alle '+d.sources.length+' Quellen geprüft')+(notes?' · '+plural(notes,'Hinweis','Hinweise')+' bei den Datenquellen':'')+' · '+new Date(d.finished).toLocaleTimeString('de-DE'):'Noch kein Abruf seit dem Start'
 if(!busy&&d.next)$('state').textContent+=T(' · nächster Abruf ')+new Date(d.next).toLocaleTimeString(LOCALE,{hour:'2-digit',minute:'2-digit'})
 rings(d,busy);refreshShow(d,busy);alertBadge(d.alerts);tellApp({busy,state:$('state').textContent})
 const outdated=!busy&&(!d.feeds.modified||d.feeds.modified.slice(0,10)<d.end)
 $('notice').words=Object.entries(d.errors).map(([k,v])=>nameOf(k)+' nicht aktualisiert: '+v).join(' · ')+(outdated?' Die CVE-Daten sind nicht von heute. Bitte aktualisieren.':'')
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
$('refresh').onclick=$('ringStart').onclick=async()=>{
 if($('refresh').disabled)return
 $('refresh').disabled=true;$('rings').className='busy';$('state').words='Aktualisierung wird gestartet …'
 try{await post('/sync');watchJob()}catch(e){$('refresh').disabled=false;$('rings').className='';$('notice').words='Aktualisierung fehlgeschlagen. '+e.message}
}
let resizing,mainWidth=0
const refit=()=>{clearTimeout(resizing);resizing=setTimeout(()=>{if(!$('kiosk').hidden&&state)kioskPage(state);resized();if(page==='meldungen')drawTrend();if(page==='ransomware')drawRansom();if(page==='radar'&&RR.data)radarPage();if(page==='auswertung')drawHistory()},100)}
addEventListener('resize',refit)
// Auch die Leiste verändert den Platz, ohne dass sich das Fenster ändert.
globalThis.ResizeObserver&&new ResizeObserver(([e])=>{const w=Math.round(e.contentRect.width);if(mainWidth&&Math.abs(w-mainWidth)>8)refit();mainWidth=w}).observe(document.querySelector('main'))
addEventListener('hashchange',()=>route(true))
async function init(){
 try{
  world=await get('/world.json')
  for(const code of Object.keys(world).sort((a,b)=>country(a).localeCompare(country(b),LANG)))$('country').add(new Option(countryChoice(code),code))
 }catch(e){fail(e)}
 route(false)
 await refreshOverview()
 watchJob()
}
// --- Symbole in Überschriften ----------------------------------------------
for(const head of document.querySelectorAll('main .page h2')){
 const form=(HEAD_SYMBOLS.find(([words])=>words.test(head.textContent||head.id))||[])[1]
 if(form)signHead(head,form)
}
// Lichtkegel, der dem Zeiger über die Karten folgt.
addEventListener('pointermove',e=>{
 if(!isClassic()||e.pointerType!=='mouse'||still||calm.matches)return
 const card=e.target.closest?.('.tile,.metric,.jump,.panel,.cards button')
 if(!card)return
 const box=card.getBoundingClientRect()
 card.style.setProperty('--mx',e.clientX-box.left+'px');card.style.setProperty('--my',e.clientY-box.top+'px')
},{passive:true})
bindBoards();bindProfile();bindAlerts();bindCourse();bindTasks();bindSettings()
// Weil die Symbole der Überschriften an den deutschen Wörtern hängen, kommt die Übersetzung danach.
translatePage()
markFeatures();applyLook();bindSide();tellTheme()
lightDevice.addEventListener?.('change',()=>tellTheme())
// Was bisher nur in diesem Browser gewählt war, gehört ab jetzt zum Konto.
// Design samt Icon und Bewegung einzeln: Wer nur die Animationen abgeschaltet hatte, behält das. Was das Konto schon kennt, bleibt.
const movedLook=({bewegung,...design},own)=>({...(design.thema&&!own.thema?design:{}),...(bewegung&&!own.bewegung?{bewegung}:{})})
const moved=movedLook(oldLook,parsed(given))
if(OWNER&&Object.keys(moved).length)setLook(moved)
init()
