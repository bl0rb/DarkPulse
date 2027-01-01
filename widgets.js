'use strict'
// Dashboards und Widgets. Das Register steht in widgets.json, hier hat jede Art ihre Darstellung in VIEWS.
// Eine Darstellung bekommt {o: Einstellungen, d: Übersicht, tiny: wenig Platz, after: Funktion nach dem Einfügen} und liefert Elemente oder ein Versprechen darauf.
let WIDGETS={},GROUPS=[]
const B={ready:null,rows:[],templates:[],start:null,wechsel:[],takt:60,wahl:{},id:null,edit:false,undo:[],grid:'',max:'',wall:false,seen:null}
const boardNow=()=>B.rows.find(r=>r.id===B.id)||B.rows[0]
const widgetOf=id=>boardNow().data.widgets.find(w=>w.id===id)
const widgetName=w=>w.titel?raw(w.titel):T(WIDGETS[w.art].name)
const plainName=w=>w.titel||T(WIDGETS[w.art].name)
const copyOf=value=>JSON.parse(JSON.stringify(value))

// --- Gemeinsame Daten -----------------------------------------------------
// Gleiche Abfragen laufen je Datenstand nur einmal, egal wie viele Widgets sie brauchen.
let pool=new Map()
function shared(path,params={}){
 const key=path+'?'+new URLSearchParams(Object.entries(params).filter(([,v])=>v!==''&&v!=null))
 if(!pool.has(key)){const own=pool,run=get(key.replace(/\?$/,''));own.set(key,run);run.catch(()=>own.delete(key))}
 return pool.get(key)
}
const newsOf=o=>shared('/data',{filter:'news',days:o.tage||'30',topic:o.thema,sector:o.branche,country:o.land,q:o.suche})
const casesOf=o=>shared('/ransomware',{days:o.tage||'30',sector:o.branche,country:o.land,status:o.beleg})
const cvesOf=(o,filter,sort)=>shared('/data',{filter,days:o.tage,sort,watch:o.eigene?'all':'',q:o.suche})

// --- Darstellung ----------------------------------------------------------
const none=text=>h('p',{cls:'empty',text})
const note=text=>h('p',{cls:'caption',text})
const big=(n,label,tone)=>h('div',{cls:'bigFigure '+(tone||'')},h('strong',{text:typeof n==='number'?num(n):n}),h('span',{text:label}))
const lines=(items,cls='')=>h('ul',{cls:'widgetList '+cls},items.map(i=>h('li',null,i)))
const entry=(title,open,small,...tags)=>[h('button',{type:'button',cls:'linkish',onclick:open},title),h('small',null,small),tags.some(Boolean)?h('span',{cls:'tags'},tags):null]
const rowsBox=(cls,rows)=>h('div',{cls:'list'},h('div',{cls:cls},rows))
const barBox=(rows,options)=>{const box=h('div');bars(box,rows,options);return box}
const chart=(ctx,d,series,unit)=>{
 const box=h('div'),days=dayList(d.start,d.end)
 ctx.after(()=>columns(box,{days,series:series(days),unit,table:!ctx.tiny,pick:()=>{}}))
 return box
}
const cveLine=r=>entry(raw(r.title||r.name||r.description||r.id),()=>showCve(r.id),[r.id,' · CVSS '+cvss(r.score),' · EPSS '+percent(r.epss),' · '+date(r.added||r.pub)],r.added?tag(r.ransom?'Ransomware':'Ausgenutzt',r.ransom?'purple':'red'):null,WATCH[r.watch]?tag(...WATCH[r.watch]):null,relevanceTag(r.relevance),nameTags(r.relevance?.names))
const caseLine=i=>entry(raw(i.victim),()=>showIncident(i),[i.groups.join(', '),i.sector==='Unbekannt'?'':i.sector,i.country?flagged(i.country):'',date(i.day)].filter(Boolean).join(' · '),tag(...STATUS[i.status]),relevanceTag(i.relevance),nameTags(i.relevance?.names))
async function cveView(ctx,filter,index,label,sort){
 const d=await cvesOf(ctx.o,filter,sort),total=index<0?d.total:d.counts[index]
 if(ctx.tiny)return big(total,label,total?'betroffen':'gut')
 return [note(plural(total,'Treffer','Treffer')+' · letzte '+ctx.o.tage+' Tage'+(ctx.o.eigene?' · nur Watchlist':'')),d.rows.length?lines(d.rows.slice(0,ctx.o.anzahl).map(cveLine)):none('Keine Treffer in dieser Auswahl.')]
}
// Teile, die es auf der Seite nur einmal gibt, wandern aus dem Vorrat in ihr Widget und zurück.
const single=id=>()=>{const el=$(id);el.hidden=false;return el}
const VIEWS={
 lage:({d,tiny})=>tiny?big(d.threat.score==null?'?':d.threat.score,'Stufe '+d.threat.level):[gauge(d.threat,true),pageLink('briefing','Begründung ansehen','button')],
 eigenestufe:({d,tiny})=>tiny?big(d.mine.score==null?'?':d.mine.score,'Stufe '+d.mine.level):ownGauge(d.mine),
 stufenverlauf:({d,after})=>{const box=h('div');if(!d.mine.course.length)return none('Der Verlauf beginnt mit dem ersten Abruf in dieser Version.');after(()=>levelCourse(box,d.mine.course));return box},
 betroffenheit:({d})=>{const o=d.own;return [tag(['? ','● ','▲ ','■ '][o.step]+T(o.level),OWN_TONES[o.step]),h('ul',{cls:'points'},o.parts.map(p=>h('li',{text:p})))]},
 kennzahlen:single('jumps'),
 angriffe:single('attacks'),
 lieferkette:single('hotPanel'),
 neu:({d,o,tiny})=>{
  const c=o.eigene?d.watch_changes:d.changes
  if(tiny)return big(c.total,'neu in 24 Stunden')
  return [note(num(c.total)+' neu, '+num(c.changed)+' geändert in den letzten 24 Stunden.'),c.items.length?lines(c.items.slice(0,o.anzahl).map(i=>entry(raw(i.title),()=>openItem(i),[T(KIND[i.kind]),' · '+date(i.day)],i.state==='changed'?tag('Geändert'):tag('Neu','green'),nameTags(i.names),WATCH[i.watch]?tag(...WATCH[i.watch]):null))):none('Keine neuen oder geänderten Meldungen.')]
 },
 wichtig:({d,o})=>d.top.length?h('div',{cls:'list'},h('div',{cls:'topRows'},d.top.slice(0,o.anzahl).map(topRow)),h('button',{type:'button',cls:'linkish',onclick:showRules,text:'So wird bewertet'})):none('In den letzten 30 Tagen gibt es keine Meldung mit hoher Wichtigkeit.'),
 ticker:({d,after})=>{const view=h('div',{cls:'tickerView'});after(()=>ticker(view,d.ticker));return h('div',{cls:'ticker'},view)},
 meldungen:async({o})=>{const d=await newsOf(o);return d.rows.length?[note(plural(d.total,'Bericht','Berichte')),lines(d.rows.slice(0,o.anzahl).map(r=>entry(raw(r.title),()=>showArticle(r),[raw(r.source),' · '+date(r.day)],tag(r.topic,'plain'),relevanceTag(r.relevance),nameTags(r.relevance?.names))))]:none('Keine Berichte in dieser Auswahl.')},
 laender:async({o})=>{const d=await newsOf(o);return [barBox(Object.entries(d.locations).sort((a,b)=>b[1]-a[1]).slice(0,o.anzahl).map(([c,n])=>[flagged(c),n])),note('In Überschriften genannt, kein Nachweis des Angriffsorts.')]},
 branchen:async({o})=>{const d=await newsOf(o);return barBox(Object.entries(d.sectors).filter(([,n])=>n).slice(0,o.anzahl))},
 verlauf:async ctx=>{const d=await newsOf(ctx.o);return chart(ctx,d,days=>[{name:'Berichte',color:'var(--s1)',values:days.map(x=>d.daily[x]||0)}],'Berichte')},
 pannen:({d,o})=>d.breaches.length?lines(d.breaches.slice(0,o.anzahl).map(b=>[link(raw(b.title),b.url),h('small',{text:plural(b.accounts,'Konto','Konten')+' · aufgenommen '+date(b.added)}),b.names?.length?h('span',{cls:'tags'},nameTags(b.names)):null])):none('Keine Datenpannen im Zeitraum.'),
 cves:ctx=>cveView(ctx,'all',0,'neue CVEs'),
 kritisch:ctx=>cveView(ctx,'critical',2,'kritische CVEs'),
 kev:ctx=>cveView(ctx,'kev',1,'aktiv ausgenutzt'),
 epss:ctx=>cveView(ctx,'all',-1,'CVEs','epss'),
 zeroday:({d,o})=>d.zero_days.length?lines(d.zero_days.slice(0,o.anzahl).map(z=>entry(raw(z.title),()=>showCve(z.id),[z.id,' · '+date(z.pub)],z.patch?tag('Update','green'):tag('Kein Update dokumentiert','orange')))):none('Im Zeitraum sind keine Fälle dokumentiert.'),
 hersteller:({d,o})=>barBox(d.vendors.slice(0,o.anzahl).map(v=>[v.vendor,v.count,v.kev?num(v.kev)+' ausgenutzt':'']),{pick:v=>openList('critical',{},v)}),
 updates:({d,o})=>{const list=d.briefing?.updates||[];return list.length?h('div',{cls:'tiles'},list.slice(0,o.anzahl).map(u=>tile({key:'heute '+u.id,sign:'updates',title:cveButton(u.id,u.title),tags:u.hosts?tag('Auf '+plural(u.hosts,'eigenem System','eigenen Systemen'),'red'):null,foot:[h('b',{text:u.advice}),link('Quelle',u.url)]},note(u.id+' · '+u.why)))):none('Heute gibt es nichts Dringendes.')},
 vorfaelle:async({o,tiny})=>{const d=await casesOf(o);return tiny?big(d.total,'Vorfälle'):d.rows.length?[note(plural(d.total,'Vorfall','Vorfälle')),lines(d.rows.slice(0,o.anzahl).map(caseLine))]:none('Keine Vorfälle in dieser Auswahl.')},
 gruppen:async({o})=>{const d=await casesOf(o);return barBox(d.groups.slice(0,o.anzahl),{pick:groupPick()})},
 opferbranchen:async({o})=>{const d=await casesOf(o);return barBox(d.sectors.slice(0,o.anzahl))},
 opferlaender:async({o})=>{const d=await casesOf(o);return [barBox(Object.entries(d.locations).sort((a,b)=>b[1]-a[1]).slice(0,o.anzahl).map(([c,n])=>[flagged(c),n])),note(num(d.total-d.located)+' Vorfälle ohne bekanntes Land')]},
 ransomverlauf:async ctx=>{const d=await casesOf(ctx.o);return chart(ctx,d,days=>[{name:'mit Bericht oder Bestätigung',short:'belegt',color:'var(--s1)',values:days.map(x=>d.daily_reported[x]||0)},{name:'unbestätigt',color:'var(--axis)',values:days.map(x=>(d.daily[x]||0)-(d.daily_reported[x]||0))}],'Vorfälle')},
 belege:async({o,tiny})=>{const d=await casesOf(o),n=k=>d.statuses[k]||0;return tiny?big(d.total-n('behauptet'),'belegte Vorfälle'):[big(d.total,d.total===1?'Vorfall':'Vorfälle'),shares([['bestätigt',n('bestaetigt'),'var(--critical)'],['berichtet',n('berichtet'),'var(--info)'],['nur behauptet',n('behauptet'),'var(--serious)']])]},
 watchlist:({d,o})=>d.watch.length?lines([...d.watch].sort((a,b)=>b.confirmed-a.confirmed||b.possible-a.possible).slice(0,o.anzahl).map(w=>[h('b',null,raw([w.vendor,w.product,w.version].filter(Boolean).join(' '))),h('small',{text:num(w.confirmed)+' bestätigt, '+num(w.possible)+' möglich'}),unchecked(w)?h('span',{cls:'tags'},tag('Version fehlt','orange')):null])):[none('Deine Watchlist ist leer.'),pageLink('watchlist','Produkte eintragen','button')],
 produkte:({d})=>h('div',{cls:'metrics'},metricCards(d)),
 tenable:({d})=>!d.tenable.active?none('Tenable ist nicht verbunden.'):!d.scan.ok?none(d.scan.error?'Abgleich mit Tenable gescheitert: '+d.scan.error:'Der erste Abgleich mit Tenable läuft noch.'):[h('div',{cls:'figures'},scanCounts(d.scan).map(([name,n])=>h('div',null,h('strong',{text:num(n)}),h('span',{text:name})))),scanGap(d.scan)?h('p',{cls:'errorText',text:scanGap(d.scan)}):null,note('Stand '+stamp(d.scan.ok))],
 systeme:({d,o})=>!d.tenable.active?none('Tenable ist nicht verbunden.'):d.scan.top.length?lines(d.scan.top.slice(0,o.anzahl).map(s=>entry(raw(s.name||s.ip),()=>showSystem(s.id),raw(s.worst.cve+' · '+s.worst.title),tag(...URGENCY[s.level])))):none(scanGap(d.scan)||'Keine Systeme mit ausgenutzten oder aktuellen schweren Schwachstellen gemeldet.'),
 eigene:async({o})=>{const d=await shared('/eigene',{kurz:1});return d.total?ownSummary(d,o.anzahl):[none('Noch keine eigenen Lieferanten hinterlegt.'),pageLink('lieferketten','Liste öffnen','button')]},
 gefaehrdet:async({o})=>{const d=await shared('/supply',{part:'firms',country:C.country,sector:C.sector}),list=d.alerts.filter(a=>a.part==='firms').sort((a,b)=>weight(b)-weight(a));return list.length?lines(list.slice(0,o.anzahl).map(a=>entry(raw(a.name),()=>toChain('firms',a.key,a.name),plural(a.current,'laufender Auftraggeber','laufende Auftraggeber')+' · '+date(a.alerts[0].day),warned(a.warned)))):none('Kein Lieferant wurde in den letzten 30 Tagen als Opfer genannt.')},
 ki:({d,o})=>{const t=d.ai.texts[o.teil];return !d.ai.active?none('Die KI ist ausgeschaltet. Alle anderen Widgets arbeiten ohne sie.'):t?[tag('KI-generiert','purple'),t.text.split('\n').map(p=>h('p',null,raw(p))),note('Zeitraum: '+AI_SCOPE[o.teil]+' · erzeugt '+stamp(t.created)+' · kann Fehler enthalten'),state?.me.admin?h('p',{cls:'caption'},promptLink(o.teil)):null]:none(d.ai.running?'Der Text wird gerade erzeugt …':'Noch kein Text vorhanden.')},
 leitung:({d})=>{const b=d.briefing;return b?[h('p',{cls:'leadText'},h('b',{text:'Stufe '+b.threat.level+'. '}),b.threat.reason),ownPart(b.own),h('ul',{cls:'points'},b.points.slice(0,4).map(p=>h('li',null,p.text,p.url?[' ',link(p.source,p.url)]:null))),isFeatureEnabled('reports.pdf')?h('a',{cls:'button',href:'/briefing.pdf?kind=leitung'+(EN?'&lang=en':''),text:'PDF für die Leitung'}):null]:none('Das Briefing entsteht mit der ersten Aktualisierung.')},
 quellen:({d,tiny})=>{const bad=d.fetches.filter(f=>f.error||!f.ok);return tiny?big(d.fetches.length-bad.length,'von '+num(d.fetches.length)+' Quellen aktuell',bad.length?'offen':'gut'):[big(d.fetches.length-bad.length,'von '+num(d.fetches.length)+' Quellen aktuell',bad.length?'offen':'gut'),bad.length?lines(bad.map(f=>[h('b',{text:nameOf(f.source)}),h('small',{text:f.error||'Noch nicht abgerufen'})])):null,pageLink('einstellungen/datenquellen','Alle Quellen')]},
 // Uhrzeit und Tag in örtlicher Zeit. Schwedisch schreibt den Tag wie die Daten, etwa 2026-12-30.
 stand:({d})=>{const ok=d.fetches.map(f=>f.ok).filter(Boolean).sort().at(-1);return big(ok?new Date(ok).toLocaleTimeString(LOCALE,{hour:'2-digit',minute:'2-digit'}):'–',ok?'letzter Abruf am '+date(new Date(ok).toLocaleDateString('sv')):'Noch kein erfolgreicher Abruf')},
 notiz:({o})=>o.text?o.text.split('\n').map(p=>h('p',null,raw(p))):none('Noch leer. Der Text lässt sich in den Einstellungen des Widgets eintragen.'),
 links:({o})=>o.links.length?h('div',{cls:'shortcuts'},o.links.filter(l=>l.url[0]!=='#'||pageEnabled(l.url.slice(1))).map(l=>l.url[0]==='#'?h('a',{cls:'button',href:l.url},raw(l.name)):h('a',{cls:'button',href:l.url,target:'_blank',rel:'noopener noreferrer'},raw(l.name),' ↗'))):none('Noch leer. Verweise lassen sich in den Einstellungen des Widgets eintragen.')
}

// --- Aufbau der Seite -----------------------------------------------------
const boxes=new Map() // Kennung -> {el, body, turn}
function openBoards(){
 // Ein gescheiterter Versuch bleibt nicht hängen, der nächste Seitenaufbau versucht es neu.
 return B.ready??=Promise.all([get('/widgets.json'),get('/tafeln')]).then(([register,d])=>{WIDGETS=register.widgets;GROUPS=register.gruppen;takeBoards(d)}).catch(e=>{B.ready=null;throw e})
}
function takeBoards(d){
 Object.assign(B,{templates:d.templates,start:d.start,wechsel:d.wechsel,takt:d.takt,wahl:d.wahl,names:d.namen})
 B.rows=d.rows;if(!d.rows.length)takeTemplate()
 if(!B.rows.some(r=>r.id===B.id))B.id=(B.rows.find(r=>r.id===d.start)||B.rows[0]).id
}
// Ohne eigenes Dashboard gilt die Vorlage des Arbeitsprofils. Gespeichert wird sie erst mit der ersten Änderung.
function takeTemplate(){
 const base=B.templates.find(t=>t.key===REG.profile[SET.profil]?.vorlage)||B.templates[0]
 B.vorlage=base.key;B.rows=[{id:null,name:T(base.name),data:copyOf(base.data)}]
}
async function boardPage(d){
 try{await openBoards()}catch(e){return fail(e)}
 // Das Arbeitsprofil hat gewechselt, und noch ist nichts Eigenes daran geändert.
 if(B.rows[0].id===null&&!B.rows[0].offen&&!storing&&B.vorlage!==(REG.profile[SET.profil]?.vorlage||B.templates[0].key)){takeTemplate();B.undo=[];clearBoxes()}
 if(B.seen!==d){B.seen=d;pool=new Map()}
 if(page!=='uebersicht')return
 // Nur laden, was auf diesem Dashboard auch steht.
 const arts=new Set(visible(boardNow().data.widgets).map(w=>w.art))
 if(arts.has('angriffe'))loadAttacks()
 if(arts.has('kennzahlen'))jumps(d)
 if(arts.has('lieferkette')||arts.has('kennzahlen'))hotSuppliers()
 drawBoard()
}
// Widgets ausgeschalteter oder nicht eingerichteter Funktionen belegen keinen Platz und fragen nichts ab. Gespeichert bleiben sie samt Platz und Einstellungen.
const widgetWorks=art=>(WIDGETS[art].braucht||[]).every(isFeatureEnabled)
const visible=widgets=>widgets.filter(w=>widgetWorks(w.art))
function drawBoard(){
 // Ein Neuaufbau nähme dem gezogenen Widget den Zeiger weg. Er folgt nach dem Loslassen.
 if(B.dragging)return
 const row=boardNow(),board=$('board'),widgets=visible(row.data.widgets)
 B.grid=gridFor(board.clientWidth/parseFloat(getComputedStyle(document.documentElement).fontSize))
 board.style.setProperty('--columns',GRIDS[B.grid])
 if(row.data.gesperrt)B.edit=false
 if(B.max&&!row.data.widgets.some(w=>w.id===B.max))unmax()
 board.classList.toggle('edit',B.edit)
 const held=document.activeElement,heldBox=held?.closest?.('.widget')?.dataset.widget,heldKey=held?.dataset?.key
 drawBar(row)
 // Was nur einmal vorhanden ist, zuerst in Sicherheit bringen.
 for(const [id,box] of boxes)if(!widgets.some(w=>w.id===id&&w.art===box.art)){rescue(box);box.el.remove();boxes.delete(id)}
 const asleep=row.data.widgets.length-widgets.length
 $('boardEmpty').hidden=widgets.length>0;$('boardEmpty').words=asleep&&!widgets.length?'Alle Widgets dieses Dashboards gehören zu ausgeschalteten Funktionen.':'Dieses Dashboard ist leer. Unter „Bearbeiten“ lassen sich Widgets hinzufügen.'
 const spots=shownSpots(widgets,B.grid)
 if(asleep&&!B.edit)fillGaps(spots,GRIDS[B.grid])
 // Die Reihenfolge im Dokument folgt der Anordnung, damit Tastatur und Vorleseprogramm sie so lesen.
 for(const s of [...spots].sort((a,b)=>a.y-b.y||a.x-b.x)){
  const w=widgets.find(w=>w.id===s.id)
  if(!boxes.has(w.id))boxes.set(w.id,frame(w))
  const box=boxes.get(w.id)
  if(board.children[[...spots].filter(o=>o.y<s.y||o.y===s.y&&o.x<s.x).length]!==box.el)board.insertBefore(box.el,board.children[[...spots].filter(o=>o.y<s.y||o.y===s.y&&o.x<s.x).length]||null)
  placeOn(box.el,s);head(box,w);drawWidget(box,w,s)
 }
 // Beim Umstellen im Dokument verliert der Knopf den Fokus.
 if(heldBox&&heldKey&&document.activeElement===document.body)boxes.get(heldBox)?.title.querySelector('[data-key="'+heldKey+'"]')?.focus({preventScroll:true})
}
function unmax(){B.max='';document.body.classList.remove('hasMax')}
// Wer die Übersicht verlässt, darf keine abgedunkelte Seite und kein Vollbild ohne Knöpfe zurückbehalten.
function leaveBoards(){if(B.max)unmax();if(B.wall)wall(false)}
const SINGLES={kennzahlen:'jumps',angriffe:'attacks',lieferkette:'hotPanel'}
const rescue=box=>{const id=SINGLES[box.art];if(id&&box.el.contains($(id)))$('boardStore').append($(id))}
function frame(w){
 const body=h('div',{cls:'widgetBody'}),title=h('div',{cls:'widgetHead'}),el=h('article',{cls:'panel widget',data:{widget:w.id,art:w.art}},title,body)
 return {el,body,title,art:w.art,turn:0}
}
function head(box,w){
 const name=plainName(w),wide=B.max===w.id
 box.el.setAttribute('aria-label',name);box.el.classList.toggle('closed',w.zu&&!wide);box.el.classList.toggle('max',wide)
 fill(box.title,
  B.edit?h('button',{type:'button',cls:'grip',data:{key:'griff'},'aria-label':name+': verschieben. Pfeiltasten verschieben, mit Umschalttaste ändern sie die Größe',onpointerdown:e=>grab(e,w,'x'),onkeydown:e=>nudge(e,w)},shape(WIDGETS[w.art].symbol)):shape(WIDGETS[w.art].symbol),
  h('h2',null,widgetName(w)),
  h('span',{cls:'widgetTools'},
   h('button',{type:'button',data:{key:'gross'},'aria-label':(wide?'Verkleinern: ':'Maximieren: ')+name,title:wide?'Verkleinern':'Maximieren',onclick:()=>maximize(wide?'':w.id),text:wide?'✕':'⤢'}),
   B.wall?null:h('button',{type:'button',data:{key:'menue'},'aria-haspopup':'menu','aria-label':'Menü: '+name,title:'Menü',onclick:e=>menu(e.currentTarget,widgetMenu(w)),text:'⋯'})))
 const corner=box.el.querySelector(':scope>.corner')
 if(B.edit&&!w.zu&&!corner)box.el.append(h('span',{cls:'corner','aria-hidden':'true',onpointerdown:e=>grab(e,widgetOf(w.id),'w')}))
 else if((!B.edit||w.zu)&&corner)corner.remove()
}
// Jedes Widget steht für sich: Ein Fehler bleibt in seinem Rahmen, und eine späte Antwort ersetzt keine neuere.
async function drawWidget(box,w,spot){
 if(w.zu&&B.max!==w.id)return
 const token=++box.turn,later=[],tiny=B.max!==w.id&&(spot.h<=2||B.grid==='gross'&&spot.w<=2)
 try{
  const made=VIEWS[w.art]({o:w.optionen,d:state,tiny,after:f=>later.push(f)})
  if(made instanceof Promise&&!box.body.childElementCount)fill(box.body,h('p',{cls:'empty',role:'status',text:'Wird geladen …'}))
  const content=await made
  if(token!==box.turn||!box.el.isConnected)return
  if(content===box.body.firstElementChild&&box.body.childElementCount===1){if(w.art==='angriffe')drawAttacks();return}
  fill(box.body,content);later.forEach(f=>f())
  if(w.art==='angriffe')drawAttacks()
 }catch(e){
  if(token!==box.turn)return
  fill(box.body,h('div',{role:'alert'},h('p',{cls:'errorText',text:'Dieses Widget konnte nicht geladen werden. '+(e instanceof TypeError?'':e.message)}),h('button',{type:'button',onclick:()=>drawWidget(box,w,spot),text:'Erneut versuchen'})))
  if(e instanceof TypeError)console.error(w.art,e)
 }
}
function maximize(id){
 const before=B.max
 B.max=id;document.body.classList.toggle('hasMax',!!id);drawBoard()
 boxes.get(id||before)?.title.querySelector('[data-key=gross]')?.focus({preventScroll:true})
}

// --- Ändern ---------------------------------------------------------------
const say=text=>{$('boardSay').words=text}
function grab(e,w,mode){
 const row=boardNow(),board=$('board')
 const begun=dragWidget(e,{board,widgets:visible(row.data.widgets),grid:B.grid,id:w.id,mode,show:spots=>spots.forEach(s=>placeOn(boxes.get(s.id).el,s)),
  done:spots=>(B.dragging=false,spots)?alter(data=>keepSpots(data.widgets,B.grid,spots)):drawBoard()})
 if(begun)B.dragging=true
}
function nudge(e,w){
 const [x,y]={ArrowLeft:[-1,0],ArrowRight:[1,0],ArrowUp:[0,-1],ArrowDown:[0,1]}[e.key]||[]
 if(x===undefined)return
 e.preventDefault()
 const spots=shifted(visible(boardNow().data.widgets),B.grid,w.id,e.shiftKey?{w:x,h:y}:{x,y,keys:true})
 if(!spots)return say('Weiter geht es nicht.')
 alter(data=>keepSpots(data.widgets,B.grid,spots))
 const s=spots.find(s=>s.id===w.id)
 say('Spalte '+(s.x+1)+', Zeile '+(s.y+1)+', Breite '+s.w+', Höhe '+s.h)
}
// Jede Änderung geht hier durch: erst merken, dann ändern, zeichnen und speichern.
function alter(change){
 const row=boardNow()
 B.undo.push(JSON.stringify(row.data));if(B.undo.length>50)B.undo.shift()
 change(row.data);drawBoard();store()
}
function undo(){
 const row=boardNow(),before=B.undo.pop()
 if(!before)return
 row.data=JSON.parse(before);drawBoard();store();say('Letzte Änderung zurückgenommen.')
}
let storing=null,again=false,waiting=0
function store(){
 boardNow().offen=true;$('boardSaved').words='Wird gespeichert …';clearTimeout(waiting);waiting=setTimeout(save,500)
}
// Es läuft immer nur ein Speichern. Was inzwischen dazukam, folgt direkt danach.
async function save(){
 clearTimeout(waiting);waiting=0
 if(storing){again=true;return storing}
 const row=boardNow()
 storing=(async()=>{
  row.offen=false
  try{
   const d=await post('/tafeln/speichern',{...(row.id!=null&&{id:row.id,changed:row.changed}),name:row.name,data:row.data})
   if(row.id===null&&B.id===null)B.id=d.id
   Object.assign(row,{id:d.id,changed:d.changed});$('boardSaved').words='Gespeichert'
  }catch(e){
   $('boardSaved').words='Nicht gespeichert. '+e.message
   if(/anderen Fenster/.test(e.message)){
    again=false;B.undo=[]
    try{return await reloadBoards()}catch(x){$('boardSaved').words='Nicht gespeichert. '+x.message}
   }
   row.offen=true
   if(e.status===400)return // Was der Server ablehnt, wird durch Wiederholen nicht richtig. Erst die nächste Änderung geht wieder hin.
   again=false;clearTimeout(waiting);waiting=setTimeout(save,8000) // Der Server kommt meist gleich wieder.
  }
 })()
 try{await storing}finally{storing=null}
 if(again){again=false;return save()}
}
async function reloadBoards(id){takeBoards(await get('/tafeln'));if(id!==undefined)B.id=id;clearBoxes();drawBoard()}
function clearBoxes(){for(const box of boxes.values()){rescue(box);box.el.remove()}boxes.clear();B.max='';document.body.classList.remove('hasMax')}
// Vor dem Wechsel muss alles gesichert sein. Sonst bleibt das Dashboard stehen, und die Meldung sagt warum.
async function settled(){
 if(waiting||storing||boardNow().offen)await save()
 if(boardNow().offen)throw Error('Die letzte Änderung ist noch nicht gespeichert. Bitte gleich noch einmal versuchen')
}
// Die gemerkten Schritte gehören zum bisherigen Dashboard. Blieben sie, überschriebe „Rückgängig“ das neue.
function useBoard(id){B.id=id;B.undo=[];$('boardSaved').words='';clearBoxes()}
async function openBoard(id){
 await settled()
 useBoard(id);drawBoard()
}
function setEdit(on){B.edit=on;if(!boardNow().offen)$('boardSaved').words='';drawBoard();$('boardBar').querySelector('[data-key=bearbeiten]')?.focus({preventScroll:true})}
async function act(work){try{await work()}catch(e){$('boardSaved').words=e.message}}

function addWidget(art){
 let id
 alter(data=>{
  const numbers=data.widgets.map(w=>+w.id.slice(1)),[w,h]=WIDGETS[art].vorgabe
  id='w'+(Math.max(0,...numbers)+1)
  data.widgets.push({id,art,titel:'',zu:false,optionen:copyOf(WIDGETS[art].felder),platz:Object.fromEntries(Object.entries(GRIDS).map(([g,n])=>[g,{x:0,y:freeRow(data.widgets,g),w:Math.min(w,n),h}]))})
 })
 boxes.get(id)?.el.scrollIntoView({block:'center'});boxes.get(id)?.title.querySelector('button')?.focus({preventScroll:true})
}
function widgetMenu(w){
 const locked=boardNow().data.gesperrt,once=WIDGETS[w.art].einmalig,change=f=>()=>alter(data=>f(data,data.widgets.find(x=>x.id===w.id)))
 return [[w.zu?'Aufklappen':'Minimieren',change((_,x)=>{x.zu=!x.zu}),locked],['Einstellungen',()=>settings(w),locked],
  ['Duplizieren',change((data,x)=>{const c=copyOf(x);c.id='w'+(Math.max(...data.widgets.map(o=>+o.id.slice(1)))+1);for(const g in GRIDS)c.platz[g].y=x.platz[g].y+x.platz[g].h;data.widgets.push(c);for(const g in GRIDS)arrange(data.widgets.map(o=>o.platz[g]))}),locked||once],
  ['Entfernen',()=>{alter(data=>{data.widgets=data.widgets.filter(x=>x.id!==w.id)});say('Widget entfernt. Mit „Rückgängig“ kommt es zurück.');if(!B.edit)setEdit(true)},locked]]
}
// Ein Menü für alles: öffnet neben seinem Knopf, Pfeiltasten wechseln den Eintrag.
// Ein Druck außerhalb schließt ein Menü schon vor dem Klick. Ohne diese Notiz ginge es beim zweiten Klick auf seinen Knopf sofort wieder auf.
let menuWas=null
for(const kind of ['pointerdown','keydown'])addEventListener(kind,()=>{menuWas=document.querySelector('.popmenu:popover-open')?.by||null},true)
function menuShut(box,button){
 const was=menuWas===button;menuWas=null;box.by=button
 if(was&&box.matches(':popover-open'))box.hidePopover()
 return was
}
function menu(button,items){
 const box=$('boardMenu'),host=$('detail').open?$('detail'):document.body
 if(menuShut(box,button))return
 if(box.parentNode!==host)host.append(box) // Sonst läge das Menü hinter einem offenen Fenster.
 fill(box,items.map(([text,run,off])=>h('button',{type:'button',role:'menuitem',disabled:!!off,onclick:()=>{box.hidePopover();button.isConnected&&button.focus({preventScroll:true});run()},text})))
 box.onkeydown=e=>{
  const all=[...box.querySelectorAll('button:not(:disabled)')],at=all.indexOf(document.activeElement),to={ArrowDown:at+1,ArrowUp:at-1,Home:0,End:-1}[e.key]
  if(to===undefined)return
  e.preventDefault();all.at(to%all.length)?.focus()
 }
 box.showPopover()
 const r=button.getBoundingClientRect()
 box.style.left=Math.max(8,Math.min(innerWidth-box.offsetWidth-8,r.right-box.offsetWidth))+'px'
 box.style.top=Math.max(8,r.bottom+box.offsetHeight+8>innerHeight?r.top-box.offsetHeight-4:r.bottom+4)+'px'
 box.querySelector('button:not(:disabled)')?.focus()
}

// --- Leiste ---------------------------------------------------------------
function drawBar(row){
 const locked=row.data.gesperrt
 // Die Überschrift nennt das gezeigte Dashboard.
 $('pageTitle').textContent=row.name
 const asleep=row.data.widgets.filter(w=>!widgetWorks(w.art)).length
 fill('boardBar',h('select',{'aria-label':'Dashboard wählen',data:{key:'wahl'},onchange:e=>act(()=>openBoard(+e.target.value||null).catch(x=>{drawBar(boardNow());throw x}))},B.rows.map(r=>{const o=new Option((r.id===B.start?'★ ':'')+r.name,r.id??'');o.selected=r===row;return o})),
  h('button',{type:'button',data:{key:'bearbeiten'},'aria-pressed':String(B.edit),disabled:locked,title:locked?'Dieses Dashboard ist gesperrt':null,onclick:()=>setEdit(!B.edit),text:B.edit?'Fertig':'Bearbeiten'}),
  B.edit?[h('button',{type:'button',cls:'primary',data:{key:'katalog'},onclick:catalog,text:'+ Widget'}),h('button',{type:'button',data:{key:'zurueck'},disabled:!B.undo.length,onclick:undo,text:'↶ Rückgängig'}),asleep?h('small',null,T(plural(asleep,'Widget ist ausgeblendet','Widgets sind ausgeblendet'))+' ',h('a',{href:'#einstellungen/module',text:'Funktionen einschalten'})):null]:null,
  h('button',{type:'button',data:{key:'neu'},onclick:gallery,text:'Vorlagen'}),
  h('button',{type:'button',data:{key:'wand'},onclick:()=>wall(true),text:'Dashboard im Vollbild'}),
  h('button',{type:'button',data:{key:'mehr'},'aria-haspopup':'menu','aria-label':'Dashboard verwalten',title:'Dashboard verwalten',onclick:e=>menu(e.currentTarget,boardMenu(boardNow())),text:'⋯'}))
}
function boardMenu(row){
 const saved=row.id!=null,locked=row.data.gesperrt
 return [['Umbenennen',()=>ask('Dashboard umbenennen',row.name,'Speichern',async name=>{row.name=name;row.offen=true;await save();drawBoard()})],['Kopieren',()=>act(()=>createBoard((row.name+(EN?' (copy)':' (Kopie)')).slice(0,60),row.data))],
  ['Als Standard festlegen',()=>act(async()=>{await choose3({start:row.id});say('Standarddashboard festgelegt.')}),!saved||row.id===B.start],[locked?'Sperre aufheben':'Sperren',()=>{B.edit=false;alter(data=>{data.gesperrt=!data.gesperrt});B.undo=[]}],
  ['Standardlayout wiederherstellen',()=>sure('Standardlayout wiederherstellen?','Alle Widgets dieses Dashboards werden durch die Standardvorlage ersetzt. Mit „Rückgängig“ lässt sich das zurücknehmen.','Wiederherstellen',()=>{clearBoxes();alter(data=>Object.assign(data,copyOf(B.templates[0].data)));B.edit=true;drawBoard()}),locked],
  ['Exportieren',()=>exportBoard(row)],['Importieren',importBoard],['Automatischer Wechsel',rotation,!B.rows.some(r=>r.id!=null)],
  ['Löschen',()=>sure('Dashboard löschen?','„'+row.name+'“ wird endgültig gelöscht.','Löschen',()=>act(async()=>{await post('/tafeln/loeschen',{id:row.id});B.undo=[];B.edit=false;await reloadBoards()})),!saved||locked]]
}
const choose3=async change=>{await post('/tafeln/wahl',{start:B.start,wechsel:B.wechsel,takt:B.takt,...change});Object.assign(B,change);drawBoard()}
async function createBoard(name,data){
 // Die Standardvorlage ist bis zur ersten Änderung nicht gespeichert. Ohne diesen Schritt verschwände sie mit dem ersten eigenen Dashboard.
 if(boardNow().id===null)boardNow().offen=true
 await settled()
 const d=await post('/tafeln/speichern',{name,data});B.undo=[];await reloadBoards(d.id);$('boardSaved').words='Dashboard angelegt'
}
function exportBoard(row){
 const url=URL.createObjectURL(new Blob([JSON.stringify({lagebild:'dashboard',name:row.name,data:row.data},null,1)],{type:'application/json'}))
 const a=h('a',{href:url,download:'dashboard-'+(row.name.normalize('NFKD').replace(/[^\w-]+/g,'-').replace(/^-+|-+$/g,'').toLowerCase()||'export')+'.json'})
 a.click();setTimeout(()=>URL.revokeObjectURL(url),10000)
}
function importBoard(){
 const input=h('input',{type:'file',accept:'.json,application/json'})
 input.onchange=()=>act(async()=>{
  const file=input.files[0]
  if(!file)return
  if(file.size>400000)throw Error('Die Datei ist zu groß für ein Dashboard')
  let d
  try{d=JSON.parse(await file.text())}catch{throw Error('Die Datei ist keine lesbare JSON-Datei')}
  if(d?.lagebild!=='dashboard')throw Error('Die Datei enthält kein Dashboard von Lagebild')
  await createBoard(d.name,d.data)
 })
 input.click()
}

// --- Dialoge --------------------------------------------------------------
const closeDialog=()=>$('detail').close()
function sure(title,text,word,run){dialog(title,h('p',null,raw(T(text))),h('div',{cls:'flex'},h('button',{type:'button',cls:'primary',onclick:()=>{closeDialog();run()},text:word}),h('button',{type:'button',onclick:closeDialog,text:'Abbrechen'})))}
function ask(title,value,word,run){
 const input=h('input',{maxlength:60,required:true,value,'aria-label':'Name'})
 formDialog(title,h('form',{cls:'aiForm',onsubmit:e=>{e.preventDefault();const name=input.value.trim();if(!name)return;closeDialog();act(()=>run(name))}},h('label',null,'Name',input),h('div',null,h('button',{type:'submit',cls:'primary',text:word}))))
 input.focus();input.select()
}
// Skizze für den Katalog: zeigt, wie ein Widget seinen Inhalt darstellt, ohne echte Daten. low = blass, hot = Akzentfarbe, line = nur Linie
const SKETCHES=(()=>{
 const bar=(x,y,w,h,cls,rx=Math.min(h/2,3))=>svg('rect',{cls,x,y,width:w,height:h,rx}),dot=(cx,cy,r,cls)=>svg('circle',{cls,cx,cy,r}),path=(d,cls)=>svg('path',{cls,d})
 const words=(x,y,...widths)=>widths.map((w,i)=>bar(x,y+i*11,w,4,i?'low':''))
 return {
  liste:()=>[104,132,88].map((w,i)=>[dot(17,17+i*19,3,'hot'),bar(28,15+i*19,w,4),bar(196,14+i*19,28,6,'low')]),
  balken:()=>[1,.68,.45,.26].map((part,i)=>[bar(16,14+i*13,44,4),bar(72,14+i*13,152,4,'low'),bar(72,14+i*13,152*part,4,'hot')]),
  saeulen:()=>[14,22,18,30,24,12,20,34,28,40,26,32,44,36].map((n,i)=>bar(17+i*15,60-n,9,n,i===12?'hot':'low',2)),
  linie:()=>[path('M16 60H224','line low'),path('M16 46C44 44 56 34 84 36S128 48 152 34 196 22 224 26','line low'),path('M16 54C40 52 58 42 84 44S130 30 152 24 200 18 224 12','line hot'),dot(224,12,3,'hot')],
  tacho:()=>[path('M34 56A28 28 0 0 1 90 56','line thick low'),path('M34 56A28 28 0 0 1 72 30.200','line thick hot'),bar(52,50,20,6),words(118,24,76,96,60)],
  karte:()=>[svg('svg',{x:12,y:4,width:216,height:64,viewBox:'0 0 1080 440'},Object.values(world).map(c=>path(c[4],'low'))),[[74,28],[122,24],[130,30],[172,34]].map(([x,y],i)=>dot(x,y,i===1?4:2.5,'hot'))],
  karten:()=>[0,1,2].map(i=>[svg('rect',{cls:'line low',x:16+i*71,y:13,width:66,height:46,rx:5}),bar(24+i*71,22,18,7,i?'':'hot'),words(24+i*71,37,44,32)]),
  netz:()=>[path('M50 18C86 18 86 36 120 36M50 54C86 54 86 36 120 36M120 36C156 36 156 14 190 14M120 36H190M120 36C156 36 156 58 190 58','line low'),dot(50,18,5),dot(50,54,5),dot(120,36,8,'hot'),[14,36,58].map(y=>dot(190,y,5))],
  anteile:()=>[svg('text',{x:16,y:49,text:'42'}),bar(76,22,62,8,'hot'),bar(140,22,38,8),bar(180,22,44,8,'low'),[76,130,184].map((x,i)=>[dot(x+3,47,3,['hot','','low'][i]),bar(x+10,45,28,4,'low')])],
  zahl:()=>[svg('text',{x:16,y:49,text:'42'}),words(76,28,84,120)],
  uhr:()=>[svg('circle',{cls:'line low',cx:48,cy:36,r:21}),path('M48 23V36L57 42','line hot'),words(92,30,72,104)],
  text:()=>[bar(16,13,64,5,'hot'),[200,184,206,122].map((w,i)=>bar(16,26+i*10,w,4,'low'))],
  band:()=>[svg('rect',{cls:'line low',x:16,y:24,width:208,height:24,rx:5}),[28,100,172].map((x,i)=>[dot(x,36,3,'hot'),bar(x+8,34,i===2?34:44,4)])],
  knoepfe:()=>[0,1,2,3].map(i=>[svg('rect',{cls:'line low',x:16+i%2*107,y:14+(i>>1)*24,width:101,height:19,rx:5}),bar(28+i%2*107,21.5+(i>>1)*24,[52,40,34,58][i],4,i?'':'hot')])
 }
})()
const sketch=kind=>svg('svg',{cls:'sketch',viewBox:'0 0 240 72','aria-hidden':'true'},SKETCHES[kind]())
// Vorschau als kleiner Grundriss
const plan=(widgets,grid='gross')=>svg('svg',{cls:'plan',viewBox:'0 0 120 '+Math.max(40,...widgets.map(w=>(w.platz[grid].y+w.platz[grid].h)*3)),'aria-hidden':'true'},widgets.map(({platz:{[grid]:p}})=>svg('rect',{x:p.x*10+.6,y:p.y*3+.6,width:p.w*10-1.2,height:p.h*3-1.2,rx:1})))
function gallery(){
 dialog('Dashboard aus Vorlage anlegen',h('p',{cls:'caption',text:'Jede Vorlage wird als eigenes Dashboard angelegt und lässt sich danach frei ändern.'}),h('div',{cls:'tiles'},B.templates.map(t=>tile({title:t.name,foot:h('button',{type:'button',cls:'primary','aria-label':'Anlegen: '+t.name,onclick:()=>{closeDialog();act(()=>createBoard(T(t.name),t.data))},text:'Anlegen'})},plan(t.data.widgets),h('p',{cls:'caption',text:t.text})))),
  h('p',null,h('button',{type:'button',onclick:()=>{closeDialog();ask('Leeres Dashboard anlegen','','Anlegen',async name=>{await createBoard(name,{version:1,gesperrt:false,widgets:[]});setEdit(true)})},text:'Leeres Dashboard anlegen'})))
}
const FIELD={briefing:'Briefing',radar:'Branche',spanne:'Zeitraum',tage:'Zeitraum',anzahl:'Höchstens anzeigen',thema:'Thema',branche:'Branche',land:'Land',suche:'Stichwort',eigene:'Nur Treffer der Watchlist',beleg:'Belegstatus',teil:'Bereich',text:'Notiz',links:'Schnellzugriffe'}
const CHOICE={briefing:v=>B.names[v]||v,radar:v=>v||'Alle Branchen',spanne:v=>v+' Tage',tage:v=>v+' Tage',thema:v=>v==='!Analyse'?'Ohne Fachbeiträge':v||'Alle Themen',branche:v=>v||'Alle Branchen',beleg:v=>v==='belegt'?'Mit Bericht oder Bestätigung':v?STATUS[v][0]:'Beleg: alle',teil:v=>PAGES[v]}
function catalog(){
 const input=h('input',{type:'search',placeholder:'Widget suchen …','aria-label':'Widget suchen',autocomplete:'off'}),group=h('select',{'aria-label':'Kategorie'},option('Alle Kategorien',''),GROUPS.map(g=>option(g,g))),box=h('div'),count=h('p',{cls:'caption',role:'status'})
 const draw=()=>{
  const words=input.value.toLowerCase().split(/\s+/).filter(Boolean),used=new Set(boardNow().data.widgets.map(w=>w.art))
  const found=Object.entries(WIDGETS).filter(([art,w])=>widgetWorks(art)&&(!group.value||w.gruppe===group.value)&&words.every(x=>[w.name,w.text,w.gruppe].map(t=>t+' '+T(t)).join(' ').toLowerCase().includes(x)))
  const off=Object.keys(WIDGETS).filter(art=>!widgetWorks(art)).length
  count.words=plural(found.length,'Widget','Widgets')+(off?' · '+num(off)+' weitere gehören zu ausgeschalteten Funktionen':'')
  fill(box,GROUPS.map(g=>[g,found.filter(([,w])=>w.gruppe===g)]).filter(([,list])=>list.length).map(([g,list])=>[h('h3',{text:g}),h('div',{cls:'tiles'},list.map(([art,w])=>{
   const taken=w.einmalig&&used.has(art),fields=Object.keys(w.felder)
   return tile({title:[shape(w.symbol),' ',w.name],foot:h('button',{type:'button',disabled:taken,'aria-label':'Hinzufügen: '+w.name,onclick:()=>{closeDialog();addWidget(art)},text:taken?'Schon vorhanden':'Hinzufügen'})},
    sketch(w.bild),
    h('p',{text:w.text}),h('p',{cls:'caption'},'Einstellbar: ',fields.length?fields.map((f,i)=>[i?', ':'',T(FIELD[f])]):'Titel und Größe'))
  }))]))
  if(!found.length)fill(box,none('Kein Widget passt zu dieser Suche.'))
 }
 input.oninput=group.onchange=draw
 dialog('Widget hinzufügen',h('div',{cls:'tools'},input,group),count,box);draw();input.focus()
}
function settings(w){
 const field={},rows=[]
 const title=h('input',{maxlength:80,value:w.titel,placeholder:T(WIDGETS[w.art].name)})
 for(const [name,value] of Object.entries(w.optionen)){
  let input
  if(name==='eigene'){input=h('input',{type:'checkbox',checked:value});field[name]=()=>input.checked;rows.push(h('div',null,h('label',{cls:'check'},input,FIELD[name])));continue}
  if(name==='links'){rows.push(h('div',null,h('h3',{text:FIELD.links}),linkEditor(value,f=>{field.links=f})));continue}
  if(name==='anzahl'){input=h('input',{type:'number',min:1,max:30,required:true,value});field[name]=()=>+input.value}
  else if(name==='text'){input=h('textarea',{maxlength:4000,rows:8});input.value=value;field[name]=()=>input.value}
  else if(name==='suche'){input=h('input',{maxlength:100,value});field[name]=()=>input.value}
  else{
   const list=name==='land'?['',...Object.keys(world).sort((a,b)=>country(a).localeCompare(country(b),LANG))]:B.wahl[name]
   input=h('select',null,list.map(v=>name==='land'&&v?new Option(countryChoice(v),v):option(name==='land'?'Alle Länder':CHOICE[name](v),v)));input.value=value;field[name]=()=>input.value
  }
  rows.push(h('label',{cls:name==='text'?'wide':''},FIELD[name],input))
 }
 const error=h('p',{cls:'errorText',role:'alert'})
 formDialog(h('span',null,'Einstellungen: ',widgetName(w)),h('form',{cls:'aiForm',onsubmit:async e=>{
  e.preventDefault()
  const next={titel:title.value.trim(),optionen:Object.fromEntries(Object.keys(w.optionen).map(k=>[k,field[k]()]))},bad=next.optionen.links?.find(l=>!(l.name&&(linkPages().some(p=>l.url==='#'+p)||/^https:\/\/[^\s/@\\"<>]+(\/[^\s\\"<>]*)?$/.test(l.url))))
  if(bad)return error.words='Schnellzugriffe brauchen einen Namen und eine Seite von Lagebild oder eine https-Adresse.'
  closeDialog();alter(data=>Object.assign(data.widgets.find(x=>x.id===w.id),next))
 }},h('label',null,'Eigener Titel',title),rows,error,h('div',{cls:'flex'},h('button',{type:'submit',cls:'primary',text:'Übernehmen'}),h('button',{type:'button',onclick:closeDialog,text:'Abbrechen'}))))
}
// Dieselben Seiten wie PAGES in tafeln.py. Die Suche ist kein Ziel.
const linkPages=()=>Object.keys(PAGES).filter(p=>p!=='suche'&&pageEnabled(p))
function linkEditor(list,give){
 const rows=copyOf(list),box=h('div')
 give(()=>rows.filter(r=>r.name||r.url).map(r=>({name:r.name.trim(),url:r.url.trim()})))
 const draw=()=>fill(box,rows.map((r,i)=>h('div',{cls:'inlineForm'},h('input',{maxlength:60,value:r.name,placeholder:'Name','aria-label':'Name',oninput:e=>{r.name=e.target.value}}),h('input',{maxlength:500,value:r.url,placeholder:'https://… oder #meldungen','aria-label':'Adresse',list:'boardPages',oninput:e=>{r.url=e.target.value}}),h('button',{type:'button','aria-label':'Entfernen: '+(r.name||'Schnellzugriff'),onclick:()=>{rows.splice(i,1);draw()},text:'✕'}))),
  h('datalist',{id:'boardPages'},linkPages().map(p=>new Option(T(PAGES[p]),'#'+p))),rows.length<12?h('button',{type:'button',onclick:()=>{rows.push({name:'',url:''});draw()},text:'+ Verweis'}):null)
 draw();return box
}

// --- Vollbild und automatischer Wechsel -----------------------------------
let turning=0
function rotation(){
 const picks=B.rows.filter(r=>r.id!=null).map(r=>[r,h('input',{type:'checkbox',checked:B.wechsel.includes(r.id)})]),pace=h('select',null,[15,30,60,120,300,600].map(s=>option(s<60?s+' Sekunden':plural(s/60,'Minute','Minuten'),s)))
 pace.value=B.takt
 formDialog('Automatischer Wechsel',h('p',{cls:'caption',text:'Im Vollbild wechselt Lagebild zwischen den gewählten Dashboards. Ohne Auswahl bleibt das aktuelle stehen.'}),h('form',{cls:'aiForm',onsubmit:e=>{e.preventDefault();closeDialog();act(()=>choose3({wechsel:picks.filter(([,i])=>i.checked).map(([r])=>r.id),takt:+pace.value}))}},
  h('div',{cls:'checks'},picks.map(([r,input])=>h('label',{cls:'check'},input,raw(r.name)))),h('label',null,'Wechsel nach',pace),h('div',null,h('button',{type:'submit',cls:'primary',text:'Speichern'}))))
}
// Im Vollbild fehlen Kopf und Meldungszeile. Ein Stempel erscheint dort nur bei einer Störung, mit dem letzten Stand und dem Grund.
function wallStamp(){
 const el=$('wallStamp'),last=state?.fetches.map(f=>f.ok).filter(Boolean).sort().at(-1),tried=state?.fetches.filter(f=>f.ok||f.error)||[]
 // Abgefragt wird jede Minute. Bleibt eine Abfrage hängen, scheitert nichts, es kommt nur nichts mehr an.
 const why=broken||stale||(Date.now()-heard>3e5?'Der Server antwortet nicht':!last?'Noch kein erfolgreicher Abruf':Date.now()-Date.parse(last)>864e5?'Seit über 24 Stunden kein neuer Abruf':tried.every(f=>f.error)?'Keine Quelle erreichbar':'')
 const text=B.wall&&state&&why?T('Datenstand '+stamp(last)+' · '+why):''
 // Nur bei einer Änderung schreiben, sonst läse ein Vorleseprogramm den Stempel alle paar Sekunden vor.
 if(el.textContent!==text)el.textContent=text
 // Das Dashboard rückt um diese Höhe nach unten, damit nichts verdeckt ist.
 document.body.style.setProperty('--stamp',el.offsetHeight+'px')
}
function wall(on){
 clearInterval(turning);B.wall=on;B.edit=false
 document.body.classList.toggle('wall',on);$('wallBar').hidden=!on;wallStamp()
 if(on){
  document.documentElement.requestFullscreen?.().catch(()=>{})
  const order=B.wechsel.length>1?B.wechsel:[]
  if(order.length){if(!order.includes(B.id))act(()=>openBoard(order[0]));turning=setInterval(()=>{if(!B.max&&!document.hidden)act(()=>openBoard(order[(order.indexOf(B.id)+1)%order.length]))},B.takt*1000)}
  $('wallClose').focus()
 }else if(document.fullscreenElement)document.exitFullscreen()
 if(page!=='uebersicht')return
 drawBoard();if(!on)$('boardBar').querySelector('[data-key=wand]')?.focus()
}
// app.js ruft das einmal auf, wenn die gemeinsamen Hilfen bereitstehen.
function bindBoards(){
$('wallClose').onclick=()=>wall(false)
document.addEventListener('fullscreenchange',()=>{if(!document.fullscreenElement&&B.wall)wall(false)})
addEventListener('keydown',e=>{
 if($('detail').open||$('boardMenu').matches(':popover-open'))return
 if(e.key==='Escape'&&B.max&&!TK.task&&!e.defaultPrevented){e.preventDefault();maximize('')}
 else if(e.key==='Escape'&&B.wall&&!document.fullscreenElement)wall(false)
 else if(B.edit&&page==='uebersicht'&&(e.ctrlKey||e.metaKey)&&!e.shiftKey&&e.key.toLowerCase()==='z'&&!e.target.closest?.('input,textarea')){e.preventDefault();undo()}
})
// Beim Verlassen der Seite geht nichts verloren.
addEventListener('beforeunload',e=>{if(waiting||storing||B.rows.some(r=>r.offen)){save();e.preventDefault()}})
}
let fitting
const resized=()=>{wallStamp();clearTimeout(fitting);fitting=setTimeout(()=>{if(page==='uebersicht'&&state&&boxes.size)drawBoard()},150)}
