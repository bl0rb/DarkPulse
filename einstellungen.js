'use strict'
// Seite „Einstellungen“. Persönliches entsteht hier, die Formulare der Verwalter stehen in index.html und gehören zu app.js und hinweise.js.
const E={part:'allgemein',open:new Set(),q:'',more:false}
// Schlüssel -> [Name, Symbol, Einleitung, nur für Verwalter]
const E_PARTS={
 allgemein:['Allgemein','zahnrad','Sprache, Arbeitsprofil und alles auf Anfang.'],aussehen:['Erscheinungsbild','pinsel','Farben, Dichte und Bewegung. Das Icon passt sich dem Design an. Jede Änderung ist sofort zu sehen und gilt auf allen Geräten, auf denen du dich anmeldest.'],
 module:['Module und Funktionen','raster','Schalte ab, was du nicht brauchst. Es verschwindet aus deiner Oberfläche, die Daten bleiben erhalten. Für andere Personen ändert sich nichts.'],navigation:['Navigation','menue','Was im Menü steht und in welcher Reihenfolge. Ausgeblendete Menüpunkte bleiben über Suche und Verweise erreichbar.'],
 dashboard:['Dashboard','tacho','Welche Darstellungen du sehen willst und mit welchem Dashboard du beginnst. Widgets ordnest du auf der Übersicht unter „Bearbeiten“ an.'],massnahmen:['Maßnahmen','haken','Ansicht, Spalten und Umfang. Was du ausblendest, bleibt gespeichert und wird beim Ändern einer Maßnahme nie überschrieben.'],
 mitteilungen:['Benachrichtigungen','glocke','Mitteilungen gelten für dieses Gerät und kommen, solange DarkPulse geöffnet und jemand angemeldet ist. Welche Module du siehst, ändert daran nichts.'],profil:['Persönliches Profil','person','Dein Konto in dieser Installation.'],
 mcp:['KI-Programme','code','Claude und andere KI-Programme lesen die Lage aus DarkPulse, über das Model Context Protocol (MCP). Sie können nichts ändern.'],
 datenquellen:['Datenquellen','sender','Woher die Daten kommen und wie aktuell sie sind.'],integrationen:['Integrationen','stecker','Tenable und die Kanäle nach außen. Das gilt für alle Personen.',true],marke:['Personalisierung','stern','Name, Logo und Farben dieses Servers. Das gilt für alle Personen und auf der Anmeldeseite.',true],ki:['KI','funke','Anschluss und Prompts für KI-Zusammenfassungen. Das gilt für alle Personen, jede kann die Texte für sich ausblenden.',true],sicherheit:['Benutzer und Sicherheit','schluessel','Wer hineinkommt und wie die Daten geschützt sind.',true]
}
// Die macOS-App gehört einer Person: keine Anmeldung, keine weiteren Personen und nichts, was nur einen Server betrifft.
const partOpen=key=>Object.hasOwn(E_PARTS,key)&&(!E_PARTS[key][3]||ME.admin)&&!(ME.app&&key==='marke')
const E_RESET={aussehen:'aussehen',module:'funktionen',navigation:'navigation',massnahmen:'massnahmen'}
let sayEnd=0
function settingsSay(text,bad){
 if(page!=='einstellungen')return void(bad&&toast(text,{bad}))
 const el=$('peSay');el.className='prefSay'+(bad?' bad':'');el.setAttribute('role',bad?'alert':'status');el.words=text
 clearTimeout(sayEnd);if(!bad)sayEnd=setTimeout(()=>{el.textContent=''},2600)
}

// --- Bausteine ------------------------------------------------------------
const toggle=(on,label,change,off)=>h('button',{type:'button',role:'switch',cls:'switch','aria-checked':String(on),'aria-label':label,data:{key:'schalter '+label},disabled:off,onclick:()=>change(!on)},h('i'),h('span',{text:on?'An':'Aus'}))
const prefRow=({icon,title,text,cls='',control,before,key})=>h('div',{cls:'prefRow '+cls,data:key?{row:key}:null},before,icon?shape(icon):null,h('div',{cls:'what'},h('b',null,title),text?h('small',null,text):null),control)
const prefGroup=(title,...rows)=>[title?h('h3',{cls:'prefHead',text:title}):null,h('div',{cls:'prefGroup'},rows)]
const choice=(value,list,set,label)=>{const el=h('select',{'aria-label':label,data:{key:'wahl '+label},onchange:e=>set(e.target.value)},list.map(([v,n])=>option(n,v)));el.value=value;return el}
const picker2=(value,list,set,label)=>h('div',{cls:'segments',role:'group','aria-label':label},list.map(([v,n])=>h('button',{type:'button',data:{key:label+v},'aria-pressed':String(v===value),onclick:()=>set(v),text:n})))

function flipFeature(key,on){
 const last=!on&&lastOne(key)
 if(last)return settingsSay(last,true)
 const extra=on?alsoNeeded(key):[]
 setFeatureEnabled(key,on).then(ok=>{if(ok&&extra.length)settingsSay('Gespeichert. Mit eingeschaltet: '+extra.map(k=>T(featureName(k))).join(', '))})
}
function featureRow(key,cls=''){
 const f=REG.funktionen[key],chosen=chosenValues(),on=!!chosen[key],able=isFeatureAvailable(key),idle=on||!able?whyIdle(key,chosen):'',kids=childrenOf(key),open=E.open.has(key)
 const row=prefRow({key,icon:f.symbol,title:T(f.name),text:[T(f.text),idle?[' ',h('span',{cls:'idle',text:idle})]:null,!able&&f.wenn==='tenable'&&ME.admin?[' ',h('a',{href:'#einstellungen/integrationen',text:'Einrichten'})]:null,!able&&f.wenn?.startsWith('ki')&&ME.admin?[' ',h('a',{href:'#einstellungen/ki',text:'Einrichten'})]:null],cls:cls+(on&&!idle?'':' off'),
  control:[toggle(on&&able,featureName(key),v=>flipFeature(key,v),!able),kids.length&&!cls?h('button',{type:'button',cls:'iconButton quiet fold',data:{key:'auf '+key},'aria-expanded':String(open),'aria-label':T('Unterfunktionen: ')+T(f.name),onclick:()=>{open?E.open.delete(key):E.open.add(key);partDraw()}}):cls?null:h('span',{cls:'iconButton fold none'})]})
 return cls||!open?row:[row,subRows(key)]
}
function subRows(key,cls='sub'){
 let group=''
 return childrenOf(key).flatMap(k=>{const g=REG.funktionen[k].gruppe||'',head=g&&g!==group?h('div',{cls:'subHead',text:g}):null;group=g;return [head,featureRow(k,cls)]})
}

// --- Arbeitsprofile -------------------------------------------------------
const profileName=id=>{const own=SET.profile.find(p=>p.id===id);return own?own.name:REG.profile[id]?T(REG.profile[id].name):T('Benutzerdefiniert')}
const customised=()=>Object.keys(SET.funktionen).length>0
const topFeatures=()=>Object.keys(REG.funktionen).filter(k=>!parentOf(k))
function modulesOn(){const all=topFeatures().filter(isFeatureAvailable);return [all.filter(isFeatureEnabled).length,all.length]}
// Was sich wirklich ändert. Unterfunktionen stehen nur dabei, wenn ihr Modul davor und danach an ist.
function profileDiff(id){
 const after=profileValues(id),now=ON,then=Object.fromEntries(Object.keys(REG.funktionen).map(k=>[k,works(k,after)])),changed=Object.keys(then).filter(k=>then[k]!==now[k]&&(!parentOf(k)||then[parentOf(k)]&&now[parentOf(k)]))
 const label=k=>(parentOf(k)?T(featureName(parentOf(k)))+': ':'')+T(featureName(k))
 return {on:changed.filter(k=>then[k]).map(label),off:changed.filter(k=>!then[k]).map(label)}
}
function profileAsk(id){
 const {on,off}=profileDiff(id),list=(title,rows)=>rows.length?h('section',null,h('h3',{text:title}),h('ul',null,rows.map(t=>h('li',null,raw(t))))):null
 dialog(h('span',null,T('Arbeitsprofil'),' „',raw(profileName(id)),'“'),h('p',{text:REG.profile[id]?.text||'Dein eigenes Profil.'}),on.length||off.length?h('div',{cls:'diff'},list('Wird eingeschaltet',on),list('Wird ausgeschaltet',off)):h('p',{text:'An deinen Funktionen ändert sich nichts.'}),
  customised()?h('p',{cls:'warning',text:'Du hast Funktionen einzeln angepasst. Diese Anpassungen werden ersetzt. Speichere sie vorher als eigenes Profil, wenn du sie behalten willst.'}):null,h('p',{cls:'caption',text:'Daten, Berechtigungen, gespeicherte Dashboards und dein Design bleiben unverändert.'}),
  SET.profile.some(p=>p.id===id)?h('p',{cls:'caption',text:'Mit deinem eigenen Profil kommen auch dessen Menü, Favoriten und Startseite zurück.'}):null,
  h('div',{cls:'flex'},h('button',{type:'button',cls:'primary',onclick:()=>{closeDialog();sendSettings('profil',{aktion:'anwenden',id}).catch(()=>{})},text:'Profil übernehmen'}),h('button',{type:'button',onclick:closeDialog,text:'Abbrechen'})))
}
const keepProfile=()=>ask('Als eigenes Profil speichern','','Speichern',name=>sendSettings('profil',{aktion:'speichern',name}))
function profileCards(){
 const card=(id,name,text,icon,own)=>h('div',{cls:'pickBox'},h('button',{type:'button',data:{key:'profil '+id},'aria-pressed':String(SET.profil===id),onclick:()=>profileAsk(id)},h('span',{cls:'withIcon'},shape(icon),h('b',null,raw(name))),h('small',{text})),own?h('button',{type:'button',cls:'iconButton quiet',data:{key:'profilmenue '+id},'aria-haspopup':'menu','aria-label':T('Profil verwalten: ')+name,onclick:e=>menu(e.currentTarget,[['Umbenennen',()=>ask('Profil umbenennen',name,'Speichern',n=>sendSettings('profil',{aktion:'umbenennen',id,name:n}))],['Löschen',()=>sure('Profil löschen?','Deine jetzige Auswahl bleibt, wie sie ist.','Löschen',()=>sendSettings('profil',{aktion:'loeschen',id}).catch(()=>{}))]]),text:'⋯'}):null)
 return h('div',{cls:'picks'},Object.entries(REG.profile).map(([id,p])=>card(id,T(p.name),p.text,p.symbol)),SET.profile.map(p=>card(p.id,p.name,'Eigenes Profil','stern',true)))
}
function profileLine(){
 const [on,all]=modulesOn()
 return prefRow({icon:'person',title:h('span',null,T('Arbeitsprofil'),': ',raw(profileName(SET.profil)),SET.profil&&customised()?' ('+T('angepasst')+')':''),text:T(num(on)+' von '+num(all)+' verfügbaren Modulen sind an.'),control:h('button',{type:'button',onclick:()=>{location.hash='#einstellungen/module'},text:'Ändern'})})
}

// --- Sortierbare Liste ----------------------------------------------------
// Ziehen mit der Maus, Knöpfe für Tastatur und Touch. done bekommt die neue Reihenfolge.
function arrangeList(keys,row,done){
 let from=null
 const move=(key,to)=>{const next=keys.filter(k=>k!==key);next.splice(to,0,key);done(next)}
 return h('ol',{cls:'arrange'},keys.map((key,i)=>{
  const {title,text,control,cls}=row(key),el=h('li',{draggable:'true',ondragstart:e=>{from=key;e.dataTransfer.effectAllowed='move';e.dataTransfer.setData('text/plain',key);el.firstElementChild.classList.add('moving')},ondragend:()=>{from=null;el.firstElementChild.classList.remove('moving')},ondragover:e=>{if(from&&from!==key){e.preventDefault();el.firstElementChild.classList.add('goal')}},ondragleave:()=>el.firstElementChild.classList.remove('goal'),ondrop:e=>{e.preventDefault();if(from)move(from,i)}},
   prefRow({title,text,cls,before:h('span',{cls:'handle','aria-hidden':'true'},shape('griff')),control:[control,h('span',{cls:'pair'},h('button',{type:'button',cls:'iconButton quiet',data:{key:'hoch '+key},disabled:!i,'aria-label':T('Nach oben: ')+T(title),onclick:()=>move(key,i-1),text:'↑'}),h('button',{type:'button',cls:'iconButton quiet',data:{key:'runter '+key},disabled:i===keys.length-1,'aria-label':T('Nach unten: ')+T(title),onclick:()=>move(key,i+1),text:'↓'}))]}))
  return el
 }))
}

// --- Vorschau der Designs -------------------------------------------------
// Seite, Leiste, Karte, Rahmen, Akzent, Text
const SWATCH={graphite:['#111315','#151719','#191c1f','#2a2e32','#82a5d9','#a1a8b0'],slate:['#0f141b','#121922','#171e28','#293342','#779bcc','#a3aebd'],sage:['#121716','#161c1a','#1b2220','#2b3531','#8fb5a3','#a3afa9'],carbon:['#101010','#141414','#191919','#2d2d2d','#b4bdc9','#a6a6a6'],paper:['#f4f5f7','#edeff2','#ffffff','#dde1e6','#42658f','#56606c'],
 strix:['#0c0a10','#140e18','#17111b','#3a2c3a','#ff9d4c','#bfaeb8'],flux:['#060c12','#0b1519','#0e1a1e','#1f3a3c','#45f9c0','#9dbcb8'],eclipse:['#080714','#0c0b1f','#10102a','#2b2b55','#ff8a6a','#b3aed0'],signal:['#08111e','#0a1625','#0d1b2a','#1d3a48','#48ebbf','#a3bccb'],prism:['#0c091e','#110e28','#151230','#332d5e','#a98bff','#b5aed6'],klassisch:['#090f19','#0d1521','#111b29','#283548','#50e0c3','#a2b3c9'],eigen:MARKE.muster}
function themePreview(name){
 const half=(key,clip)=>{const [page,side,box,line,accent,text]=SWATCH[key],bar=(x,y,w,color,height=4)=>svg('rect',{x,y,width:w,height,rx:2,fill:color})
  return svg('g',clip?{'clip-path':'inset(0 0 0 50%)'}:null,svg('rect',{width:160,height:90,fill:page}),svg('rect',{width:160,height:12,fill:key==='signal'?'#48ebbf':side}),svg('rect',{y:12,width:36,height:78,fill:side}),[22,32,42,52].map((y,i)=>bar(7,y,i===1?22:18,i===1?accent:text)),
   svg('rect',{x:44,y:20,width:50,height:24,rx:3,fill:box,stroke:line}),svg('rect',{x:100,y:20,width:52,height:24,rx:3,fill:box,stroke:line}),svg('rect',{x:44,y:50,width:108,height:33,rx:3,fill:box,stroke:line}),bar(50,26,18,text),bar(50,34,28,accent),bar(106,26,18,text),bar(106,34,20,text),[57,65,73].map((y,i)=>bar(50,y,[80,64,90][i],i?line:text)))}
 return svg('svg',{cls:'preview',viewBox:'0 0 160 90','aria-hidden':'true'},name==='system'?[half('graphite'),half('paper',true)]:half(name))
}
const themeCard=name=>h('button',{type:'button',data:{key:'thema '+name},'aria-pressed':String(look.thema===name),onclick:()=>{setLook({thema:name});partDraw()}},themePreview(name),h('span',{cls:'withIcon'},h('img',{src:iconOf(name==='system'?'graphite':name),alt:''}),h('b',{text:THEMES[name][0]+(name===PLAIN.thema?' (Standard)':'')})),h('small',{text:THEMES[name][1]}))

// --- Teile ----------------------------------------------------------------
const setSettings=(part,values)=>changeSettings(part,values).then(()=>page==='einstellungen'&&partDraw())
const E_DRAW={
 allgemein:()=>[prefGroup('',profileLine(),prefRow({icon:'globus',title:T('Sprache'),text:T('Gilt für diesen Browser, auch auf der Anmeldeseite.'),control:choice(wantedLang(),[['auto','Wie der Browser'],['de','Deutsch'],['en','English']],v=>{localStorage.setItem('sprache',v);location.reload()},'Sprache')}),
   prefRow({icon:'heim',title:T('Startseite'),text:T('Diese Seite öffnet sich nach der Anmeldung.'),control:startChoice()}),prefRow({icon:'update',title:T('Version'),text:raw(state?.version?.now||'–'),control:state?.version?.new?link('Was ist neu?',state.version.notes):null})),
  prefGroup('Zurücksetzen',prefRow({icon:'erneuern',title:T('Alle persönlichen Einstellungen zurücksetzen'),text:T('Funktionen, Navigation, Maßnahmen und Erscheinungsbild gelten danach wieder wie bei einem neuen Konto. Daten, Dashboards und eigene Profile bleiben.'),control:h('button',{type:'button',cls:'danger',onclick:()=>sure('Alle persönlichen Einstellungen zurücksetzen?','Danach gilt das Arbeitsprofil „Standard“ und das Design Graphite. Deine Daten, Dashboards und eigenen Profile bleiben erhalten.','Zurücksetzen',()=>resetPart('alles')),text:'Zurücksetzen …'})}))],
 aussehen:()=>[h('h3',{cls:'prefHead',text:'Farbschema'}),h('div',{cls:'picks'},Object.keys(THEMES).filter(n=>themeExists(n)&&!CLASSIC.includes(n)).sort((a,b)=>(b==='eigen')-(a==='eigen')).map(themeCard)),
  h('details',{open:E.more||isClassic(),ontoggle:e=>{E.more=e.currentTarget.open}},h('summary',{text:'Weitere Designs'}),h('p',{cls:'caption',text:'Die bisherigen Designs, mit kräftigen Farben und Effekten.'}),h('div',{cls:'picks'},CLASSIC.map(themeCard))),
  prefGroup('Darstellung',prefRow({icon:'pinsel',title:T('Akzentfarbe'),text:T(fixedAccent()?'Dieses Design hat eine feste Akzentfarbe.':'Für Auswahl und Knöpfe. Farben für Risiken und Zustände bleiben gleich.'),control:choice(fixedAccent()?'':look.akzent,Object.entries(ACCENTS),v=>{setLook({akzent:v});partDraw()},'Akzentfarbe')}),
   prefRow({icon:'liste',title:T('Dichte'),text:T('Größe von Schrift und Abständen.'),control:picker2(look.dichte,[['kompakt','Kompakt'],['standard','Standard'],['gross','Groß']],v=>{setLook({dichte:v});partDraw()},'Dichte')}),
   prefRow({icon:'funke',title:T('Animationen'),text:T(calm.matches?'Dein Gerät wünscht weniger Bewegung, deshalb sind sie aus.':'Kurze Übergänge beim Öffnen und Umschalten.'),control:picker2(look.bewegung,[['dezent','Dezent'],['aus','Aus']],v=>{setLook({bewegung:v});partDraw()},'Animationen')})),],
 module:()=>{
  const [on,all]=modulesOn()
  return [prefGroup('',prefRow({icon:'person',title:h('span',null,T('Arbeitsprofil'),': ',raw(profileName(SET.profil)),SET.profil&&customised()?' ('+T('angepasst')+')':''),text:T(num(on)+' von '+num(all)+' verfügbaren Modulen sind an.'),control:h('button',{type:'button',disabled:SET.profile.length>=12,onclick:keepProfile,text:'Als eigenes Profil speichern'})})),
   h('h3',{cls:'prefHead',text:'Arbeitsprofile'}),h('p',{cls:'caption',text:'Ein Ausgangspunkt, den du danach frei anpasst. Vor dem Wechsel siehst du, was sich ändert.'}),profileCards(),
   Object.entries(REG.bereiche).map(([key,name])=>prefGroup(name,topFeatures().filter(k=>REG.funktionen[k].bereich===key).map(k=>featureRow(k))))]
 },
 navigation:()=>{
  const nav=SET.navigation,groups=menuOrder(),filled=filledGroups(),rowOf=p=>({title:pageName(p),control:[h('button',{type:'button',cls:'iconButton quiet star',data:{key:'favorit '+p},'aria-pressed':String(nav.favoriten.includes(p)),'aria-label':T('Favorit: ')+T(pageName(p)),title:nav.favoriten.includes(p)?'Aus den Favoriten nehmen':'Oben anheften',onclick:()=>setSettings('navigation',{...(nav.favoriten.includes(p)?{favoriten:nav.favoriten.filter(x=>x!==p)}:{favoriten:[...nav.favoriten,p],aus:nav.aus.filter(x=>x!==p)})}),text:nav.favoriten.includes(p)?'★':'☆'}),toggle(!nav.aus.includes(p),T('Im Menü: ')+T(pageName(p)),v=>setSettings('navigation',v?{aus:nav.aus.filter(x=>x!==p)}:{aus:[...nav.aus,p],favoriten:nav.favoriten.filter(x=>x!==p)}))],cls:nav.aus.includes(p)?'off':''})
  const hidden=Object.keys(REG.seiten).filter(p=>!pageEnabled(p)),shown=nav.favoriten.filter(pageEnabled)
  const order=(pages,next)=>{const all=groups.flatMap(g=>g[2]);const it=next[Symbol.iterator]();return all.map(p=>pages.includes(p)?it.next().value:p)}
  return [prefGroup('Allgemein',prefRow({icon:'heim',title:T('Startseite'),text:T('Ist sie ausgeschaltet, öffnet sich die nächste Seite im Menü.'),control:startChoice()}),
    prefRow({icon:'menue',title:T('Seitenleiste'),text:T('Der Knopf oben links schaltet auf diesem Gerät jederzeit um.'),control:choice(nav.leiste,[['auto','Nach Fensterbreite'],['offen','Ausgeklappt'],['schmal','Eingeklappt']],v=>{localStorage.removeItem('leiste');setSettings('navigation',{leiste:v});showSide(sideNow(v))},'Seitenleiste')}),featureRow('alerts.badge','plain')),
   shown.length?[h('h3',{cls:'prefHead',text:'Favoriten'}),h('div',{cls:'prefGroup'},arrangeList(shown,p=>({title:pageName(p),control:h('button',{type:'button',cls:'iconButton quiet star',data:{key:'loesen '+p},'aria-pressed':'true','aria-label':T('Aus den Favoriten nehmen: ')+T(pageName(p)),onclick:()=>setSettings('navigation',{favoriten:nav.favoriten.filter(x=>x!==p)}),text:'★'})}),next=>{const it=next[Symbol.iterator]();setSettings('navigation',{favoriten:nav.favoriten.map(p=>shown.includes(p)?it.next().value:p)})}))]:null,
   groups.map(([key,name,pages])=>{const own=pages.filter(pageEnabled);return own.length?[h('div',{cls:'prefHead flex'},h('h3',{style:'margin:0',text:name}),h('span',{cls:'pair right'},h('button',{type:'button',cls:'iconButton quiet',data:{key:'gruppe hoch '+key},disabled:key===filled[0],'aria-label':T('Gruppe nach oben: ')+T(name),onclick:()=>moveGroup(key,-1),text:'↑'}),h('button',{type:'button',cls:'iconButton quiet',data:{key:'gruppe runter '+key},disabled:key===filled.at(-1),'aria-label':T('Gruppe nach unten: ')+T(name),onclick:()=>moveGroup(key,1),text:'↓'}))),
     h('div',{cls:'prefGroup'},prefRow({title:T('Gruppe aufgeklappt zeigen'),control:toggle(!nav.zu.includes(key),T('Aufgeklappt: ')+T(name),v=>setSettings('navigation',{zu:v?nav.zu.filter(k=>k!==key):[...nav.zu,key]}))}),arrangeList(own,rowOf,next=>setSettings('navigation',{ordnung:order(own,next)})))]:null}),
   hidden.length?h('p',{cls:'caption'},T('Nicht im Menü, weil das Modul ausgeschaltet oder nicht eingerichtet ist: '),raw(hidden.map(p=>T(REG.seiten[p].name)).join(', ')),'. ',h('a',{href:'#einstellungen/module',text:'Module und Funktionen'})):null]
 },
 dashboard:()=>{
  const saved=B.rows.filter(r=>r.id!=null)
  if(!B.ready)openBoards().then(()=>E.part==='dashboard'&&page==='einstellungen'&&partDraw()).catch(()=>{})
  return [prefGroup('Dashboards',prefRow({icon:'tacho',title:T('Standarddashboard'),text:T(saved.length?'Damit beginnt die Übersicht.':'Du nutzt die Vorlage deines Arbeitsprofils. Mit der ersten Änderung wird daraus dein eigenes Dashboard.'),control:saved.length?choice(String(B.start??saved[0].id),saved.map(r=>[String(r.id),r.name]),startBoard,'Standarddashboard'):null}),
    pageEnabled('uebersicht')?prefRow({icon:'raster',title:T('Widgets anordnen'),text:T('Hinzufügen, verschieben und Größe ändern geht auf der Übersicht.'),control:h('a',{cls:'button',href:'#uebersicht',text:'Zur Übersicht'})}):null),
   prefGroup('Was du sehen willst',topFeatures().filter(k=>REG.funktionen[k].bereich==='anzeige').map(k=>featureRow(k,'plain')),featureRow('worldMap','plain'),featureRow('ticker','plain'),featureRow('ai.summaries','plain')),h('p',{cls:'caption',text:'Widgets ausgeschalteter Funktionen nehmen keinen Platz ein und laden keine Daten. Schaltest du die Funktion wieder ein, stehen sie an ihrem alten Platz.'})]
 },
 massnahmen:()=>{
  if(!isFeatureEnabled('tasks'))return prefGroup('',featureRow('tasks','plain'))
  const m=SET.massnahmen,views=[['liste','Liste','tasks.list'],['board','Board','tasks.kanban']].filter(v=>isFeatureEnabled(v[2])),able=c=>!T_COLUMNS[c][2]||isFeatureEnabled(T_COLUMNS[c][2]),set=v=>{M.filters=null;M.sort='';M.down=false;M.view='';setSettings('massnahmen',v)}
  const shown=m.spalten.filter(able),rest=Object.keys(T_COLUMNS).filter(c=>able(c)&&!m.spalten.includes(c))
  return [prefGroup('Vorgaben',views.length>1?prefRow({icon:'spalten',title:T('Standardansicht'),control:picker2(m.ansicht,views,v=>set({ansicht:v}),'Standardansicht')}):null,prefRow({icon:'lupe',title:T('Standardfilter'),text:T('Damit öffnet sich die Seite.'),control:choice(m.filter,allowedQuick().map(([k,[n]])=>[k,n]),v=>set({filter:v}),'Standardfilter')}),
    isFeatureEnabled('tasks.list')?[prefRow({icon:'liste',title:T('Sortierung'),control:choice(m.sortierung,Object.entries(T_SORTS),v=>set({sortierung:v}),'Sortierung')}),prefRow({icon:'liste',title:T('Einträge pro Seite'),control:choice(String(m.anzahl),['15','30','50','100'].map(n=>[n,n]),v=>set({anzahl:+v}),'Einträge pro Seite')})]:null),
   isFeatureEnabled('tasks.list')?[h('h3',{cls:'prefHead',text:'Spalten der Liste'}),h('div',{cls:'prefGroup'},arrangeList(shown,c=>({title:T_COLUMNS[c][0],control:c==='titel'?h('small',{text:'immer sichtbar'}):toggle(true,T('Spalte: ')+T(T_COLUMNS[c][0]),()=>set({spalten:m.spalten.filter(x=>x!==c)}))}),next=>{const it=next[Symbol.iterator]();set({spalten:m.spalten.map(c=>shown.includes(c)?it.next().value:c)})}),
     rest.map(c=>prefRow({title:T(T_COLUMNS[c][0]),cls:'off',control:toggle(false,T('Spalte: ')+T(T_COLUMNS[c][0]),()=>set({spalten:[...m.spalten,c]}))})))]:null,
   h('h3',{cls:'prefHead',text:'Funktionen'}),h('div',{cls:'prefGroup'},subRows('tasks','plain'))]
 },
 mitteilungen:()=>{
  const can='Notification' in window,module={hwBrowser:'alerts',hwNews:'news',hwCves:'cves',hwWatch:'watchlist',hwRansom:'ransomware',hwSuppliers:'supplyChain.own',hwDue:'tasks',hwAgain:'tasks.reminders'}
  return [can?null:h('p',{cls:'warning',text:'Dieser Browser kann keine Mitteilungen anzeigen.'}),prefGroup(macApp?'Mitteilungen von macOS':'Mitteilungen des Browsers',Object.entries(NOTE_TEXT).map(([id,[name,text]])=>prefRow({title:T(name),text:[T(text),noteOn(id)&&!isFeatureEnabled(module[id])?' '+T('Das Modul ist ausgeschaltet, die Mitteilung kommt trotzdem.'):''],control:toggle(noteOn(id),name,async v=>{settingsSay('');await switchNote(id,v);partDraw()},!can)}))),
   prefGroup('In der Oberfläche',featureRow('alerts.badge','plain')),h('p',{cls:'caption'},T('E-Mail, Teams und Webhook richtet ein Verwalter für alle ein. Diese Kanäle bleiben von deinen Einstellungen unberührt.'),ME.admin?[' ',h('a',{href:'#einstellungen/integrationen',text:'Zu den Kanälen'})]:null)]
 },
 profil:()=>prefGroup('',prefRow({icon:'person',title:raw(ME.name||ME.mail||'–'),text:raw([ME.name?ME.mail:'',T(ME.admin?'Verwalter':'Mitglied'),ME.app?T('Diese App hat keine Anmeldung'):ME.lokal?T('Admin-Konto dieser Installation'):T('Anmeldung mit Microsoft')].filter(Boolean).join(' · ')),control:ME.app?null:h('button',{type:'button',onclick:signOut,text:'Abmelden'})})),
 mcp:()=>mcpDraw()
}
async function startBoard(v){
 try{await settled();await post('/tafeln/wahl',{start:+v,wechsel:B.wechsel,takt:B.takt});B.start=+v;B.edit=false;useBoard(+v);if(page==='uebersicht')drawBoard();settingsSay('Gespeichert')}
 catch(e){settingsSay('Nicht gespeichert. '+(e instanceof TypeError?'Keine Verbindung zum lokalen Server':e.message)+'.',true);partDraw()}
}
const startChoice=()=>{const pages=enabledPages(),now=SET.navigation.start;return choice(pages.includes(now)?now:homePage(),pages.map(p=>[p,pageName(p)]),v=>setSettings('navigation',{start:v}),'Startseite')}
// Gruppen ohne sichtbare Seite zählen nicht mit. Sonst bliebe ein Klick ohne sichtbare Wirkung.
const filledGroups=()=>menuOrder().filter(g=>g[2].some(pageEnabled)).map(g=>g[0])
function moveGroup(key,by){
 const keys=menuOrder().map(g=>g[0]),filled=filledGroups(),other=filled[filled.indexOf(key)+by]
 if(!other)return
 const a=keys.indexOf(key),b=keys.indexOf(other);[keys[a],keys[b]]=[keys[b],keys[a]];setSettings('navigation',{gruppen:keys})
}
async function resetPart(teil){
 try{const d=await sendSettings('zuruecksetzen',{teil});if(teil==='alles'||teil==='aussehen'){applyLook({...PLAIN,...d.data.aussehen});still=look.bewegung==='aus';tellTheme();recolor()}if(teil==='alles'||teil==='navigation'){localStorage.removeItem('leiste');showSide(sideNow(SET.navigation.leiste))}if(teil==='alles'||teil==='massnahmen')Object.assign(M,{filters:null,sort:'',view:''})
  partDraw();settingsSay('Zurückgesetzt')}catch{}
}

// --- Suche ----------------------------------------------------------------
// Neben allen Funktionen auch, was in den Formularen und Listen steht.
const E_WORDS=[['allgemein','Sprache','Deutsch, English'],['allgemein','Startseite',''],['allgemein','Alle persönlichen Einstellungen zurücksetzen',''],['aussehen','Farbschema','Graphite, Slate, Sage, Carbon, Paper, System, hell, dunkel'],['aussehen','Akzentfarbe',''],['aussehen','Dichte','Kompakt, Standard, Groß'],['aussehen','Animationen','Bewegung'],['module','Arbeitsprofile','Minimal, Standard, Security Operations, Threat Intelligence, Management, Vollständig'],['navigation','Favoriten','Oben anheften'],['navigation','Seitenleiste','Ausgeklappt, Eingeklappt'],['navigation','Reihenfolge im Menü','Gruppen, Menüpunkte'],['dashboard','Standarddashboard',''],['massnahmen','Spalten der Liste',''],['massnahmen','Standardfilter',''],['massnahmen','Sortierung',''],['massnahmen','Einträge pro Seite',''],['mitteilungen','Mitteilungen auf diesem Gerät','Browser, macOS'],['profil','Passwort ändern','Admin-Konto'],['profil','Abmelden',''],['datenquellen','Stand je Quelle','Fehler, Abruf'],['datenquellen','Aufbewahrung','Archiv, Verlauf',true],
 ['mcp','Zugänge für KI-Programme','MCP, Model Context Protocol, Claude, Zugangsschlüssel, Token'],['integrationen','Tenable Security Center','API-Schlüssel, Zertifikat',true],['integrationen','E-Mail','Mailserver, SMTP',true],['integrationen','Microsoft Teams','Webhook',true],['integrationen','Webhook','',true],['integrationen','Ruhezeit','',true],['marke','Name und Logo','Firma, Icon, Anmeldeseite',true],['marke','Farben des Servers','Farbpalette, Firmenfarben',true],['ki','KI-Endpunkt','Modell, API-Schlüssel',true],['ki','Prompts','Grundregeln, Aufträge an die KI',true],['sicherheit','Person einladen','Rolle, Mitglied, Verwalter',true],['sicherheit','Anmeldung mit Microsoft Entra ID','',true],['sicherheit','Verschlüsselte Daten','Schlüssel, Sicherung',true]]
// Gibt es in der macOS-App nicht
const NOT_IN_APP=new Set(['Passwort ändern','Abmelden','Person einladen','Anmeldung mit Microsoft Entra ID'])
function searchDraw(){
 const words=E.q.toLowerCase().split(/\s+/).filter(Boolean),hit=(...texts)=>words.every(w=>texts.map(t=>t+' '+T(t)).join(' ').toLowerCase().includes(w))
 const features=Object.entries(REG.funktionen).filter(([k,f])=>hit(f.name,f.text,parentOf(k)?featureName(parentOf(k)):'')).map(([k])=>k),places=E_WORDS.filter(([part,name,more,admin])=>(!admin||ME.admin)&&partOpen(part)&&!(ME.app&&NOT_IN_APP.has(name))&&hit(name,more,E_PARTS[part][0]))
 fill('peMade',h('div',{cls:'prefTitle'},h('h2',{text:'Suche in den Einstellungen'})),places.length?prefGroup('Einstellungen',places.map(([part,name])=>prefRow({icon:E_PARTS[part][1],title:h('a',{href:'#einstellungen/'+part,onclick:()=>{E.q='';$('peSearch').value='';if(E.part===part)settingsPart(part,true)},text:name}),text:T(E_PARTS[part][0])}))):null,
  features.length?prefGroup('Funktionen',features.map(k=>featureRow(k,'plain'))):null,places.length||features.length?null:none('Keine Einstellung passt zu dieser Suche.'))
}

// --- Aufbau ---------------------------------------------------------------
function partDraw(){
 if(page!=='einstellungen')return
 const searching=E.q.trim().length>0
 for(const el of document.querySelectorAll('.prefBody>[id^="part-"]'))el.hidden=searching||el.id!=='part-'+E.part
 for(const a of $('peNav').querySelectorAll('a'))a.dataset.part===E.part&&!searching?a.setAttribute('aria-current','page'):a.removeAttribute('aria-current')
 if(searching)return searchDraw()
 const [name,,lead]=E_PARTS[E.part],reset=E_RESET[E.part]
 fill('peMade',h('div',{cls:'prefTitle'},h('h2',{id:'partTitle',tabindex:-1,text:name}),reset?h('button',{type:'button',cls:'quiet',onclick:()=>sure('Diesen Bereich zurücksetzen?',reset==='funktionen'?'Deine Anpassungen an Modulen und Funktionen entfallen. Es gilt wieder das gewählte Arbeitsprofil.':'Für „'+T(name)+'“ gelten danach wieder die Vorgaben.','Zurücksetzen',()=>resetPart(reset)),text:'Zurücksetzen'}):null),h('p',{cls:'lead',text:lead}),E_DRAW[E.part]?.())
}
// part kommt aus der Adresse: #einstellungen/navigation
function settingsPart(part,moved){
 const known=partOpen(part)?part:'allgemein',other=known!==E.part
 E.part=known
 if(moved||!$('peNav').childElementCount){
  const search=h('input',{type:'search',id:'peSearch',placeholder:'Einstellung suchen …','aria-label':'Einstellung suchen',autocomplete:'off',value:E.q,oninput:e=>{E.q=e.target.value;partDraw()}}),item=([key,[name,icon]])=>h('a',{href:'#einstellungen/'+key,data:{part:key},onclick:()=>{E.q='';search.value='';if(E.part===key)partDraw()}},shape(icon),T(name))
  const own=Object.entries(E_PARTS).filter(p=>!p[1][3]),all=Object.entries(E_PARTS).filter(p=>p[1][3]&&partOpen(p[0]))
  fill('peNav',search,own.map(item),ME.admin?[h('small',{text:'Für alle, nur Verwalter'}),all.map(item)]:null)
 }
 if(other||moved)$('peSay').textContent=''
 partDraw()
 if(other&&!moved)scrollTo(0,0)
 if((moved||other)&&state)settingsLoad()
}
// Angaben der Verwalterseiten, einmal beim Öffnen und bei jeder neuen Übersicht
function settingsPage(d){
 if(E.part==='allgemein'||E.part==='dashboard')partDraw()
 settingsLoad(d)
}
function settingsLoad(d=state){
 if(E.part==='datenquellen'){sourcePage(d);if(ME.admin)keepPage()}
 if(E.part==='ki'){aiPage(d);promptPage()}
 if(E.part==='integrationen'){scanPage(d);channelPage()}
 if(E.part==='profil'||E.part==='sicherheit')accessPage(d)
 if(E.part==='sicherheit')loadPeople()
 if(E.part==='mcp')mcpLoad()
}

// --- Zugänge für KI-Programme (MCP) ----------------------------------------
const MC={data:null,seq:0,busy:false,failed:false}
async function mcpLoad(){
 const token=++MC.seq
 try{const d=await get('/mcp/zugaenge');if(token!==MC.seq||E.part!=='mcp')return;const same=JSON.stringify(d)===JSON.stringify(MC.data);MC.data=d;if(MC.failed){MC.failed=false;$('peSay').textContent=''}if(!same||!$('peMade').querySelector('.mcpBox'))partDraw()}
 catch(e){if(token===MC.seq){settingsSay(e.message,true);MC.failed=true}}
}
async function mcpSend(path,body){
 if(MC.busy)return
 MC.busy=true;MC.failed=false;partDraw()
 try{const d=await post('/mcp/'+path,body);await mcpLoad();return d}
 catch(e){settingsSay('Nicht gespeichert. '+e.message+'.',true)}
 finally{MC.busy=false;partDraw()}
}
const mcpAddress=()=>location.origin+'/mcp'
const mcpScope=own=>own?'Öffentliche Lage und eigene Daten':'Nur die öffentliche Lage'
function mcpDraw(){
 const d=MC.data
 if(!d)return h('p',{cls:'caption',text:'Wird geladen …'})
 const set=change=>mcpSend('einrichten',change).then(ok=>ok&&settingsSay('Gespeichert'))
 const row=t=>prefRow({key:'zugang '+t.id,icon:'schluessel',title:h('span',null,raw(t.name),t.mine?null:h('small',null,' · ',raw(t.person||'–'))),
  text:[T(t.own&&!d.eigene?'Zurzeit nur die öffentliche Lage, eigene Daten sind nicht freigegeben':mcpScope(t.own)),' · ',t.expired?h('span',{cls:'idle',text:'abgelaufen'}):T('gültig bis '+date(t.expires)),' · ',t.used?T('zuletzt benutzt '+stamp(t.used)):T('noch nie benutzt')],
  control:h('button',{type:'button',data:{key:'widerrufen '+t.id},'aria-label':T('Widerrufen: ')+t.name,onclick:()=>sure('Diesen Zugang widerrufen?','Das Programm, das ihn benutzt, kommt sofort nicht mehr an die Daten.','Widerrufen',()=>mcpSend('loeschen',{id:t.id}).then(ok=>ok&&settingsSay('Zugang widerrufen'))),text:'Widerrufen'})})
 return h('div',{cls:'mcpBox'},
  ME.admin?prefGroup('Für alle, nur Verwalter',
   prefRow({icon:'code',title:T('Zugang für KI-Programme'),text:T('Was ein KI-Programm liest, geht meist an dessen Anbieter. Deshalb ist der Zugang aus, bis du ihn einschaltest. Ausschalten sperrt alle Zugänge sofort.'),control:toggle(d.an,'Zugang für KI-Programme',v=>set({an:v}),MC.busy)}),
   prefRow({icon:'schild',title:T('Eigene Daten freigeben'),text:T('Erlaubt Zugänge, die auch Watchlist, Lieferanten, Maßnahmen und eigene Risiken lesen. Darin stehen Systemnamen und IP-Adressen und aus dem Risikoprofil der Name eurer Organisation, wichtige Namen und Schlüsselwörter. Ohne diese Freigabe gibt es nur öffentliche Meldungen.'),control:toggle(d.eigene,'Eigene Daten freigeben',v=>set({eigene:v}),!d.an||MC.busy)})):null,
  d.an?null:h('p',{cls:'caption',text:ME.admin?'Zurzeit ist der Zugang aus.':'Ein Verwalter hat den Zugang für KI-Programme nicht eingeschaltet.'}),
  prefGroup('Zugänge',d.rows.length?d.rows.map(row):h('p',{cls:'caption mcpNone',text:'Noch kein Zugang angelegt.'})),
  ME.lokal?null:h('p',{cls:'caption',text:'Dein Zugang ruht, wenn du dich sieben Tage lang nicht angemeldet hast. Nach der nächsten Anmeldung geht er weiter.'}),
  d.an?h('p',null,h('button',{type:'button',cls:'primary',data:{key:'zugang neu'},onclick:mcpNew,text:'+ Neuer Zugang'})):null)
}
function mcpNew(){
 const name=h('input',{maxlength:60,required:true,autocomplete:'off',placeholder:T('z. B. Claude Code auf meinem Laptop')}),error=h('p',{cls:'errorText',role:'alert'})
 const go=h('button',{type:'submit',cls:'primary',text:'Anlegen'}),days=h('select',null,[[90,'90 Tage'],[30,'30 Tage'],[365,'365 Tage']].map(([v,n])=>option(n,v))),own=h('select',null,[['',mcpScope(false)],...(MC.data.eigene?[['1',mcpScope(true)]]:[])].map(([v,n])=>option(n,v)))
 formDialog('Neuer Zugang',h('form',{cls:'aiForm',onsubmit:async e=>{
  e.preventDefault();if(go.disabled)return;go.disabled=true;error.words=''
  try{const {key}=await post('/mcp/anlegen',{name:name.value,tage:+days.value,eigene:!!own.value});mcpShow(key);mcpLoad()}catch(x){error.words=x.message;go.disabled=false}
 }},h('label',{cls:'wide'},T('Name'),name),h('label',null,T('Gültig für'),days),h('label',null,T('Darf lesen'),own),
  MC.data.eigene?h('p',{cls:'caption wide',text:'Eigene Daten nur freigeben, wenn ihr dem Anbieter des KI-Programms vertraut.'}):null,error,h('div',{cls:'flex'},go,h('button',{type:'button',onclick:closeDialog,text:'Abbrechen'}))))
 name.focus()
}
// Den Schlüssel gibt es nur hier. Danach kennt ihn auch der Server nicht mehr.
function mcpShow(key){
 const copy=(title,text)=>{const button=h('button',{type:'button',onclick:async()=>{try{await navigator.clipboard.writeText(text);button.words='Kopiert'}catch{button.words='Bitte von Hand kopieren'}},text:'Kopieren'});return [h('h3',{text:title}),h('pre',{cls:'codeBox'},raw(text)),h('p',null,button)]}
 const entry=JSON.stringify({mcpServers:{darkpulse:{type:'http',url:mcpAddress(),headers:{Authorization:'Bearer '+key}}}},null,1)
 formDialog('Zugang angelegt',h('p',{cls:'warning',text:'Der Schlüssel steht nur jetzt hier. Behandle ihn wie ein Passwort.'}),copy('Claude Code',`claude mcp add --transport http --scope user darkpulse ${mcpAddress()} --header "Authorization: Bearer ${key}"`),
  copy('Andere Programme, als JSON',entry),copy('Nur der Schlüssel',key),h('p',null,h('button',{type:'button',cls:'primary',onclick:closeDialog,text:'Fertig'})))
}

// --- Personalisierung des Servers -----------------------------------------
const M_FIELDS={seite:'mSeite',flaeche:'mFlaeche',text:'mSchrift',akzent:'mAkzent'}
const blend=(a,b,share)=>'#'+[1,3,5].map(i=>Math.round(parseInt(a.slice(i,i+2),16)*(1-share)+parseInt(b.slice(i,i+2),16)*share).toString(16).padStart(2,'0')).join('')
const readFile=file=>new Promise((done,fail)=>{const r=new FileReader();r.onload=()=>done(r.result);r.onerror=()=>fail(Error('Das Logo ließ sich nicht lesen'));r.readAsDataURL(file)})
function bindBrand(){
 let logo // undefined: unverändert, leer: entfernen, sonst Inhalt als Base64
 const colours=()=>Object.fromEntries(Object.entries(M_FIELDS).map(([k,id])=>[k,$(id).value]))
 const draw=()=>{
  const {seite,flaeche,text,akzent}=colours()
  $('mColours').hidden=!$('mOwn').checked
  SWATCH.entwurf=[seite,blend(seite,flaeche,.5),flaeche,blend(flaeche,text,.13),akzent,blend(text,flaeche,.3)]
  $('mPreview').replaceChildren(themePreview('entwurf'))
 }
 const showLogo=src=>{$('mShown').src=src||iconOf(shownTheme());$('mNoLogo').hidden=!src}
 const start=MARKE.farben?.seite?MARKE.farben:{seite:'#111315',flaeche:'#191c1f',text:'#e4e7eb',akzent:'#82a5d9'}
 $('mTitel').placeholder='DarkPulse';$('mTitel').value=MARKE.name||'';$('mText').value=MARKE.text||'';$('mOwn').checked=ownColours
 for(const [k,id] of Object.entries(M_FIELDS)){$(id).value=start[k];$(id).oninput=draw}
 $('mOwn').onchange=draw;draw();showLogo(MARKE.logo)
 $('mFile').onchange=async e=>{
  const file=e.target.files[0];$('mError').textContent=''
  if(!file)return
  if(file.size>300000){$('mError').words='Das Logo darf höchstens 300 KB groß sein';e.target.value='';return}
  try{const url=await readFile(file);logo=url.slice(url.indexOf(',')+1);showLogo(url)}catch(x){$('mError').words=x.message}
 }
 $('mNoLogo').onclick=()=>{logo='';$('mFile').value='';showLogo('')}
 // Danach neu laden: Name, Logo und Farben stecken in der Seite selbst.
 const send=async data=>{$('mError').textContent='';try{await post('/marke/speichern',data);location.reload()}catch(x){$('mError').words=x.message}}
 $('mForm').onsubmit=e=>{e.preventDefault();send({name:$('mTitel').value,text:$('mText').value,farben:$('mOwn').checked?colours():{},...(logo===undefined?{}:{logo})})}
 $('mReset').onclick=()=>sure('Personalisierung zurücksetzen?','Name, Text, Logo und Farben dieses Servers gelten danach wieder wie am Anfang.','Zurücksetzen',()=>send({name:'',text:'',farben:{},logo:''}))
}
function bindSettings(){
 for(const el of document.querySelectorAll(ME.app?'[data-server]':'[data-mac]'))el.dataset.off=''
 if(!ME.app)bindBrand()
}
