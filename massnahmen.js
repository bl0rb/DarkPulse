'use strict'
// Seite „Maßnahmen“: Kennzahlen, Schnellfilter, Filter, Liste und Board. Eine einzelne Maßnahme zeigt aufgabe.js. Dazu persönliche Briefings und Berichte.
const T_STATE={offen:['Offen','orange'],arbeit:['In Bearbeitung',''],pruefung:['In Prüfung','purple'],behoben:['Behoben','green'],akzeptiert:['Risiko akzeptiert','yellow'],nicht:['Nicht betroffen','plain']},T_PRIO={kritisch:['Kritisch','red'],hoch:['Hoch','orange'],mittel:['Mittel','yellow'],gering:['Gering','plain']},T_DUE={ueberfaellig:['Überfällig','red'],bald:['Bald fällig','orange'],vorlage:['Wiedervorlage','orange']}
const T_ORIGIN={hinweis:'Hinweis',cve:'Schwachstelle',meldung:'Meldung',risiko:'Risiko',lieferant:'Lieferant',selbst:'Selbst angelegt'}
const T_QUICK={meine:['Meine Aufgaben',{status:'aktiv',zustaendig:'ich'},'tasks.assignments'],aktiv:['Alle aktiven',{status:'aktiv'}],ohne:['Ohne Zuweisung',{status:'aktiv',zustaendig:'niemand'},'tasks.assignments'],ueberfaellig:['Überfällig',{frist:'ueberfaellig'},'tasks.dueDates'],fertig:['Abgeschlossen',{status:'fertig'}],alle:['Alle',{}]}
// Spalte -> [Überschrift, Sortierung, nötige Funktion]
const T_COLUMNS={nummer:['Nummer','neu'],prioritaet:['Priorität','prioritaet','tasks.priorities'],titel:['Maßnahme','titel'],bezug:['Verknüpft mit','','tasks.links'],status:['Status','status'],verantwortlich:['Verantwortlich','','tasks.assignments'],faellig:['Fällig','faellig','tasks.dueDates'],wiedervorlage:['Wiedervorlage','','tasks.reminders'],geaendert:['Geändert','geaendert']}
const T_SORTS={dringend:'Dringendste zuerst',faellig:'Fälligkeit',prioritaet:'Priorität',titel:'Titel',status:'Status',neu:'Neueste zuerst',geaendert:'Zuletzt geändert'}
const M={page:0,shown:0,seq:0,data:null,filters:null,sort:'',down:false,view:'',more:false,all:false,busy:new Set()}
const allowedQuick=()=>Object.entries(T_QUICK).filter(([,[,,need]])=>!need||isFeatureEnabled(need))
const taskView=()=>{const views=[['liste','tasks.list'],['board','tasks.kanban']].filter(([,f])=>isFeatureEnabled(f)).map(v=>v[0]);return views.includes(M.view)?M.view:views.includes(SET.massnahmen.ansicht)?SET.massnahmen.ansicht:views[0]||'liste'}
// Nur Filter zu Angaben, die auch zu sehen sind. Sonst fehlten Zeilen ohne erkennbaren Grund.
function taskFilters(){
 M.filters??={...(allowedQuick().find(([k])=>k===SET.massnahmen.filter)?.[1][1]||T_QUICK.aktiv[1])}
 const F=M.filters,off=(key,...needs)=>{if(!needs.some(isFeatureEnabled))delete F[key]}
 off('zustaendig','tasks.assignments');off('prioritaet','tasks.priorities');off('herkunft','tasks.links');off('bezug','tasks.links')
 if(F.frist==='vorlage'?!isFeatureEnabled('tasks.reminders'):!isFeatureEnabled('tasks.dueDates'))delete F.frist
 return F
}
const sameFilter=(a,b)=>JSON.stringify(Object.entries(a).filter(x=>x[1]).sort())===JSON.stringify(Object.entries(b).filter(x=>x[1]).sort())
function setFilter(change,all){M.filters=all?{...change}:{...taskFilters(),...change};for(const k in M.filters)if(!M.filters[k])delete M.filters[k];taskPage(true)}

// --- Datum ----------------------------------------------------------------
const today=()=>new Date().toISOString().slice(0,10),daysTo=day=>Math.round((Date.parse(day)-Date.parse(today()))/864e5),inDays=n=>new Date(Date.parse(today())+n*864e5).toISOString().slice(0,10)
const nearDays=new Intl.RelativeTimeFormat(LANG,{numeric:'auto'})
// „Gestern“, „in 3 Tagen“, darüber hinaus das Datum
const relDay=day=>{const n=daysTo(day);if(Math.abs(n)>7)return date(day);const text=nearDays.format(n,'day');return text[0].toUpperCase()+text.slice(1)}
const dueText=t=>!t.faellig?null:h('span',{cls:t.frist==='ueberfaellig'?'late':t.frist==='bald'?'soon':'',title:date(t.faellig)},t.frist==='ueberfaellig'?T('Überfällig')+' · ':'',raw(relDay(t.faellig)))

// --- Seite ----------------------------------------------------------------
async function taskPage(reset){
 if(reset)M.page=0
 const token=++M.seq,view=taskView(),F=taskFilters(),size=SET.massnahmen.anzahl
 $('tkPrev').disabled=$('tkNext').disabled=true
 try{
  const params=Object.fromEntries(Object.entries({q:$('tkQ').value,...F}).filter(([,v])=>v))
  const d=await get('/massnahmen',view==='board'?{...params,ansicht:'board',...(M.all&&{alle:1})}:{...params,sort:M.sort||SET.massnahmen.sortierung,...(M.down&&{ab:1}),anzahl:size,page:M.page});if(token!==M.seq||page!=='massnahmen')return
  M.shown=M.page
  if(view==='liste'&&M.page&&M.page*size>=d.total){M.page=Math.max(0,Math.ceil(d.total/size)-1);return taskPage()}
  M.data=d;knowPeople(d);taskDraw()
 }catch(e){if(token===M.seq){M.page=M.shown;$('tkPrev').disabled=!M.page;$('tkNext').disabled=false;fail(e)}}
}
function taskDraw(){
 const d=M.data,view=taskView(),F=taskFilters(),board=view==='board',size=SET.massnahmen.anzahl
 const cards=[['Aktiv',d.active,{status:'aktiv'},'s1','offen, in Arbeit oder in Prüfung'],['Überfällig',d.late,{frist:'ueberfaellig'},'critical','Frist verstrichen','tasks.dueDates'],['Bald fällig',d.soon,{frist:'bald'},'serious','in den nächsten 7 Tagen','tasks.dueDates'],['Wiedervorlage',d.again,{frist:'vorlage'},'warning','erneut prüfen','tasks.reminders']]
 if(isFeatureEnabled('tasks.metrics'))fill('tkCards',cards.filter(c=>!c[5]||isFeatureEnabled(c[5])).map(([name,n,filter,color,info])=>h('button',{type:'button',data:{key:name},style:'--tone:var(--'+color+')','aria-pressed':String(sameFilter(F,filter)),onclick:()=>setFilter(sameFilter(F,filter)?{}:filter,true)},h('span',{text:name}),h('strong',{text:num(n)}),h('small',{text:info}))))
 // Im Board steht jeder Status in seiner Spalte. Schnellfilter, die nur nach dem Status gehen, ergeben dort nichts.
 if(isFeatureEnabled('tasks.quickFilters')){
  const bare=f=>board?Object.fromEntries(Object.entries(f).filter(([k])=>k!=='status')):f,count={meine:d.mine,aktiv:d.active,ohne:d.nobody,ueberfaellig:d.late}
  fill('tkQuick',allowedQuick().filter(([k])=>!board||!['aktiv','fertig'].includes(k)).map(([k,[name,filter]])=>h('button',{type:'button',data:{key:'schnell '+k},'aria-pressed':String(sameFilter(bare(F),bare(filter))),onclick:()=>setFilter(filter,true)},T(name),count[k]?h('small',{text:num(count[k])}):null)))
 }
 const views=[['liste','Liste','liste','tasks.list'],['board','Board','spalten','tasks.kanban']].filter(v=>isFeatureEnabled(v[3]))
 $('tkView').hidden=views.length<2
 fill('tkView',views.length<2?null:views.map(([k,name,icon])=>h('button',{type:'button',data:{key:'ansicht '+k},'aria-pressed':String(view===k),onclick:()=>{M.view=k;taskPage(true);changeSettings('massnahmen',{ansicht:k})}},shape(icon),T(name))))
 filterDraw(F,board)
 $('tkList').hidden=board;$('tkBoard').hidden=!board
 if(board)return boardDraw(d)
 fill('tkBoard')
 fill('tkRows',d.rows.length?taskTable(d.rows):h('div',{cls:'pad'},none(Object.keys(d.counts).length?'Keine Maßnahme in dieser Auswahl.':'Noch keine Maßnahme angelegt. Sie entsteht hier oder direkt aus einem Hinweis, einer Meldung, einer Schwachstelle oder einem Risiko.')))
 $('tkTotal').words=d.total?num(M.page*size+1)+'–'+num(M.page*size+d.rows.length)+' von '+num(d.total):'Keine Treffer';$('tkPrev').disabled=!M.page;$('tkNext').disabled=(M.page+1)*size>=d.total
}
const whoName=v=>v==='ich'?T('Ich'):v==='niemand'?T('Niemand'):v.startsWith('k:')?PEOPLE.konten.find(k=>k[0]===v.slice(2))?.[1]||T('Unbekannt'):v.slice(2)
function filterDraw(F,board){
 const on=isFeatureEnabled('tasks.filters'),pick=(key,label,list,need)=>{
  if(need&&!isFeatureEnabled(need))return null
  const el=h('select',{data:{key:'filter '+key},onchange:e=>setFilter({[key]:e.target.value})},list.map(([v,n,own])=>own?new Option(n,v):option(n,v)));el.value=F[key]||'';return h('label',null,T(label),el)
 }
 $('tkFilters').hidden=!on||!M.more;$('tkMore').setAttribute('aria-expanded',String(M.more))
 if(on&&M.more)fill('tkFilters',board?null:pick('status','Status',[['','Jeder Status'],['aktiv','Alle aktiven'],['fertig','Alle abgeschlossenen'],...Object.entries(T_STATE).map(([v,[n]])=>[v,n])]),pick('prioritaet','Priorität',[['','Jede Priorität'],...Object.entries(T_PRIO).map(([v,[n]])=>[v,n])],'tasks.priorities'),
  pick('zustaendig','Verantwortlich',[['','Alle Verantwortlichen'],['ich','Ich'],['niemand','Niemand'],...PEOPLE.konten.filter(k=>k[0]!==PEOPLE.ich).map(([k,n])=>['k:'+k,n,true]),...PEOPLE.others.map(n=>['n:'+n,n,true])],'tasks.assignments'),
  pick('frist','Fälligkeit',[['','Jede Frist'],...(isFeatureEnabled('tasks.dueDates')?[['ueberfaellig','Überfällig'],['bald','Bald fällig'],['ohne','Ohne Frist']]:[]),...(isFeatureEnabled('tasks.reminders')?[['vorlage','Wiedervorlage']]:[])],isFeatureEnabled('tasks.dueDates')?'':'tasks.reminders'),
  pick('herkunft','Herkunft',[['','Jede Herkunft'],...Object.entries(T_ORIGIN)],'tasks.links'),
  isFeatureEnabled('tasks.links')?h('label',null,T('Verknüpfung'),h('input',{type:'search',maxlength:100,value:F.bezug||'',placeholder:'CVE oder Titel …',data:{key:'filter bezug'},onchange:e=>setFilter({bezug:e.target.value.trim()})})):null)
 // Was gerade filtert, steht immer da und lässt sich einzeln aufheben.
 const text={status:v=>v==='aktiv'?'Alle aktiven':v==='fertig'?'Alle abgeschlossenen':T_STATE[v][0],prioritaet:v=>T_PRIO[v][0],frist:v=>v==='ohne'?'Ohne Frist':T_DUE[v][0],herkunft:v=>T_ORIGIN[v]},name={status:'Status',prioritaet:'Priorität',frist:'Frist',herkunft:'Herkunft',zustaendig:'Verantwortlich',bezug:'Verknüpfung'}
 const active=Object.entries(F).filter(([k,v])=>v&&!(board&&k==='status')),q=$('tkQ').value.trim(),plain=!q&&(sameFilter(F,T_QUICK.aktiv[1])||!active.length)
 fill('tkActive',plain?null:[active.map(([k,v])=>{const shown=T(name[k])+': '+(k==='zustaendig'?whoName(v):k==='bezug'?v:T(text[k](v)));return h('button',{type:'button',cls:'chip',data:{key:'weg '+k},'aria-label':T('Filter aufheben: ')+shown,onclick:()=>setFilter({[k]:''})},raw(shown),h('span',{'aria-hidden':'true',text:' ✕'}))}),
  q?h('button',{type:'button',cls:'chip',data:{key:'weg q'},onclick:()=>{$('tkQ').value='';taskPage(true)}},raw(T('Suche: ')+q),h('span',{'aria-hidden':'true',text:' ✕'})):null,h('button',{type:'button',cls:'quiet',data:{key:'weg-alle'},onclick:()=>{$('tkQ').value='';setFilter(board?{}:T_QUICK.aktiv[1],true)},text:'Filter zurücksetzen'})])
}

// --- Liste ----------------------------------------------------------------
const columnsShown=()=>SET.massnahmen.spalten.filter(c=>T_COLUMNS[c]&&(!T_COLUMNS[c][2]||isFeatureEnabled(T_COLUMNS[c][2])))
function taskTable(rows){
 const shown=columnsShown(),edit=isFeatureEnabled('tasks.inlineEditing'),sort=M.sort||SET.massnahmen.sortierung
 const cell={
  nummer:t=>num(t.id),prioritaet:t=>tag(...T_PRIO[t.prioritaet]),titel:t=>h('button',{type:'button',cls:'linkish',data:{key:'massnahme '+t.id},onclick:()=>taskOpen(t.id)},raw(t.titel)),
  bezug:t=>t.bezug.length?h('span',{cls:'refs',title:t.bezug.map(b=>b.titel).join('\n')},h('small',null,T(T_ORIGIN[t.bezug[0].art])+': '),raw(t.bezug[0].art==='cve'?t.bezug[0].ref:t.bezug[0].titel),t.bezug.length>1?' +'+(t.bezug.length-1):''):h('small',{text:'–'}),
  status:t=>edit?statusSelect(t):tag(...T_STATE[t.status]),
  verantwortlich:t=>edit?personSelect(t,who=>taskSet(t,who),{key:'person '+t.id,label:'Verantwortlich für '+t.titel}):t.verantwortlich?raw(t.verantwortlich):h('small',{text:'Niemand'}),
  faellig:t=>dueText(t)||h('small',{text:'–'}),wiedervorlage:t=>t.wiedervorlage?h('span',{title:date(t.wiedervorlage),cls:t.wieder?'soon':''},raw(relDay(t.wiedervorlage))):h('small',{text:'–'}),geaendert:t=>h('small',{text:stamp(t.changed.split(' ')[0])})
 }
 return h('table',null,h('thead',null,h('tr',null,shown.map(c=>{const [name,by]=T_COLUMNS[c],on=by&&sort===by;return h('th',{scope:'col','aria-sort':on?(M.down!==['neu','geaendert'].includes(by)?'descending':'ascending'):null},by?h('button',{type:'button',data:{key:'sort '+c},onclick:()=>{M.down=on?!M.down:false;M.sort=by;taskPage(true)}},T(name),on?h('span',{'aria-hidden':'true',text:M.down!==['neu','geaendert'].includes(by)?'↓':'↑'}):null):T(name))}),h('th',null,h('span',{cls:'sr',text:'Aktionen'})))),
  h('tbody',null,rows.map(t=>h('tr',{cls:TK.task?.id===t.id?'open':'',data:{task:t.id}},shown.map(c=>h('td',{cls:c==='titel'?'name':c==='nummer'?'num':''},cell[c](t))),h('td',{cls:'acts'},moreButton(t))))))
}
const moreButton=t=>h('button',{type:'button',cls:'iconButton quiet',data:{key:'mehr '+t.id},'aria-haspopup':'menu','aria-label':'Aktionen: '+t.titel,title:'Aktionen',onclick:e=>menu(e.currentTarget,taskMenu(t)),text:'⋯'})
function statusSelect(t){
 const el=h('select',{'aria-label':'Status von '+t.titel,data:{key:'status '+t.id},onchange:e=>taskMove(t,e.target.value,()=>{el.value=t.status})},Object.entries(T_STATE).map(([v,[n]])=>option(n,v)))
 el.value=t.status;return el
}
// Eine Angabe direkt ändern. Mitgeschickt wird nur sie, der Rest der Maßnahme bleibt unberührt.
async function taskSet(t,change,undo){
 if(M.busy.has(t.id))return
 M.busy.add(t.id)
 try{const d=await post('/massnahmen/speichern',{id:t.id,changed:t.changed,...change});Object.assign(t,change,{changed:d.changed});await taskChanged(t.id);return true}
 catch(e){undo?.();toast('Nicht gespeichert. '+e.message+'.',{bad:true});if(e.status===409)taskPage()}
 finally{M.busy.delete(t.id)}
}
// Entscheidungen brauchen eine Begründung oder bieten sie an. Danach fragt die Maßnahme selbst.
function taskMove(t,status,undo){
 if(status===t.status)return
 if(status==='akzeptiert'||status==='nicht'){undo?.();return taskOpen(t.id,{decide:status})}
 return taskSet(t,{status},undo)
}

// --- Board ----------------------------------------------------------------
const LANES=['offen','arbeit','pruefung','behoben']
let dragged=null
function boardDraw(d){
 const card=t=>h('li',{cls:'card',draggable:'true',data:{task:t.id},ondragstart:e=>{dragged=t;e.dataTransfer.effectAllowed='move';e.dataTransfer.setData('text/plain',String(t.id));e.currentTarget.classList.add('moving')},ondragend:e=>{dragged=null;e.currentTarget.classList.remove('moving');for(const l of $('tkBoard').querySelectorAll('.over'))l.classList.remove('over')},
   // Tastatur: mit Alt und den Pfeiltasten eine Spalte weiter. Dasselbe steht im Menü der Karte.
   onkeydown:e=>{const to=LANES[LANES.indexOf(t.status)+({ArrowLeft:-1,ArrowRight:1}[e.key]||0)];if(e.altKey&&to&&to!==t.status){e.preventDefault();boardMove(t,to)}}},
  h('div',{cls:'cardTop'},h('button',{type:'button',cls:'linkish',data:{key:'massnahme '+t.id},onclick:()=>taskOpen(t.id)},raw(t.titel)),h('button',{type:'button',cls:'iconButton quiet',data:{key:'mehr '+t.id},'aria-haspopup':'menu','aria-label':'Aktionen: '+t.titel,title:'Aktionen',onclick:e=>menu(e.currentTarget,[...LANES.filter(s=>s!==t.status).map(s=>['Verschieben nach „'+T(T_STATE[s][0])+'“',()=>boardMove(t,s)]),...taskMenu(t).filter(m=>!m[3])]),text:'⋯'})),
  h('div',{cls:'cardFoot'},isFeatureEnabled('tasks.priorities')?tag(...T_PRIO[t.prioritaet]):null,isFeatureEnabled('tasks.dueDates')?dueText(t):null,isFeatureEnabled('tasks.assignments')?h('span',null,t.verantwortlich?raw(t.verantwortlich):T('Niemand')):null,isFeatureEnabled('tasks.links')&&t.bezug.length?h('span',{title:t.bezug.map(b=>b.titel).join('\n')},raw(t.bezug[0].art==='cve'?t.bezug[0].ref:T(T_ORIGIN[t.bezug[0].art]))):null))
 fill('tkBoard',h('div',{cls:'kanban'},d.spalten.map(({status,total,rows})=>h('section',{cls:'lane',data:{lane:status},'aria-label':T(T_STATE[status][0])+', '+num(total),ondragover:e=>{if(dragged&&dragged.status!==status){e.preventDefault();e.currentTarget.classList.add('over')}},ondragleave:e=>{if(!e.currentTarget.contains(e.relatedTarget))e.currentTarget.classList.remove('over')},ondrop:e=>{e.preventDefault();if(dragged)boardMove(dragged,status)}},
   h('h2',null,T(T_STATE[status][0]),h('small',{text:num(total)})),h('ul',null,rows.length?rows.map(card):h('li',{cls:'empty',text:'Keine Karten'})),rows.length<total?h('button',{type:'button',cls:'quiet',data:{key:'alle-behoben'},onclick:()=>{M.all=true;taskPage()},text:'Alle '+num(total)+' anzeigen'}):null))),
  // „Akzeptiert“ und „Nicht betroffen“ sind Entscheidungen und kein Schritt der Bearbeitung.
  h('div',{cls:'decisions'},h('span',{text:'Entscheidungen:'}),d.entscheidungen.map(({status:s,total,rows})=>h('details',null,h('summary',null,T(T_STATE[s][0])+' ',h('small',{text:num(total)})),rows.length?lines(rows.map(taskLine)):none('Keine Karten'),rows.length<total?h('button',{type:'button',cls:'quiet',data:{key:'alle-'+s},onclick:()=>{M.all=true;taskPage()},text:'Alle '+num(total)+' anzeigen'}):null))),h('p',{cls:'caption',text:'Karten lassen sich ziehen. Mit der Tastatur geht es über das Menü der Karte oder mit Alt und den Pfeiltasten.'}))
}
// Erst verschieben, dann speichern. Lehnt der Server ab, liegt die Karte wieder am alten Platz.
async function boardMove(t,status){
 if(M.busy.has(t.id)||t.status===status)return
 const before=copyOf(M.data.spalten),lane=s=>M.data.spalten.find(l=>l.status===s),from=lane(t.status),to=lane(status),moved={...t,status}
 from.rows=from.rows.filter(r=>r.id!==t.id);from.total--;to.rows=[moved,...to.rows];to.total++
 boardDraw(M.data);say2(T('Verschoben nach')+' '+T(T_STATE[status][0]))
 M.busy.add(t.id)
 try{await post('/massnahmen/speichern',{id:t.id,changed:t.changed,status});M.busy.delete(t.id);await taskChanged(t.id)}
 catch(e){M.busy.delete(t.id);M.data.spalten=before;boardDraw(M.data);toast('Nicht verschoben. '+e.message+'.',{bad:true});if(e.status===409)taskPage()}
}
const say2=text=>{$('tkSay').textContent=text}

// --- Persönliche Briefings ------------------------------------------------
const PB={kind:localStorage.getItem('briefing')||'morgen',seq:0,data:null}
const briefingItem=i=>h('li',null,i.bold?h('b',null,raw(T(i.text))):raw(T(i.text)),i.detail?h('small',null,h('br'),raw(i.detail.split(' · ').map(T).join(' · '))):null,i.url?[' ',link(T(i.source||'Quelle'),i.url)]:null)
// Abschnitte zu ausgeschalteten Modulen fallen weg.
const PB_NEEDS={risiken:'riskProfile',massnahmen:'tasks',akzeptiert:'tasks',schwachstellen:'advice',neu:'watchlist',lieferanten:'supplyChain.own',abhaengigkeiten:'supplyChain.dependencies',branche:'sectorRadar',verlauf:'history'},briefingSections=b=>b.sections.filter(s=>!PB_NEEDS[s.key]||isFeatureEnabled(PB_NEEDS[s.key]))
const briefingBody=b=>h('div',{cls:'briefingParts'},briefingSections(b).map(s=>h('section',null,h('h3',{text:s.title}),s.items.length?h('ul',{cls:'points'},s.items.map(briefingItem)):h('p',{cls:'caption',text:s.empty}))))
async function personalDraw(){
 const token=++PB.seq
 try{
  const b=await get('/briefings',{art:PB.kind});if(token!==PB.seq||page!=='briefing')return
  PB.data=b
  fill('pbPick',b.kinds.filter(([k])=>!PB_NEEDS[k]||isFeatureEnabled(PB_NEEDS[k])).map(([k,n])=>h('button',{type:'button',data:{key:k},'aria-pressed':String(k===PB.kind),onclick:()=>{PB.kind=k;localStorage.setItem('briefing',k);personalDraw()},text:n})))
  const ai=PB.kind==='morgen'&&isFeatureEnabled('ai.briefing')&&state.ai.texts.persoenlich
  fill('pbBody',ai?h('div',{cls:'relevanceBox'},tag('KI-generiert','purple'),ai.text.split('\n').map(p=>h('p',null,raw(p))),note('Erzeugt '+stamp(ai.created)+' von einem Modell im eigenen Netz · kann Fehler enthalten'),state.me.admin?h('p',{cls:'caption'},promptLink('persoenlich')):null):null,briefingBody(b))
 }catch(e){if(token===PB.seq)fill('pbBody',h('p',{cls:'errorText',text:e.message}))}
}
async function reportForm(){
 let b=PB.data
 if(!b)try{b=await get('/briefings',{art:'morgen'})}catch(e){return fail(e)}
 const pdfs=isFeatureEnabled('reports.pdf'),tables=isFeatureEnabled('reports.csv')
 let kind='leitung';const boxes=new Map(),parts=h('div',{cls:'checkRow'}),span=h('select',null,[['7','7 Tage'],['30','30 Tage'],['90','90 Tage'],['365','365 Tage']].map(([v,n])=>option(n,v))),info=h('p',{cls:'caption'}),links=h('div',{cls:'flex'})
 span.value='30'
 const url=form=>'/bericht.'+form+'?'+new URLSearchParams({art:kind,tage:span.value,teile:[...boxes].filter(([,i])=>i.checked).map(([k])=>k).join(','),...(EN&&{lang:'en'})})
 const draw=()=>{info.words=['dora','nis2','iso'].includes(kind)?'Diese Vorlage ist eine Arbeitshilfe. Sie belegt weder Konformität noch eine Zertifizierung.':'';fill(links,pdfs?h('a',{cls:'button primary',href:url('pdf'),text:'PDF herunterladen'}):null,h('a',{cls:'button',href:url('json'),text:'JSON herunterladen'}))}
 const load=()=>{const own=b.reports.find(r=>r[0]===kind)[2];boxes.clear();fill(parts,b.parts.map(([k,n])=>{const fixed=k==='daten'||k==='rahmen'&&own.includes(k),i=h('input',{type:'checkbox',checked:own.includes(k),disabled:fixed||k==='rahmen',onchange:draw});boxes.set(k,i);return h('label',{cls:'check'},i,n)}));draw()}
 const pick=h('select',{onchange:e=>{kind=e.target.value;load()}},b.reports.map(([k,n])=>option(n,k)));span.onchange=draw;load()
 formDialog('Bericht erstellen',h('div',{cls:'aiForm'},h('label',null,'Vorlage',pick),h('label',null,'Zeitraum',span),h('div',null,h('b',{text:'Abschnitte'}),parts)),info,links,h('p',{cls:'warning',text:'Berichte enthalten Vertrauliches wie eigene Risiken, Systeme und Lieferanten. Gib sie nur an Personen weiter, die das wissen dürfen.'}),
  tables?[h('h3',{text:'Tabellen für Excel (CSV)'}),h('div',{cls:'flex'},[['massnahmen','Maßnahmen','tasks'],['risiken','Eigene Risiken','riskProfile'],['lieferanten','Abhängigkeiten','supplyChain.dependencies'],['verlauf','Verlauf der Stufen','history']].filter(([k,,f])=>isFeatureEnabled(f)&&(k!=='lieferanten'||ME.admin)).map(([k,n])=>h('a',{cls:'button',href:'/tabelle.csv?art='+k,text:n})))]:null)
}
Object.assign(VIEWS,{
 massnahmen:async({o,tiny})=>{const d=await shared('/massnahmen',{status:'aktiv'});return tiny?big(d.active,'aktive Maßnahmen',d.late?'betroffen':''):[note(num(d.active)+' aktiv, '+num(d.late)+' überfällig'),d.rows.length?lines(d.rows.slice(0,o.anzahl).map(taskLine)):none('Keine offenen Maßnahmen.'),pageLink('massnahmen','Alle Maßnahmen')]},
 massnahmenstand:async()=>{const d=await shared('/massnahmen',{status:'aktiv'}),colors={offen:'var(--serious)',arbeit:'var(--info)',pruefung:'var(--t-violet)',behoben:'var(--good)',akzeptiert:'var(--warning)',nicht:'var(--idle)'},list=Object.entries(T_STATE).map(([k,[n]])=>[T(n),d.counts[k]||0,colors[k]]);return list.some(l=>l[1])?[big(d.active,'aktive Maßnahmen'),shares(list),d.late?h('p',{cls:'errorText',text:plural(d.late,'Maßnahme ist','Maßnahmen sind')+' überfällig'}):null]:none('Noch keine Maßnahme angelegt.')},
 briefing:async({o})=>{const b=await shared('/briefings',{art:o.briefing});return briefingSections(b).map(s=>[h('h3',{text:s.title}),s.items.length?h('ul',{cls:'points'},s.items.map(briefingItem)):note(s.empty)])}
})
function bindTasks(){
 let wait;$('tkQ').oninput=()=>{clearTimeout(wait);wait=setTimeout(()=>taskPage(true),300)}
 $('tkNew').onclick=()=>newTask();$('tkMore').onclick=()=>{M.more=!M.more;if(M.data)filterDraw(taskFilters(),taskView()==='board')}
 $('tkNext').onclick=()=>{M.page++;taskPage()};$('tkPrev').onclick=()=>{M.page=Math.max(0,M.page-1);taskPage()}
 for(const b of document.querySelectorAll('[data-report]'))b.onclick=reportForm
 bindTask()
}
