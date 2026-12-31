'use strict'
// Seite „Maßnahmen“, persönliche Briefings und Berichte.
const M={page:0,shown:0,seq:0,data:null},T_STATE={offen:['Offen','orange'],pruefung:['In Prüfung',''],arbeit:['In Bearbeitung',''],behoben:['Behoben','green'],akzeptiert:['Risiko akzeptiert','purple'],nicht:['Nicht betroffen','plain']},T_PRIO={kritisch:['Kritisch','red'],hoch:['Hoch','orange'],mittel:['Mittel','plain'],gering:['Gering','plain']},T_DUE={ueberfaellig:['Überfällig','red'],bald:['Bald fällig','orange'],vorlage:['Wiedervorlage','orange']}
const taskTags=t=>[tag(...T_STATE[t.status]),tag('Priorität '+T(T_PRIO[t.prioritaet][0]),T_PRIO[t.prioritaet][1]),t.frist?tag(...T_DUE[t.frist]):null]
const taskLine=t=>[h('button',{type:'button',cls:'linkish',data:{key:'massnahme '+t.id},onclick:()=>taskOpen(t.id)},raw(t.titel)),h('small',null,t.verantwortlich?raw(t.verantwortlich):T('Ohne Verantwortliche'),t.faellig?' · '+T('fällig '+date(t.faellig)):''),h('span',{cls:'tags'},taskTags(t))]
async function taskPage(reset){
 if(reset)M.page=0
 const token=++M.seq
 $('tkPrev').disabled=$('tkNext').disabled=true
 try{
  const d=await get('/massnahmen',{q:$('tkQ').value,status:$('tkState').value,prioritaet:$('tkPrio').value,frist:$('tkDue').value,person:$('tkWho').value,page:M.page});if(token!==M.seq||page!=='massnahmen')return
  M.shown=M.page
  if(M.page&&M.page*30>=d.total){M.page=Math.max(0,Math.ceil(d.total/30)-1);return taskPage()}
  M.data=d
  const who=$('tkWho').value;$('tkWho').replaceChildren(option('Alle Verantwortlichen',''),...d.people.map(p=>new Option(p,p)));$('tkWho').value=d.people.includes(who)?who:''
  fill('tkCards',[['Aktiv',d.active,'aktiv',''],['Überfällig',d.late,'','ueberfaellig'],['Bald fällig',d.soon,'','bald'],['Wiedervorlage',d.again,'','vorlage']].map(([name,n,state,due],i)=>h('button',{type:'button',data:{key:name},style:'--tone:var(--'+['s1','critical','serious','warning'][i]+')','aria-pressed':String($('tkState').value===state&&$('tkDue').value===due),onclick:()=>{$('tkState').value=state;$('tkDue').value=due;taskPage(true)}},h('span',{text:name}),h('strong',{text:num(n)}),h('small',{text:['offen, in Prüfung oder in Arbeit','Frist verstrichen','in den nächsten 7 Tagen','erneut prüfen'][i]}))))
  fill('tkRows',d.rows.length?lines(d.rows.map(taskLine)):none(Object.keys(d.counts).length?'Keine Maßnahme in dieser Auswahl.':'Noch keine Maßnahme angelegt. Sie entsteht hier oder direkt aus einer Meldung, Schwachstelle oder einem Risiko.'))
  $('tkTotal').words=d.total?num(M.page*30+1)+'–'+num(M.page*30+d.rows.length)+' von '+num(d.total):'Keine Treffer';$('tkPrev').disabled=!M.page;$('tkNext').disabled=(M.page+1)*30>=d.total
 }catch(e){if(token===M.seq){M.page=M.shown;$('tkPrev').disabled=!M.page;$('tkNext').disabled=false;fail(e)}}
}
async function taskOpen(id){
 const token=++dSeq
 try{const t=await get('/massnahmen',{id});if(token===dSeq)taskForm(t)}catch(e){if(token===dSeq)fail(e)}
}
// Aus einer Meldung heraus: Titel und Verknüpfung sind schon ausgefüllt.
const taskFrom=(titel,bezug,prioritaet='mittel')=>h('button',{type:'button',onclick:()=>taskForm({titel:titel.slice(0,200),prioritaet,bezug:[{...bezug,titel:bezug.titel.slice(0,400)}]}),text:'+ Maßnahme anlegen'})
function taskForm(t={}){
 const task={titel:'',beschreibung:'',status:'offen',prioritaet:'mittel',verantwortlich:'',faellig:'',wiedervorlage:'',begruendung:'',bezug:[],...t},known=task.id!=null,error=h('p',{cls:'errorText',role:'alert'})
 const input=(key,props)=>h('input',{value:task[key],oninput:e=>{task[key]=e.target.value},...props}),area=(key,rows)=>{const el=h('textarea',{rows,maxlength:key==='begruendung'?2000:4000,oninput:e=>{task[key]=e.target.value}});el.value=task[key];return el},pick=(key,list,then)=>{const el=h('select',{onchange:e=>{task[key]=e.target.value;then?.()}},Object.entries(list).map(([v,[n]])=>option(n,v)));el.value=task[key];return el}
 const why=h('label',{cls:'wide'},'Begründung',area('begruendung',3)),toggle=()=>{why.hidden=!(task.status==='akzeptiert'||task.status==='nicht'||task.begruendung);why.querySelector('textarea').required=task.status==='akzeptiert'}
 const save=async()=>{const data=Object.fromEntries(['titel','beschreibung','status','prioritaet','verantwortlich','faellig','wiedervorlage','begruendung','bezug'].map(k=>[k,task[k]]));if(known)Object.assign(data,{id:task.id,changed:task.changed});return post('/massnahmen/speichern',data)}
 const after=async()=>{pool=new Map();if(page==='massnahmen')await taskPage();else if(page==='uebersicht'&&boxes.size)drawBoard();else if(page==='briefing')personalDraw()}
 const comment=h('textarea',{rows:2,maxlength:4000,'aria-label':'Kommentar',placeholder:'Kommentar'}),people=h('datalist',{id:'taskPeople'},(M.data?.people||[]).map(p=>new Option(p,p)))
 const log=h('ul',{cls:'taskLog'},logLines(task.log||[])) // Ein Kommentar erneuert nur den Verlauf, ungespeicherte Eingaben bleiben stehen.
 formDialog(known?h('span',null,'Maßnahme '+task.id):'Neue Maßnahme',h('form',{cls:'aiForm',onsubmit:async e=>{e.preventDefault();error.words='';try{await save();if(known&&comment.value.trim())await post('/massnahmen/kommentar',{id:task.id,text:comment.value});closeDialog();await after()}catch(x){error.words=x.message}}},
  h('label',{cls:'wide'},'Titel',input('titel',{maxlength:200,required:true})),h('label',null,'Status',pick('status',T_STATE,toggle)),h('label',null,'Priorität',pick('prioritaet',T_PRIO)),h('label',null,'Verantwortlich',input('verantwortlich',{maxlength:120,list:'taskPeople'})),people,
  h('label',null,'Fälligkeit',input('faellig',{type:'date'})),h('label',null,'Wiedervorlage',input('wiedervorlage',{type:'date'})),h('label',{cls:'wide'},'Beschreibung',area('beschreibung',4)),why,
  task.bezug.length?h('div',null,h('b',{text:'Verknüpft mit'}),h('ul',null,task.bezug.map(b=>h('li',null,b.art==='cve'?cveButton(b.ref,b.titel):link(raw(b.titel),b.url))))):null,error,
  h('div',{cls:'flex'},h('button',{type:'submit',cls:'primary',text:known?'Speichern':'Anlegen'}),known&&state?.me.admin?h('button',{type:'button',onclick:()=>sure('Maßnahme löschen?','Die Maßnahme und ihr Verlauf werden endgültig gelöscht.','Löschen',()=>post('/massnahmen/loeschen',{id:task.id}).then(after).catch(fail)),text:'Löschen'}):null)),
  known?h('section',null,h('h3',{text:'Verlauf und Kommentare'}),h('form',{cls:'commentForm',onsubmit:async e=>{e.preventDefault();if(!comment.value.trim())return;try{await post('/massnahmen/kommentar',{id:task.id,text:comment.value});comment.value='';fill(log,logLines((await get('/massnahmen',{id:task.id})).log))}catch(x){error.words=x.message}}},comment,h('button',{type:'submit',text:'Kommentieren'})),
   log):null)
 toggle()
}
const logLines=list=>list.map(l=>h('li',null,h('small',null,raw(l.who),' · '+stamp(l.at)),l.kind==='kommentar'?l.text.split('\n').map(p=>h('p',null,raw(p))):l.kind==='angelegt'?h('p',{text:'Angelegt'}):h('p',null,l.text.map(([f,a,b],i)=>[i?h('br'):null,T(f)+': ',a||b?[raw(T(a)),' → ',raw(T(b))]:T('geändert')]))))

// --- Persönliche Briefings ------------------------------------------------
const PB={kind:localStorage.getItem('briefing')||'morgen',seq:0,data:null}
const briefingItem=i=>h('li',null,i.bold?h('b',null,raw(T(i.text))):raw(T(i.text)),i.detail?h('small',null,h('br'),raw(i.detail.split(' · ').map(T).join(' · '))):null,i.url?[' ',link(T(i.source||'Quelle'),i.url)]:null)
const briefingBody=b=>h('div',{cls:'briefingParts'},b.sections.map(s=>h('section',null,h('h3',{text:s.title}),s.items.length?h('ul',{cls:'points'},s.items.map(briefingItem)):h('p',{cls:'caption',text:s.empty}))))
async function personalDraw(){
 const token=++PB.seq
 try{
  const b=await get('/briefings',{art:PB.kind});if(token!==PB.seq||page!=='briefing')return
  PB.data=b
  fill('pbPick',b.kinds.map(([k,n])=>h('button',{type:'button',data:{key:k},'aria-pressed':String(k===PB.kind),onclick:()=>{PB.kind=k;localStorage.setItem('briefing',k);personalDraw()},text:n})))
  const ai=PB.kind==='morgen'&&state.ai.texts.persoenlich
  fill('pbBody',ai?h('div',{cls:'relevanceBox'},tag('KI-generiert','purple'),ai.text.split('\n').map(p=>h('p',null,raw(p))),note('Erzeugt '+stamp(ai.created)+' von einem Modell im eigenen Netz · kann Fehler enthalten')):null,briefingBody(b))
 }catch(e){if(token===PB.seq)fill('pbBody',h('p',{cls:'errorText',text:e.message}))}
}
function reportForm(){
 const b=PB.data;if(!b)return
 let kind='leitung';const boxes=new Map(),parts=h('div',{cls:'checkRow'}),span=h('select',null,[['7','7 Tage'],['30','30 Tage'],['90','90 Tage'],['365','365 Tage']].map(([v,n])=>option(n,v))),info=h('p',{cls:'caption'}),links=h('div',{cls:'flex'})
 span.value='30'
 const url=form=>'/bericht.'+form+'?'+new URLSearchParams({art:kind,tage:span.value,teile:[...boxes].filter(([,i])=>i.checked).map(([k])=>k).join(','),...(EN&&{lang:'en'})})
 const draw=()=>{info.words=['dora','nis2','iso'].includes(kind)?'Diese Vorlage ist eine Arbeitshilfe. Sie belegt weder Konformität noch eine Zertifizierung.':'';fill(links,h('a',{cls:'button primary',href:url('pdf'),text:'PDF herunterladen'}),h('a',{cls:'button',href:url('json'),text:'JSON herunterladen'}))}
 const load=()=>{const own=b.reports.find(r=>r[0]===kind)[2];boxes.clear();fill(parts,b.parts.map(([k,n])=>{const fixed=k==='daten'||k==='rahmen'&&own.includes(k),i=h('input',{type:'checkbox',checked:own.includes(k),disabled:fixed||k==='rahmen',onchange:draw});boxes.set(k,i);return h('label',{cls:'check'},i,n)}));draw()}
 const pick=h('select',{onchange:e=>{kind=e.target.value;load()}},b.reports.map(([k,n])=>option(n,k)));span.onchange=draw;load()
 formDialog('Bericht erstellen',h('div',{cls:'aiForm'},h('label',null,'Vorlage',pick),h('label',null,'Zeitraum',span),h('div',null,h('b',{text:'Abschnitte'}),parts)),info,links,h('p',{cls:'warning',text:'Berichte enthalten Vertrauliches wie eigene Risiken, Systeme und Lieferanten. Gib sie nur an Personen weiter, die das wissen dürfen.'}),
  h('h3',{text:'Tabellen für Excel (CSV)'}),h('div',{cls:'flex'},[['massnahmen','Maßnahmen'],['risiken','Eigene Risiken'],['lieferanten','Abhängigkeiten'],['verlauf','Verlauf der Stufen']].map(([k,n])=>h('a',{cls:'button',href:'/tabelle.csv?art='+k,text:n}))))
}
Object.assign(VIEWS,{
 massnahmen:async({o,tiny})=>{const d=await shared('/massnahmen',{status:'aktiv'});return tiny?big(d.active,'aktive Maßnahmen',d.late?'betroffen':''):[note(num(d.active)+' aktiv, '+num(d.late)+' überfällig'),d.rows.length?lines(d.rows.slice(0,o.anzahl).map(taskLine)):none('Keine offenen Maßnahmen.'),h('a',{href:'#massnahmen',text:'Alle Maßnahmen'})]},
 massnahmenstand:async()=>{const d=await shared('/massnahmen',{status:'aktiv'}),colors={offen:'#ffb84d',pruefung:'#6fb1ff',arbeit:'#3fd0e6',behoben:'#4fdca4',akzeptiert:'#a98bff',nicht:'#8d9bb0'},list=Object.entries(T_STATE).map(([k,[n]])=>[T(n),d.counts[k]||0,colors[k]]);return list.some(l=>l[1])?[big(d.active,'aktive Maßnahmen'),shares(list),d.late?h('p',{cls:'errorText',text:plural(d.late,'Maßnahme ist','Maßnahmen sind')+' überfällig'}):null]:none('Noch keine Maßnahme angelegt.')},
 briefing:async({o})=>{const b=await shared('/briefings',{art:o.briefing});return b.sections.map(s=>[h('h3',{text:s.title}),s.items.length?h('ul',{cls:'points'},s.items.map(briefingItem)):note(s.empty)])}
})
function bindTasks(){
 for(const id of ['tkState','tkPrio','tkDue','tkWho'])$(id).onchange=()=>taskPage(true)
 let wait;$('tkQ').oninput=()=>{clearTimeout(wait);wait=setTimeout(()=>taskPage(true),300)}
 $('tkNew').onclick=()=>taskForm();$('tkNext').onclick=()=>{M.page++;taskPage()};$('tkPrev').onclick=()=>{M.page=Math.max(0,M.page-1);taskPage()}
 $('pbReport').onclick=reportForm
 // Menüs der Navigation: öffnen unter ihrem Knopf und schließen nach der Wahl.
 for(const b of document.querySelectorAll('.navGroup'))b.onclick=()=>{const m=$(b.dataset.menu),r=b.getBoundingClientRect();if(m.matches(':popover-open'))return m.hidePopover();m.showPopover();m.style.left=Math.max(8,Math.min(innerWidth-m.offsetWidth-8,r.left))+'px';m.style.top=r.bottom+6+'px';m.querySelector('a:not([hidden])')?.focus()}
 for(const m of document.querySelectorAll('.navMenu')){const b=document.querySelector('[data-menu='+m.id+']');m.onclick=e=>{if(e.target.closest('a'))m.hidePopover()};m.ontoggle=e=>b.setAttribute('aria-expanded',String(e.newState==='open'))
  m.onkeydown=e=>{const all=[...m.querySelectorAll('a:not([hidden])')],at=all.indexOf(document.activeElement),to={ArrowDown:at+1,ArrowUp:at-1}[e.key];if(to===undefined)return;e.preventDefault();all.at(to%all.length).focus()}}
}
function navGroups(){for(const b of document.querySelectorAll('.navGroup'))b.classList.toggle('current',!!$(b.dataset.menu).querySelector('[aria-current]'))}
