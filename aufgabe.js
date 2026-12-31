'use strict'
// Eine einzelne Maßnahme: Schnellerfassung, Detailansicht, Schritte der Bearbeitung und die Anzeige an Meldung, CVE, Hinweis und Risiko.
// Gespeichert werden immer nur geänderte Angaben. Was gerade ausgeblendet ist, bleibt deshalb unberührt.
const TK={task:null,draft:{},seq:0,opener:'',decide:'',ask:null,links:null,linkSeq:0}
let PEOPLE={ich:'',konten:[],others:[]}
const knowPeople=d=>{if(d.konten)PEOPLE={ich:d.ich,konten:d.konten,others:d.others||PEOPLE.others}}

// Kurzform für Dashboard und Listen
// Frist und Wiedervorlage können zugleich anstehen.
const dueTags=t=>[t.frist&&t.frist!=='vorlage'&&isFeatureEnabled('tasks.dueDates')?tag(...T_DUE[t.frist]):null,t.wieder&&isFeatureEnabled('tasks.reminders')?tag(...T_DUE.vorlage):null]
const taskTags=t=>[tag(...T_STATE[t.status]),isFeatureEnabled('tasks.priorities')?tag('Priorität '+T(T_PRIO[t.prioritaet][0]),T_PRIO[t.prioritaet][1]):null,dueTags(t)]
const taskLine=t=>[h('button',{type:'button',cls:'linkish',data:{key:'massnahme '+t.id},onclick:()=>taskOpen(t.id)},raw(t.titel)),h('small',null,isFeatureEnabled('tasks.assignments')?(t.verantwortlich?raw(t.verantwortlich):T('Ohne Verantwortliche')):'',t.faellig&&isFeatureEnabled('tasks.dueDates')?[' · ',dueText(t)]:''),h('span',{cls:'tags'},taskTags(t))]

// --- Person ---------------------------------------------------------------
// Konten haben eine feste Kennung. Freie Namen, etwa eines Dienstleisters, bleiben möglich, zählen aber nie als „Meine Aufgaben“.
function personSelect(t,set,{key='',label}={}){
 const box=h('span'),now=t.person?'k:'+t.person:t.verantwortlich?'n:'+t.verantwortlich:''
 const draw=()=>{
  const el=h('select',{'aria-label':label,data:key?{key}:null,onchange:e=>{
    const v=e.target.value
    if(v==='+')return write()
    set(v.startsWith('k:')?{person:v.slice(2),verantwortlich:PEOPLE.konten.find(k=>k[0]===v.slice(2))[1]}:{person:'',verantwortlich:v.slice(2)})
   }},option('Niemand',''),PEOPLE.konten.map(([id,n])=>new Option(id===PEOPLE.ich?T('Ich')+' ('+n+')':n,'k:'+id)),[...new Set([...PEOPLE.others,...(now.startsWith('n:')?[now.slice(2)]:[])])].map(n=>new Option(n,'n:'+n)),option('Andere Person …','+'))
  if(now.startsWith('k:')&&!PEOPLE.konten.some(k=>k[0]===t.person))el.append(new Option(t.verantwortlich,now))
  el.value=now;fill(box,el)
 }
 const write=()=>{
  const input=h('input',{maxlength:120,placeholder:'Name eintragen','aria-label':label||'Name',onchange:e=>{const name=e.target.value.trim();if(name)set({person:'',verantwortlich:name})},onblur:e=>{if(!e.target.value.trim())draw()}})
  fill(box,input);input.focus()
 }
 draw();return box
}

// Beim Tippen gilt schon die erste Ziffer des Jahres als Datum, etwa im Jahr 0002. „min“ hält solche Zwischenstände draußen.
// Safari und die macOS-App zeigen in einem leeren Datumsfeld den heutigen Tag. „leer“ blendet ihn aus, sonst sähe eine fehlende Frist wie gesetzt aus.
function dayInput(value,set,more={}){
 const mark=()=>el.classList.toggle('leer',!el.value),el=h('input',{type:'date',min:'2000-01-01',value,...more,oninput:()=>mark(),onchange:e=>{mark();if(e.target.checkValidity())set(e.target.value)}})
 mark();return el
}

// --- Schnellerfassung -----------------------------------------------------
const DUE_PICKS=[['Heute',0],['Morgen',1],['In 3 Tagen',3],['In 7 Tagen',7]]
function duePick(value,set){
 // Das Datumsfeld bleibt stehen. Neu gezeichnet verlöre es mitten im Tippen den Fokus und die Eingabe.
 const input=dayInput(value,v=>pick(v),{'aria-label':'Anderes Datum'})
 const buttons=[...DUE_PICKS.map(([name,n])=>[name,'frist'+n,()=>inDays(n)]),['Keine Frist','ohne frist',()=>'']].map(([name,key,day])=>[h('button',{type:'button',data:{key},onclick:()=>{input.value=day();input.classList.toggle('leer',!input.value);pick(day())},text:name}),day])
 const mark=()=>{for(const [button,day] of buttons)button.setAttribute('aria-pressed',String(value===day()))},pick=v=>{value=v;set(v);mark()}
 mark();return h('div',{cls:'duePick',role:'group','aria-label':'Fälligkeit'},buttons.map(b=>b[0]),input)
}
// Im Formular führt eine CVE nach außen. Ihre Ansicht ersetzte sonst das Formular samt allem, was schon eingetragen ist.
const linkRow=(b,drop,form)=>h('li',null,tag(T_ORIGIN[b.art],'plain'),b.art==='cve'&&isFeatureEnabled('cves')&&!form&&inPanel()?cveButton(b.ref,b.ref+(b.titel&&b.titel!==b.ref?': '+b.titel:'')):link(raw(b.titel),b.url),drop?h('button',{type:'button',cls:'iconButton quiet','aria-label':'Verknüpfung entfernen: '+b.titel,onclick:drop,text:'✕'}):null)
// Weitere Verknüpfung: eine CVE-Nummer oder eine https-Adresse
function linkInput(add){
 const error=h('small',{cls:'errorText',role:'alert'}),input=h('input',{maxlength:400,placeholder:'CVE-2026-1234 oder https://…','aria-label':'Verknüpfung hinzufügen',onkeydown:e=>{if(e.key==='Enter'){e.preventDefault();go()}}})
 const go=()=>{
  const v=input.value.trim(),id=v.toUpperCase();error.words=''
  if(/^CVE-\d{4}-\d{4,}$/.test(id))add({art:'cve',ref:id,titel:id,url:'https://nvd.nist.gov/vuln/detail/'+id})
  else if(/^https:\/\/[^\s/]+/.test(v))add({art:'meldung',ref:v,titel:v,url:v})
  else return void(error.words='Bitte eine CVE-Nummer oder eine https-Adresse eintragen.')
  input.value=''
 }
 return h('div',null,h('div',{cls:'inlineForm'},input,h('button',{type:'button',onclick:go,text:'Hinzufügen'})),error)
}
async function newTask(preset={}){
 TK.seq++ // Eine Maßnahme, die gerade noch lädt, darf dieses Formular nicht mehr verdrängen.
 // Aus einer Meldung heraus kehrt die Ansicht danach dorthin zurück.
 const back=$('detail').open?{nodes:[...$('info').childNodes],scroll:$('detail').scrollTop}:null,mark=back&&dSeq
 if(!PEOPLE.konten.length)try{knowPeople(await get('/massnahmen',{anzahl:15}))}catch(e){return fail(e)}
 if(back&&mark!==dSeq)return
 const task={titel:'',prioritaet:'mittel',verantwortlich:'',person:'',faellig:'',beschreibung:'',wiedervorlage:'',empfehlung:'',bezug:[],...preset}
 task.titel=task.titel.slice(0,200)
 const on=k=>isFeatureEnabled('tasks.'+k),error=h('p',{cls:'errorText',role:'alert'}),same=h('div'),links=h('div'),title=h('input',{value:task.titel,maxlength:200,required:true,oninput:e=>{task.titel=e.target.value;twice(false)}})
 const area=(key,rows,limit)=>{const el=h('textarea',{rows,maxlength:limit,oninput:e=>{task[key]=e.target.value}});el.value=task[key];return el}
 const prio=h('select',{onchange:e=>{task.prioritaet=e.target.value}},Object.entries(T_PRIO).map(([v,[n]])=>option(n,v)));prio.value=task.prioritaet
 const save=h('button',{type:'submit',cls:'primary',text:'Anlegen'})
 let doppelt=false
 const twice=on=>{doppelt=on;save.words=on?'Trotzdem anlegen':'Anlegen';if(!on)fill(same)}
 const drawLinks=()=>fill(links,task.bezug.length?h('ul',{cls:'linkList'},task.bezug.map((b,i)=>linkRow(b,()=>{task.bezug=task.bezug.filter((_,k)=>k!==i);drawLinks()},true))):null)
 const leave=()=>{if(back&&$('detail').open){dSeq++;$('info').replaceChildren(...back.nodes);$('detail').setAttribute('closedby','any');$('detail').scrollTop=back.scroll;refreshHere()}else closeDialog()}
 drawLinks()
 formDialog('Neue Maßnahme',h('form',{cls:'aiForm',onsubmit:async e=>{
   e.preventDefault();if(save.disabled)return
   error.words='';save.disabled=true
   try{
    const {id}=await post('/massnahmen/speichern',{...task,...(doppelt&&{doppelt})})
    leave();await taskChanged();toast('Maßnahme angelegt',{action:'Öffnen',run:()=>taskOpen(id)})
   }catch(x){
    if(x.status===409&&x.data?.vorhanden){
     twice(true)
     fill(same,h('div',{cls:'warning',role:'alert'},h('p',{text:'Dazu läuft schon etwas:'}),h('ul',{cls:'linkList'},x.data.vorhanden.map(t=>h('li',null,h('button',{type:'button',cls:'linkish',onclick:()=>{closeDialog();taskOpen(t.id)}},raw(t.titel)),tag(...T_STATE[t.status]))))))
    }else error.words=x.message
   }finally{save.disabled=false}
  }},h('label',{cls:'wide'},T('Titel'),title),on('priorities')?h('label',null,T('Priorität'),prio):null,
  on('assignments')?h('label',null,T('Verantwortlich'),personSelect(task,who=>Object.assign(task,who),{label:'Verantwortlich'})):null,
  on('dueDates')?h('div',null,h('small',{text:'Fälligkeit'}),duePick(task.faellig,v=>{task.faellig=v})):null,
  on('links')&&task.bezug.length?h('div',null,h('small',{text:'Verknüpfte Quelle'}),links):null,
  h('div',null,h('details',null,h('summary',{text:'Weitere Angaben'}),h('div',{cls:'aiForm'},h('label',{cls:'wide'},T('Beschreibung'),area('beschreibung',4,4000)),on('recommendations')?h('label',{cls:'wide'},T('Handlungsempfehlung'),area('empfehlung',3,2000)):null,
   on('reminders')?h('label',null,T('Wiedervorlage'),dayInput(task.wiedervorlage,v=>{task.wiedervorlage=v})):null,on('links')?h('div',null,task.bezug.length?null:links,h('small',{text:'Weitere Verknüpfung'}),linkInput(b=>{task.bezug=[...task.bezug,b];drawLinks()})):null))),
  same,error,h('div',{cls:'flex'},save,h('button',{type:'button',onclick:leave,text:back?'Zurück':'Abbrechen'}))))
 title.focus();title.select()
}

// --- Detailansicht --------------------------------------------------------
const taskEl=()=>$('task'),inPanel=()=>isFeatureEnabled('tasks.detailPanel'),draftDirty=()=>!!TK.task&&Object.keys(TK.draft).length>0,taskDirty=()=>draftDirty()||!!TK.task&&!!(TK.comment?.trim()||TK.decide&&TK.why?.trim())
const valueOf=key=>key in TK.draft?TK.draft[key]:TK.task[key]
function setDraft(change){
 for(const [k,v] of Object.entries(change))if(JSON.stringify(v)===JSON.stringify(TK.task[k]))delete TK.draft[k];else TK.draft[k]=v
 taskFoot()
}
// decide: gleich nach der Begründung für „akzeptiert“ oder „nicht betroffen“ fragen
async function taskOpen(id,{decide='',keep=false}={}){
 if(taskDirty()&&TK.task.id!==id)return askLeave(()=>taskOpen(id,{decide}))
 // Schon offen und bearbeitet: nichts neu laden, sonst wären die Eingaben weg. Läuft gerade ein Speichern, lädt es danach selbst neu.
 if((taskDirty()||TK.saving&&TK.task?.id===id)&&!keep){if(decide)taskStep(decide);else $('taskTitle')?.focus({preventScroll:true});return}
 const token=++TK.seq,known=dSeq,fresh=TK.task?.id!==id
 if(fresh)TK.opener=document.activeElement?.dataset?.key||''
 try{
  const t=await get('/massnahmen',{id})
  // Inzwischen hat jemand etwas anderes geöffnet.
  if(token!==TK.seq||fresh&&known!==dSeq&&$('detail').open)return
  knowPeople(t)
  Object.assign(TK,{task:t,decide:keep?TK.decide:decide,ask:null},keep?null:{draft:{},comment:'',why:undefined})
  if(keep)setDraft(TK.draft)
  taskShow(fresh)
 }catch(e){if(token===TK.seq)toast(e.message+'.',{bad:true})}
}
function taskShow(first){
 const panel=inPanel()
 if(panel){
  if($('detail').open)$('detail').close() // Nie zwei Fenster übereinander
  const el=taskEl(),top=el.querySelector('.taskMain')?.scrollTop
  fill(el,h('div',{cls:'taskTop',id:'taskTop'}),h('div',{cls:'taskMain',id:'taskMain'}),h('div',{cls:'taskFoot',id:'taskFoot'}))
  if(!el.open)el.show()
  taskCover()
  taskParts();if(!first&&top)$('taskMain').scrollTop=top
  if(first)$('taskTitle')?.focus({preventScroll:true})
  for(const row of document.querySelectorAll('[data-task]'))row.classList.toggle('open',+row.dataset.task===TK.task.id)
 }else{
  fill(taskEl()) // Die Kennungen darunter gibt es nur einmal.
  formDialog(h('span',null,T('Maßnahme')+' '+TK.task.id),h('div',{id:'taskTop'}),h('div',{id:'taskMain'}),h('div',{cls:'taskFoot',id:'taskFoot'}))
  $('detail').setAttribute('closedby','none') // Escape behandelt bindTask, damit nichts ohne Rückfrage verloren geht.
  taskParts()
 }
}
// Was das Panel verdeckt, darf keinen Fokus bekommen: auf dem Handy alles, auf schmalen Fenstern die Seite daneben. Ab 1024 px rückt sie zur Seite.
function taskCover(){
 const open=taskEl().open;document.querySelector('main').inert=open&&innerWidth<1024
 for(const part of ['#side','#top'])document.querySelector(part).inert=open&&isPhone()
}
const STEPS={offen:['arbeit','Bearbeitung starten'],arbeit:['pruefung','Zur Prüfung geben'],pruefung:['behoben','Als behoben markieren']}
const isDone=t=>!['offen','arbeit','pruefung'].includes(t.status)
// [Text, Aktion, gesperrt, Schritt]. Das Board zeigt die Schritte selbst und lässt sie hier weg.
function taskMenu(t){
 const go=status=>()=>TK.task?.id===t.id?taskStep(status):taskMove(t,status),step=STEPS[t.status]
 return [TK.task?.id===t.id?null:['Öffnen',()=>taskOpen(t.id)],step?[step[1],go(step[0]),false,true]:null,step&&step[0]!=='behoben'?['Als behoben markieren',go('behoben'),false,true]:null,isDone(t)?['Wieder öffnen',go('offen'),false,true]:null,
  isDone(t)?null:['Risiko akzeptieren …',go('akzeptiert')],isDone(t)?null:['Als nicht betroffen markieren …',go('nicht')],ME.admin?['Löschen …',()=>taskDelete(t)]:null].filter(Boolean)
}
function taskParts(){
 const t=TK.task,on=k=>isFeatureEnabled('tasks.'+k),field=(key,limit)=>h('input',{value:valueOf(key),maxlength:limit,data:{key:'feld '+key},oninput:e=>setDraft({[key]:e.target.value})})
 const area=(key,rows,limit,label)=>{const el=h('textarea',{rows,maxlength:limit,'aria-label':label,data:{key:'feld '+key},oninput:e=>setDraft({[key]:e.target.value})});el.value=valueOf(key);return el},pickDay=key=>dayInput(valueOf(key),v=>setDraft({[key]:v}),{data:{key:'feld '+key}})
 const prio=h('select',{data:{key:'feld prioritaet'},onchange:e=>setDraft({prioritaet:e.target.value})},Object.entries(T_PRIO).map(([v,[n]])=>option(n,v)));prio.value=valueOf('prioritaet')
 fill('taskTop',h('div',{cls:'flex'},h('small',{id:'taskTitle',tabindex:-1,text:'Maßnahme '+t.id}),h('span',{cls:'tags'},tag(...T_STATE[t.status]),on('priorities')?tag(...T_PRIO[t.prioritaet]):null,dueTags(t)),
   h('button',{type:'button',cls:'iconButton quiet right',data:{key:'aktionen'},'aria-haspopup':'menu','aria-label':'Weitere Aktionen',title:'Weitere Aktionen',onclick:e=>menu(e.currentTarget,taskMenu(TK.task)),text:'⋯'}),inPanel()?h('button',{type:'button',cls:'iconButton quiet',data:{key:'zu'},'aria-label':'Schließen',title:'Schließen',onclick:()=>closeTask(),text:'✕'}):null),
  h('input',{value:valueOf('titel'),maxlength:200,required:true,'aria-label':'Titel',data:{key:'feld titel'},oninput:e=>setDraft({titel:e.target.value})}))
 const links=valueOf('bezug'),log=t.log.filter(l=>l.kind==='kommentar'?on('comments'):on('history'))
 fill('taskMain',h('section',null,h('h3',{text:'Eigenschaften'}),h('div',{cls:'props'},on('priorities')?h('label',null,h('span',{text:'Priorität'}),prio):null,
   on('assignments')?h('label',null,h('span',{text:'Verantwortlich'}),personSelect({person:valueOf('person'),verantwortlich:valueOf('verantwortlich')},who=>{setDraft(who);taskParts()},{key:'feld person',label:'Verantwortlich'})):null,
   on('dueDates')?h('label',null,h('span',{text:'Fälligkeit'}),pickDay('faellig')):null,on('reminders')?h('label',null,h('span',{text:'Wiedervorlage'}),pickDay('wiedervorlage')):null)),
  h('section',null,h('h3',{text:'Beschreibung'}),area('beschreibung',4,4000,'Beschreibung')),
  isDone(t)&&t.status!=='behoben'||t.begruendung?h('section',null,h('h3',{text:'Begründung'}),area('begruendung',3,2000,'Begründung')):null,
  on('recommendations')&&(t.empfehlung||valueOf('empfehlung'))?h('section',null,h('h3',{text:'Handlungsempfehlung'}),area('empfehlung',3,2000,'Handlungsempfehlung')):null,
  on('links')?h('section',null,h('h3',{text:'Verknüpfte Quellen'}),links.length?h('ul',{cls:'linkList'},links.map((b,i)=>linkRow(b,()=>{setDraft({bezug:links.filter((_,k)=>k!==i)});taskParts()}))):note('Keine Verknüpfung.'),h('details',null,h('summary',{text:'Verknüpfung hinzufügen'}),linkInput(b=>{setDraft({bezug:[...links,b]});taskParts()}))):null,
  on('comments')||on('history')?h('section',null,h('h3',{text:on('comments')&&on('history')?'Aktivität':on('comments')?'Kommentare':'Änderungsverlauf'}),on('comments')?commentForm():null,log.length?h('ul',{cls:'taskLog'},logLines(log)):note('Noch keine Kommentare.')):null)
 taskFoot()
}
const logLines=list=>list.map(l=>h('li',null,h('small',null,raw(l.who),' · '+stamp(l.at)),l.kind==='kommentar'?l.text.split('\n').map(p=>h('p',null,raw(p))):l.kind==='angelegt'?h('p',{text:'Angelegt'}):h('p',null,l.text.map(([f,a,b],i)=>[i?h('br'):null,T(f)+': ',a||b?[raw(T(a)),' → ',raw(T(b))]:T('geändert')]))))
function commentForm(){
 const text=h('textarea',{rows:2,maxlength:4000,'aria-label':'Kommentar',placeholder:'Kommentar schreiben …',data:{key:'kommentar'},value:TK.comment||'',oninput:e=>{TK.comment=e.target.value}}),error=h('small',{cls:'errorText',role:'alert'});text.value=TK.comment||''
 return h('form',{cls:'commentForm',onsubmit:async e=>{
  e.preventDefault();const {id}=TK.task,button=e.submitter;if(!text.value.trim())return
  if(button)button.disabled=true
  // Ein Kommentar erneuert nur den Verlauf. Der Stand der übrigen Angaben bleibt der alte, sonst fiele eine fremde Änderung beim Speichern nicht mehr auf.
  try{await post('/massnahmen/kommentar',{id,text:text.value});if(TK.task?.id===id)TK.comment='';const t=await get('/massnahmen',{id});if(TK.task?.id===id){TK.task.log=t.log;taskParts()}}catch(x){error.words=x.message;if(button)button.disabled=false}
 }},text,error,h('button',{type:'submit',text:'Kommentieren'}))
}
function taskFoot(){
 if(!TK.task||!$('taskFoot'))return
 const t=TK.task,step=STEPS[t.status],dirty=draftDirty(),busy=TK.saving
 if(TK.ask)return fill('taskFoot',h('p',{role:'alert',style:'flex:1 1 100%;margin:0',text:'Es gibt ungespeicherte Änderungen.'}),TK.decide?null:h('button',{type:'button',cls:'primary',onclick:async()=>{const next=TK.ask;if(await saveAll())next()},text:'Speichern'}),h('button',{type:'button',onclick:()=>{const next=TK.ask;Object.assign(TK,{ask:null,draft:{},comment:'',decide:'',why:undefined});next()},text:'Verwerfen'}),h('button',{type:'button',cls:'quiet',onclick:()=>{TK.ask=null;taskFoot()},text:'Weiter bearbeiten'}))
 if(TK.erase)return fill('taskFoot',h('p',{role:'alert',style:'flex:1 1 100%;margin:0',text:'Die Maßnahme und ihr Verlauf werden endgültig gelöscht.'}),h('button',{type:'button',cls:'danger',onclick:()=>taskErase(t),text:'Löschen'}),h('button',{type:'button',onclick:()=>{TK.erase=false;taskFoot()},text:'Abbrechen'}))
 if(TK.decide)return decideForm()
 fill('taskFoot',taskError(),
  h('button',{type:'button',cls:dirty?'primary':'',data:{key:'sichern'},disabled:!dirty||busy,onclick:()=>taskSave(),text:'Speichern'}),isDone(t)?h('button',{type:'button',data:{key:'schritt'},disabled:busy,onclick:()=>taskStep('offen'),text:'Wieder öffnen'}):h('button',{type:'button',cls:dirty?'':'primary',data:{key:'schritt'},disabled:busy,onclick:()=>taskStep(step[0]),text:step[1]}))
}
// Nach einem Konflikt: den fremden Stand holen, die eigenen Eingaben bleiben darüber stehen.
const taskError=()=>TK.error?h('p',{cls:'errorText wide',role:'alert',style:'flex:1 1 100%;margin:0'},TK.error.message+'. ',TK.error.status===409?h('button',{type:'button',cls:'linkish',onclick:()=>{TK.error=null;taskOpen(TK.task.id,{keep:true})},text:'Neuen Stand laden, meine Eingaben behalten'}):null):null
async function taskSave(change={}){
 if(TK.saving)return false // Der zweite Klick eines Doppelklicks
 const t=TK.task,sent={...TK.draft},data={...sent,...change},seq=TK.seq,same=()=>TK.task?.id===t.id;TK.error=null
 if('titel' in data&&!data.titel.trim()){TK.error=Error('Eine Maßnahme braucht einen Titel');taskFoot();return false}
 TK.saving=true;taskFoot()
 try{
  const d=await post('/massnahmen/speichern',{id:t.id,changed:t.changed,...data})
  TK.saving=false
  if(same()){
   // Was während des Speicherns getippt wurde, bleibt ein Entwurf.
   Object.assign(t,data,{changed:d.changed});for(const k in sent)if(JSON.stringify(TK.draft[k])===JSON.stringify(sent[k]))delete TK.draft[k]
   Object.assign(TK,{ask:null},change.status?{decide:'',why:undefined}:null)
   // Wer inzwischen etwas anderes öffnet, soll dort auch ankommen.
   if(seq===TK.seq)await taskOpen(t.id,{keep:true});else if($('taskMain'))taskParts()
  }else taskFoot() // Die Knöpfe der inzwischen geöffneten Maßnahme waren solange gesperrt.
  taskChanged();return true
 }catch(e){TK.saving=false;if(same()){TK.error=e;TK.ask=null;taskFoot()}else{taskFoot();toast('Nicht gespeichert. '+e.message+'.',{bad:true})}return false}
}
// „Speichern“ in der Rückfrage meint alles, auch einen angefangenen Kommentar.
async function saveAll(){
 const {id}=TK.task,text=TK.comment?.trim()
 if(text){
  try{await post('/massnahmen/kommentar',{id,text});TK.comment=''}catch(e){TK.error=e;TK.ask=null;taskFoot();return false}
  // Scheitert danach das Speichern, darf der Kommentar nicht mehr wie ungesendet im Feld stehen.
  try{const t=await get('/massnahmen',{id});if(TK.task?.id===id)TK.task.log=t.log}catch(e){console.error(e)}
  if(TK.task?.id===id&&$('taskMain'))taskParts()
 }
 return !draftDirty()||taskSave()
}
const taskStep=status=>{if(status==='akzeptiert'||status==='nicht'){TK.decide=status;TK.error=null;taskFoot();$('taskFoot')?.querySelector('textarea')?.focus();return}return taskSave({status})}
// „Risiko akzeptiert“ verlangt eine Begründung, „Nicht betroffen“ bietet sie an. Beides steht danach im Verlauf.
function decideForm(){
 // Tippen an anderer Stelle zeichnet den Fuß neu. Das Formular und sein Text bleiben dabei stehen.
 const now=[TK.decide,TK.error,!!TK.saving],have=$('taskFoot').querySelector('form[data-decide]')?.drawn
 if(have&&now.every((v,i)=>v===have[i]))return
 const accept=TK.decide==='akzeptiert',again=accept&&isFeatureEnabled('tasks.reminders'),why=h('textarea',{rows:3,maxlength:2000,required:accept,minlength:accept?10:null,data:{key:'warum'},'aria-label':'Begründung',placeholder:accept?'Warum ist das vertretbar? Mindestens zehn Zeichen.':'Warum betrifft es euch nicht?',oninput:e=>{TK.why=e.target.value}}),day=dayInput(valueOf('wiedervorlage'),v=>setDraft({wiedervorlage:v}),{data:{key:'wieder'},'aria-label':'Wiedervorlage'});why.value=TK.why??valueOf('begruendung')
 fill('taskFoot',h('form',{cls:'aiForm',data:{decide:TK.decide},style:'flex:1;margin:0',onsubmit:e=>{e.preventDefault();taskSave({status:TK.decide,begruendung:why.value})}},h('b',{cls:'wide',text:accept?'Risiko akzeptieren':'Als nicht betroffen markieren'}),h('label',{cls:'wide'},T(accept?'Begründung':'Begründung (freiwillig)'),why),
  again?h('label',null,T('Wieder prüfen am'),day):null,taskError(),h('div',{cls:'flex'},h('button',{type:'submit',cls:'primary',disabled:TK.saving,text:'Entscheidung speichern'}),h('button',{type:'button',onclick:()=>{Object.assign(TK,{decide:'',why:undefined,error:null});taskFoot()},text:'Abbrechen'}))))
 $('taskFoot').querySelector('form').drawn=now
}
// Aus der offenen Maßnahme heraus fragt ihr Fuß nach, ohne ein zweites Fenster. Aus einer Liste heraus ein Dialog.
function taskDelete(t){
 if(TK.task?.id===t.id){TK.erase=true;taskFoot();$('taskFoot').querySelectorAll('button')[1]?.focus();return}
 sure('Maßnahme löschen?','„'+t.titel+'“ und ihr Verlauf werden endgültig gelöscht.','Löschen',()=>taskErase(t))
}
async function taskErase(t){
 try{await post('/massnahmen/loeschen',{id:t.id});if(TK.task?.id===t.id)closeTask(true);await taskChanged();toast('Maßnahme gelöscht')}catch(e){TK.erase=false;taskFoot();toast('Nicht gelöscht. '+e.message+'.',{bad:true})}
}
function askLeave(next){TK.ask=next;TK.erase=false;taskFoot();$('taskFoot').querySelector('button')?.focus()}
function closeTask(force){
 if(!TK.task)return
 if(!force&&taskDirty())return askLeave(()=>closeTask(true))
 const {id}=TK.task,panel=taskEl().open
 TK.seq++;Object.assign(TK,{task:null,draft:{},decide:'',ask:null,error:null,comment:'',why:undefined,erase:false})
 if(!panel){if($('detail').open&&$('taskFoot'))closeDialog();return}
 taskEl().close();fill(taskEl());taskCover()
 for(const row of document.querySelectorAll('[data-task]'))row.classList.remove('open')
 // Zurück zu dem Element, von dem aus geöffnet wurde.
 ;(document.querySelector('main [data-key="'+CSS.escape(TK.opener||'massnahme '+id)+'"]')||$('pageTitle')).focus({preventScroll:true})
}
// Nach jeder Änderung: Zähler, Listen und die Anzeige an den Quellen stimmen wieder überein.
async function taskChanged(id){
 pool=new Map();loadTaskLinks()
 if(id&&TK.task?.id===id&&!taskDirty()&&!TK.decide&&!TK.erase)taskOpen(id,{keep:true})
 if(page==='massnahmen')await taskPage();else if(page==='uebersicht'&&boxes.size)drawBoard();else if(page==='briefing')personalDraw()
}

// --- An der Quelle --------------------------------------------------------
// Eine Abfrage für alle Verknüpfungen, danach findet jede Zeile ihre Maßnahme ohne weitere Anfrage.
async function loadTaskLinks(){
 if(!isFeatureEnabled('tasks.atSource')){TK.links=null;return}
 const token=++TK.linkSeq
 try{const d=await get('/massnahmen/bezuege');if(token!==TK.linkSeq)return;TK.links=d.rows;refreshHere()}catch(e){if(token===TK.linkSeq)console.error(e)}
}
const tasksOf=refs=>{const seen=new Set();return refs.flatMap(b=>TK.links?.[b.art+' '+b.ref]||[]).filter(t=>!seen.has(t.id)&&seen.add(t.id))}
const taskMark=el=>{const [t]=isFeatureEnabled('tasks.atSource')?tasksOf([{art:el.dataset.art,ref:el.dataset.ref}]):[];fill(el,t?h('span',{cls:'tag '+T_STATE[t.status][1],title:t.titel},T('Maßnahme')+': '+T(T_STATE[t.status][0])):null);return el}
// Kennzeichen in Listen. Es füllt sich nach, sobald die Verknüpfungen geladen sind.
const taskTag=(art,ref)=>taskMark(h('span',{cls:'taskMark',data:{art,ref}}))
const HERE=new Set()
function refreshHere(){for(const el of document.querySelectorAll('.taskMark'))taskMark(el);for(const draw of HERE)draw()}
// Kasten in einer Detailansicht: was dazu schon läuft und der Knopf für eine neue Maßnahme.
function taskSource(feature,preset){
 const make=isFeatureEnabled(feature),show=isFeatureEnabled('tasks.atSource')
 if(!make&&!show)return null
 const box=h('div'),draw=()=>{
  if(TK.links&&!box.isConnected&&box.drawn)return HERE.delete(draw)
  const list=show?tasksOf(preset.bezug):[];box.drawn=true
  fill(box,list.length||make?h('div',{cls:'taskHere'},list.length?[h('small',{text:list.length>1?'Dazu gibt es schon Maßnahmen':'Dazu gibt es schon eine Maßnahme'}),h('ul',null,list.slice(0,5).map(t=>h('li',null,h('button',{type:'button',cls:'linkish',onclick:()=>taskOpen(t.id)},raw(t.titel)),tag(...T_STATE[t.status]),t.verantwortlich&&isFeatureEnabled('tasks.assignments')?h('small',null,raw(t.verantwortlich)):null)))]:null,
   make?h('div',null,h('button',{type:'button',cls:list.length?'':'primary',onclick:()=>newTask(copyOf(preset)),text:list.length?'Weitere Maßnahme anlegen':'+ Maßnahme anlegen'})):null):null)
 }
 HERE.add(draw);draw();return box
}
const refOf=(art,ref,titel,url='')=>({art,ref:String(ref).slice(0,400),titel:(titel||String(ref)).slice(0,400),url:/^https:\/\//.test(url||'')?url:''})
const CHECK=EN?'Check: ':'Prüfen: '
// Dringlichkeit nur aus belegten Angaben: bestätigte Ausnutzung, eigene Betroffenheit, CVSS und EPSS.
const cvePriority=r=>r.added?(r.hosts||r.matches?.some(m=>m.status==='bestaetigt')?'kritisch':'hoch'):r.score>=9||r.epss>=.1?'hoch':r.score>=7||r.score==null?'mittel':'gering'
const relevancePriority=r=>r?.score>=80?'hoch':r?.score>=35||!r?'mittel':'gering'
const cveTask=r=>({titel:r.id+': '+(r.title||r.name||T('Schwachstelle prüfen')),prioritaet:cvePriority(r),beschreibung:(r.summary||r.description||'').slice(0,2000),empfehlung:(r.actions.find(a=>a.kind==='update')?.text||r.action||r.actions.find(a=>a.kind==='workaround')?.text||'').slice(0,2000),bezug:[refOf('cve',r.id,r.title||r.name,'https://nvd.nist.gov/vuln/detail/'+r.id)]})
const alertTask=r=>({titel:alertTitle(r),prioritaet:{alarm:'hoch',warnung:'mittel',info:'gering'}[r.level],beschreibung:r.text||'',bezug:[refOf('hinweis',r.id,alertTitle(r),r.url),...(r.cve?[refOf('cve',r.cve,r.cve,'https://nvd.nist.gov/vuln/detail/'+r.cve)]:[])]})

function bindTask(){
 addEventListener('resize',()=>{if(taskEl().open)taskCover()})
 addEventListener('keydown',e=>{
  // Im Panel liegt manchmal noch ein Fenster darüber, etwa eine CVE. Dann gilt die Taste diesem.
  const panel=taskEl().open;if(e.key!=='Escape'||!TK.task||panel===$('detail').open||e.defaultPrevented||document.querySelector('.popmenu:popover-open'))return
  e.preventDefault();TK.ask?(TK.ask=null,taskFoot()):TK.erase?(TK.erase=false,taskFoot()):TK.decide&&!TK.why?.trim()?(TK.decide='',taskFoot()):closeTask()
 })
 // Ohne Detailpanel steht die Maßnahme im Dialog. Auch dort geht beim Schließen nichts ohne Rückfrage verloren.
 $('detail').addEventListener('cancel',e=>{if(TK.task&&!taskEl().open&&$('taskFoot'))e.preventDefault()})
 $('detail').addEventListener('submit',e=>{if(TK.task&&!taskEl().open&&$('taskFoot')&&e.target.parentNode===$('detail')){e.preventDefault();closeTask()}})
 $('detail').addEventListener('close',()=>{if(TK.task&&!taskEl().open){TK.seq++;Object.assign(TK,{task:null,draft:{},decide:'',ask:null,error:null,comment:'',why:undefined,erase:false})}})
 addEventListener('beforeunload',e=>{if(taskDirty())e.preventDefault()})
}
