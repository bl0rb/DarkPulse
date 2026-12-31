'use strict'
// Zentrale Funktionsverwaltung. Register und Regeln sind dieselben wie in funktionen.json und funktionen.py. Alle anderen Skripte fragen nur isFeatureEnabled() und pageEnabled().
// Die Auswahl blendet aus und spart Abfragen. Rechte prüft der Server bei jedem Aufruf selbst.
const START=parsed(document.getElementById('start')?.textContent),REG={funktionen:{},seiten:{},menue:[],profile:{},bereiche:{},bedingungen:{},...START.register}
const duplicate=v=>JSON.parse(JSON.stringify(v))
let SET=START.data||{profil:'',funktionen:{},navigation:{ordnung:[],gruppen:[],aus:[],favoriten:[],zu:[],start:'uebersicht',leiste:'auto'},massnahmen:{ansicht:'liste',spalten:['prioritaet','titel','bezug','status','verantwortlich','faellig'],filter:'aktiv',sortierung:'dringend',anzahl:30},profile:[]}
let FACTS=START.verfuegbar||{},ME=START.person||{},SETMARK=START.stand??null
let kept=duplicate(SET),ON={} // zuletzt vom Server bestätigt · was gerade wirksam ist

const parentOf=key=>{const head=key.slice(0,key.lastIndexOf('.'));return key.includes('.')&&head in REG.funktionen?head:''}
const needsOf=key=>[parentOf(key),...(REG.funktionen[key].braucht||[])].filter(Boolean)
const childrenOf=key=>Object.keys(REG.funktionen).filter(k=>parentOf(k)===key)
const featureName=key=>REG.funktionen[key].name

// Vollständige Auswahl eines Profils. Unterfunktionen behalten ihre Vorgabe, auch wenn das Profil ihr Modul ausschaltet.
function profileValues(id){
 const mine=SET.profile.find(p=>p.id===id),fixed=REG.profile[id]
 return Object.fromEntries(Object.entries(REG.funktionen).map(([k,f])=>[k,mine?mine.funktionen[k]??f.standard:!fixed?f.standard:fixed.an==='*'||fixed.an.includes(k)||!!parentOf(k)&&f.standard&&!(fixed.aus||[]).includes(k)]))
}
const chosenValues=()=>({...profileValues(SET.profil),...SET.funktionen})
const isFeatureAvailable=key=>{const f=REG.funktionen[key];return !!f&&(!f.wenn||!!FACTS[f.wenn])&&(f.recht!=='verwalter'||!!FACTS.verwalter)&&needsOf(key).every(isFeatureAvailable)}
const works=(key,chosen)=>{const f=REG.funktionen[key];return isFeatureAvailable(key)&&!!chosen[key]&&needsOf(key).every(k=>works(k,chosen))&&(!f.eine||f.eine.some(k=>works(k,chosen)))}
const isFeatureEnabled=key=>!!ON[key]
const getFeatureSettings=()=>duplicate(SET)
// Warum eine Funktion nicht wirkt, obwohl sie eingeschaltet ist. Leer, wenn nichts im Weg steht.
function whyIdle(key,chosen=chosenValues()){
 const f=REG.funktionen[key]
 if(f.wenn&&!FACTS[f.wenn])return REG.bedingungen[f.wenn]
 if(f.recht==='verwalter'&&!FACTS.verwalter)return 'Das dürfen nur Verwalter.'
 const missing=needsOf(key).find(k=>!works(k,chosen))
 if(missing)return 'Braucht „'+T(featureName(missing))+'“.'
 return f.eine&&!f.eine.some(k=>works(k,chosen))?'Braucht „'+f.eine.map(k=>T(featureName(k))).join(T('“ oder „'))+'“.':''
}

// --- Seiten ---------------------------------------------------------------
const pageFeatures=p=>REG.seiten[p]?.funktionen||(p==='suche'?['search']:[])
const pageEnabled=p=>!pageFeatures(p).length||pageFeatures(p).some(isFeatureEnabled)
const enabledPages=()=>menuOrder().flatMap(([,,pages])=>pages).filter(pageEnabled)
// Die Seite „Meldungen“ bündelt drei Funktionen. Bleibt nur eine übrig, heißt sie danach.
const pageName=p=>{const left=p==='meldungen'?pageFeatures(p).filter(isFeatureEnabled):[];return left.length===1&&left[0]!=='news'?{cves:'Schwachstellen',advisories:'Sicherheitswarnungen'}[left[0]]:REG.seiten[p]?.name||PAGES[p]||''}
// Ist die gewählte Startseite abgeschaltet, gilt die nächste im Menü.
const homePage=()=>{const start=SET.navigation.start;return pageEnabled(start)&&start in REG.seiten?start:enabledPages()[0]||'einstellungen'}
const sorted=(all,order)=>[...order.filter(x=>all.includes(x)),...all.filter(x=>!order.includes(x))]
// [Schlüssel, Name, Seiten] in der eigenen Reihenfolge. Was später dazukommt, steht hinten.
function menuOrder(){
 const groups=sorted(REG.menue.map(g=>g[0]),SET.navigation.gruppen)
 return groups.map(key=>{const [,name,pages]=REG.menue.find(g=>g[0]===key);return [key,name,sorted(pages,SET.navigation.ordnung)]})
}
// Verweis auf eine Seite, nur solange es sie für diese Person gibt.
const pageLink=(p,text,cls)=>pageEnabled(p.split('/')[0])?h('a',{cls,href:'#'+p,text}):null

// --- Anwenden und speichern -----------------------------------------------
// Elemente mit data-f="funktion andere" erscheinen nur, wenn alle genannten Funktionen wirken.
function markFeatures(){
 for(const el of document.querySelectorAll('[data-f]')){
  const off=!el.dataset.f.split(' ').every(isFeatureEnabled);el.toggleAttribute('data-off',off)
  if(el.tagName==='OPTION')el.disabled=off // Nicht jeder Browser kann einzelne Einträge ausblenden.
 }
}
function countFeatures(){const chosen=chosenValues();ON=Object.fromEntries(Object.keys(REG.funktionen).map(k=>[k,works(k,chosen)]))}
// Alles, wovon der Inhalt einer Seite abhängt. Die Ordnung im Menü gehört nicht dazu: Eine Gruppe zuzuklappen, darf keine Liste neu laden.
const sightNow=()=>JSON.stringify([ON,FACTS,{...SET,navigation:0}])
let sight=''
function applyFeatureSettings(next){
 if(next){SET=next.data;FACTS=next.verfuegbar;ME=next.person;SETMARK=next.stand}
 countFeatures();markFeatures();drawSide()
 const was=sight;sight=sightNow()
 if(page&&(sight!==was||page==='einstellungen'))route()
}
let sending=Promise.resolve(),pending=0,trouble='' // trouble: Fehler in einer noch laufenden Folge, das letzte „Gespeichert“ soll ihn nicht überdecken
// Ein Speichern nach dem anderen, in der Reihenfolge der Klicks. Scheitert eines, gilt wieder der letzte gesicherte Stand.
function sendSettings(path,body){
 pending++;settingsSay('Wird gespeichert …')
 const run=sending.then(()=>post('/einstellungen/'+path,body)).then(d=>{
  pending--;kept=duplicate(d.data);SETMARK=d.stand
  if(!pending){applyFeatureSettings({...d,data:d.data});trouble?settingsSay(trouble,true):settingsSay('Gespeichert');trouble=''}
  return d
 },e=>{
  pending--;SET=duplicate(kept);applyLook(SET.aussehen||{});applyFeatureSettings()
  const reason=e instanceof TypeError?'Keine Verbindung zum lokalen Server':e.message
  trouble='Nicht gespeichert. '+reason+'.';settingsSay(trouble,true);if(!pending)trouble=''
  throw Error(reason)
 })
 sending=run.catch(()=>{})
 return run
}
// Sofort sichtbar, dann speichern. Es gehen nur die geänderten Felder zum Server.
function changeSettings(part,values){
 Object.assign(SET[part],values)
 applyFeatureSettings()
 return sendSettings('speichern',{[part]:values}).catch(()=>false)
}
// Beim Einschalten kommt mit, was die Funktion braucht. Sonst wäre der Schalter an, und nichts geschähe.
const alsoNeeded=key=>[...new Set(needsOf(key).flatMap(k=>[...alsoNeeded(k),k]))].filter(k=>!chosenValues()[k])
function setFeatureEnabled(key,on){
 const change={[key]:on}
 if(on)for(const k of alsoNeeded(key))change[k]=true
 return changeSettings('funktionen',change)
}
// Die letzte Ansicht eines Moduls und das letzte Modul mit eigener Seite bleiben an. Liefert den Grund oder nichts.
function lastOne(key){
 const chosen={...chosenValues(),[key]:false},owner=Object.entries(REG.funktionen).find(([,f])=>f.mindestens?.includes(key))
 if(owner&&!owner[1].mindestens.some(k=>chosen[k]))return 'Mindestens eine Ansicht bleibt an.'
 return Object.values(REG.seiten).some(s=>s.funktionen.some(k=>works(k,chosen)))?'':'Mindestens ein Modul mit eigener Seite bleibt an.'
}
// Die Übersicht bringt mit, was gerade eingerichtet ist, und ob die Einstellungen auf einem anderen Gerät geändert wurden.
function noticeSettings(d){
 if(d.einstellungen!==undefined&&SETMARK!==null&&d.einstellungen!==SETMARK&&!pending){
  SETMARK=d.einstellungen
  get('/einstellungen').then(n=>{if(pending)return;kept=duplicate(n.data);applyLook(n.data.aussehen);applyFeatureSettings(n)}).catch(()=>{SETMARK=''})
 }else if(d.verfuegbar&&JSON.stringify(d.verfuegbar)!==JSON.stringify(FACTS)){FACTS=d.verfuegbar;countFeatures();markFeatures();drawSide()}
}
countFeatures();sight=sightNow()

// --- Kurze Meldung am Rand ------------------------------------------------
let toastEnd=0
function toast(text,{action,run,bad}={}){
 const el=$('toast');clearTimeout(toastEnd)
 // Unter einem offenen Fenster wäre der Knopf nicht erreichbar, deshalb zieht die Meldung mit hinein.
 const host=$('detail').open?$('detail'):document.body;if(el.parentNode!==host)host.append(el)
 el.className=bad?'bad':'';el.setAttribute('role',bad?'alert':'status')
 el.showPopover?.();el.replaceChildren(h('span',{text}),action?h('button',{type:'button',onclick:()=>{hideToast();run()},text:action}):h('button',{type:'button',cls:'quiet','aria-label':'Schließen',onclick:hideToast,text:'✕'}))
 toastEnd=setTimeout(hideToast,bad?12000:7000)
}
const hideToast=()=>{clearTimeout(toastEnd);const el=$('toast');if(el.matches(':popover-open'))el.hidePopover()}
