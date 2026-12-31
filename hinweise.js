'use strict'
// Seite „Hinweise“: Meldungen der eigenen Regeln, Regel-Editor und Kanäle. Geprüft und ausgewertet wird auf dem Server in regeln.py.
const N={info:null,all:false,last:null,dirty:false,seq:0}
const A_LEVEL={alarm:['■ Alarm','red'],warnung:['▲ Warnung','orange'],info:['● Hinweis','plain']},A_CHANNEL={email:'E-Mail',teams:'Microsoft Teams',webhook:'Webhook'},A_STATE={offen:'wartet',gesendet:'gesendet',teil:'teilweise gesendet',fehler:'fehlgeschlagen',entfallen:'entfallen'}
// Mitteilungen des Browsers, in der macOS-App die von macOS. Jede Art wird auf jedem Gerät einzeln eingeschaltet.
// Welche Module jemand sieht, ändert daran nichts: Eine eingeschaltete Mitteilung kommt auch, wenn die Seite dazu ausgeblendet ist.
const ON_DEVICE={hwBrowser:'hinweisBrowser',hwNews:'meldungBrowser',hwCves:'mitteilungCves',hwWatch:'mitteilungWatchlist',hwRansom:'mitteilungRansomware',hwSuppliers:'mitteilungLieferanten',hwDue:'mitteilungFaellig',hwAgain:'mitteilungVorlage'}
const NOTE_TEXT={hwBrowser:['Hinweise','Neue Hinweise aus euren Regeln.'],hwNews:['Wichtige Meldungen','Neue wichtige Meldungen, auch ohne eigene Regel.'],hwCves:['Kritische Schwachstellen','Neue CVEs mit CVSS ab 9,0 oder bestätigter Ausnutzung.'],hwWatch:['Watchlist-Treffer','Neues zu den Produkten auf eurer Watchlist.'],hwRansom:['Ransomware-Ereignisse','Neue Vorfälle der letzten Tage, meist gesammelt.'],hwSuppliers:['Lieferantenrisiken','Neue Meldungen zu euren eigenen Lieferanten.'],hwDue:['Überfällige Maßnahmen','Wenn eine deiner Maßnahmen die Frist überschreitet.'],hwAgain:['Wiedervorlagen','Wenn eine deiner Maßnahmen wieder ansteht.']}
const noteOn=id=>localStorage.getItem(ON_DEVICE[id])==='an'&&'Notification' in window&&Notification.permission==='granted'
function notify(title,body,tag,open){const n=new Notification(title,{body,tag});n.onclick=()=>{focus();open()}}

// Kommt mit jeder Statusabfrage. Beim ersten Mal zählt nur der Stand, sonst käme Altes als neu.
function alertBadge(a){
 if(alertsOpen!==a.open){alertsOpen=a.open;if(REG.menue.length)drawSide()}
 const el=$('alertCount');el.hidden=!a.open;el.textContent=a.open>99?'99+':a.open;el.title=T(plural(a.open,'offener Hinweis','offene Hinweise'));tellApp({open:a.open,alerts:el.title})
 // Der gemeinsame Speicher entscheidet, damit mehrere Tabs nicht doppelt melden. Sinkt die Nummer, läuft eine ältere Datenbank, und es zählt ab dort.
 const stored=localStorage.getItem('hinweis'),from=stored===null?null:+stored
 if(from!==a.last)localStorage.setItem('hinweis',a.last)
 if(from!==null&&a.last>from&&noteOn('hwBrowser'))tellBrowser(from)
 if(a.last!==N.last){N.last=a.last;if(page==='hinweise')alertPage()}
}
// Diese Titel schreibt der Server selbst, alle anderen stammen aus den Quellen.
const alertTitle=r=>/^Eigene Stufe|weitere Treffer/.test(r.title)?T(r.title):r.title
async function tellBrowser(from){
 try{
  const rows=(await get('/hinweise')).rows.filter(r=>r.id>from&&!r.done)
  const open=()=>{location.hash='#hinweise'}
  if(rows.length>3)notify('DarkPulse',T(plural(rows.length,'neuer Hinweis','neue Hinweise')),'lagebild',open)
  else for(const r of rows)notify('DarkPulse · '+T(A_LEVEL[r.level][0]),alertTitle(r),'lagebild'+r.id,open)
 }catch(e){console.error(e)}
}
// Neue „Wichtige Meldungen“ der Startseite, ohne eigene Regel. Bekannt ist ein Vorfall, sobald einer seiner Berichte schon einmal auf der Liste stand.
// Gemerkt wird das immer, damit nach dem Einschalten nur wirklich Neues kommt.
function tellNews(rows){
 try{
  const stored=localStorage.getItem('gemeldet'),known=new Set(JSON.parse(stored||'[]')),since=new Date(Date.now()-2*864e5).toISOString().slice(0,10)
  const found=stored===null?[]:rows.filter(r=>r.day>=since&&!r.urls.some(u=>known.has(u)))
  for(const r of rows)for(const a of r.reports){known.delete(a.url);known.add(a.url)}
  localStorage.setItem('gemeldet',JSON.stringify([...known].slice(-300)))
  if(!found.length||!noteOn('hwNews'))return
  if(found.length>3)notify('DarkPulse',T(plural(found.length,'neue wichtige Meldung','neue wichtige Meldungen')),'lagebild meldungen',()=>{location.hash='#uebersicht'})
  else for(const r of found)notify('DarkPulse · '+T('Wichtige Meldung'),(EN?r.en:r.de).title,'lagebild '+r.reports[0].url,()=>showTop(r))
 }catch(e){console.error(e)}
}
// Die übrigen Arten: Gemeldet wird, was seit dem letzten Mal dazugekommen ist. Der erste Stand nach dem Einschalten zählt als bekannt.
function tellItems(id,many,items){
 const key='gemeldet '+id,stored=localStorage.getItem(key),known=new Set(JSON.parse(stored||'[]')),found=stored===null?[]:items.filter(i=>!known.has(i.key))
 for(const i of items){known.delete(i.key);known.add(i.key)}
 localStorage.setItem(key,JSON.stringify([...known].slice(-600)))
 if(found.length>3)notify('DarkPulse',T(plural(found.length,...many)),'lagebild '+id,found[0].all)
 else for(const i of found)notify('DarkPulse · '+T(NOTE_TEXT[id][0]),i.title,'lagebild '+id+i.key,i.open)
}
const goTo=p=>()=>{location.hash='#'+p}
const TOLD={
 hwCves:async d=>['neue kritische Schwachstelle','neue kritische Schwachstellen',d.changes.items.filter(i=>i.kind==='cve'&&i.state==='new'&&(i.added||i.score>=9)).map(i=>({key:i.id,title:i.title,open:()=>showCve(i.id),all:()=>openList('critical',{})}))],
 hwWatch:async d=>['neuer Treffer zur Watchlist','neue Treffer zur Watchlist',d.watch_changes.items.filter(i=>i.state==='new').map(i=>({key:i.kind+i.id,title:i.title,open:()=>openItem(i),all:goTo('briefing')}))],
 hwRansom:async()=>['neuer Ransomware-Vorfall','neue Ransomware-Vorfälle',(await get('/ransomware',{state:'new',days:7})).rows.map(i=>({key:i.victim+i.first,title:i.victim+(i.groups.length?' · '+i.groups.join(', '):''),open:()=>showIncident(i),all:goTo('ransomware')}))],
 hwSuppliers:async()=>['neue Meldung zu euren Lieferanten','neue Meldungen zu euren Lieferanten',(await get('/eigene',{kurz:1})).rows.flatMap(s=>s.open.map(c=>({key:String(c.id),title:s.name,open:goTo('lieferketten'),all:goTo('lieferketten')})))],
 hwDue:async()=>['überfällige Maßnahme','überfällige Maßnahmen',await myTasks('ueberfaellig')],hwAgain:async()=>['Maßnahme zur Wiedervorlage','Maßnahmen zur Wiedervorlage',await myTasks('vorlage')]
}
const myTasks=async frist=>(await get('/massnahmen',{zustaendig:'ich',frist,anzahl:30})).rows.map(t=>({key:t.id+' '+(frist==='vorlage'?t.wiedervorlage:t.faellig),title:t.titel,open:()=>taskOpen(t.id),all:goTo('massnahmen')}))
// Nach jeder neuen Übersicht. Für ausgeschaltete Arten wird nichts abgefragt.
async function tellAll(d){
 tellNews(d.top)
 for(const id in TOLD)if(noteOn(id))try{const [one,many,items]=await TOLD[id](d);tellItems(id,[one,many],items)}catch(e){console.error(e)}
}
// Schaltet eine Art auf diesem Gerät ein oder aus und liefert, was danach gilt.
async function switchNote(id,wanted){
 let on=wanted&&'Notification' in window&&await Notification.requestPermission()==='granted'
 // Browser auf Handys erlauben es und scheitern dann beim Anzeigen. Die erste Mitteilung zeigt gleich, ob es geht.
 if(on)try{notify('DarkPulse',T('Mitteilungen sind eingeschaltet.'),'lagebild probe',()=>{})}catch{on=false}
 if(wanted&&!on)settingsSay(macApp?'macOS erlaubt DarkPulse keine Mitteilungen. Das lässt sich in den Systemeinstellungen unter „Mitteilungen“ ändern.':'Der Browser erlaubt keine Benachrichtigungen. Das lässt sich in seinen Einstellungen zu dieser Seite ändern.',true)
 localStorage.setItem(ON_DEVICE[id],on?'an':'')
 if(id in TOLD){localStorage.removeItem('gemeldet '+id);if(on&&state)tellAll(state)}
 return on
}
// Ohne Anmeldung kommt nichts mehr an. Das soll niemand erst am nächsten Tag merken.
function tellExpired(){
 try{if(Object.keys(ON_DEVICE).some(noteOn))notify('DarkPulse',T('Die Anmeldung ist abgelaufen. Bis zur nächsten kommen keine Mitteilungen.'),'lagebild anmeldung',()=>{})}catch(e){console.error(e)}
}
async function alertPage(){
 const token=++N.seq
 try{const d=await get('/hinweise');if(token!==N.seq)return;N.info=d}catch(e){return token===N.seq&&fail(e)}
 if(page==='hinweise')alertDraw()
}
const alertOpen=r=>r.cve?showCve(r.cve):dialog(raw(r.title),h('p',{text:r.text||'Keine weiteren Angaben.'}),h('p',{cls:'caption'},T('Regel'),': ',raw(r.rule_name),' · '+stamp(r.created)),r.url?h('p',null,link('Quelle öffnen',r.url)):null,taskSource('tasks.fromAlerts',alertTask(r)))
// Verschickt, aber mit Fehlertext: Der Mailserver hat einzelne Empfänger abgelehnt.
const sentState=s=>s.state==='gesendet'&&s.error?'teil':s.state
const alertLine=(r,after)=>[h('button',{type:'button',cls:'linkish',onclick:()=>alertOpen(r)},raw(alertTitle(r))),h('small',null,raw(r.rule_name),' · '+stamp(r.created),r.done?' · '+T('bestätigt von')+' ':'',r.done?raw(r.done_by):''),h('span',{cls:'tags'},tag(...A_LEVEL[r.level]),r.sent.map(s=>h('span',{cls:'tag '+({fehler:'red',teil:'orange'}[sentState(s)]||'plain'),title:s.error?T(s.error):s.tried?stamp(s.tried):null},(s.stage===2?T('Eskalation')+' ':'')+T(A_CHANNEL[s.channel])+': '+T(A_STATE[sentState(s)])))),
 isFeatureEnabled('tasks.atSource')?taskTag('hinweis',String(r.id)):null,
 r.done||!isFeatureEnabled('tasks.fromAlerts')?null:h('button',{type:'button',cls:'quiet',data:{key:'aufgabe '+r.id},'aria-label':'Maßnahme anlegen: '+r.title,onclick:()=>newTask(alertTask(r)),text:'+ Maßnahme'}),
 r.done?null:h('button',{type:'button',data:{key:'fertig '+r.id},'aria-label':'Bestätigen: '+r.title,onclick:()=>alertDone({id:r.id},after),text:'Bestätigen'})]
async function alertDone(what,after=alertPage){try{await post('/hinweise/erledigt',what);pool=new Map();const d=await get('/hinweise');alertBadge(d);await after()}catch(e){fail(e)}}
VIEWS.hinweise=async({o,tiny})=>{const d=await shared('/hinweise'),open=d.rows.filter(r=>!r.done);return tiny?big(d.open,'offene Hinweise',d.open?'offen':'gut'):[open.length?lines(open.slice(0,o.anzahl).map(r=>alertLine(r,()=>drawBoard()))):none(d.rules.length?'Keine offenen Hinweise.':'Noch keine Regel angelegt.'),pageLink('hinweise','Alle Hinweise und Regeln')]}

const fieldOf=key=>N.info.fields.find(f=>f[0]===key)
const conditionText=c=>{const [,name,kind,values]=fieldOf(c.feld),value=kind==='wahl'?T(values.find(v=>v[0]===c.wert)?.[1]):kind==='land'?T(N.info.regions.find(r=>r[0]===c.wert)?.[1]||flagged(c.wert)):kind==='zahl'?c.wert.toLocaleString(LOCALE):c.wert;return T(name)+' '+T({ab:'ab',bis:'höchstens',ist:'=',nicht:'ist nicht',enthaelt:'enthält'}[c.op])+' '+value}
const ruleText=r=>r.gruppen.flatMap((g,i)=>[i?h('b',{text:' oder '}):null,...g.flatMap((c,k)=>[k?h('small',{text:' und '}):null,h('span',{cls:'tag plain'},raw(conditionText(c)))])])
function alertDraw(){
 const d=N.info,open=d.rows.filter(r=>!r.done),shown=N.all?d.rows:open,admin=!!d.settings&&isFeatureEnabled('alerts.rules')
 fill('hwRows',shown.length?h('ul',{cls:'widgetList'},shown.map(r=>h('li',{cls:r.done?'done':''},alertLine(r)))):h('p',{cls:'empty',text:d.rules.length?'Keine offenen Hinweise.':'Noch keine Regel angelegt. Unten gibt es Vorschläge.'}))
 $('hwAll').hidden=!open.length;$('hwOld').setAttribute('aria-pressed',String(N.all));$('hwOld').hidden=open.length===d.rows.length&&!N.all
 fill('hwRules',d.rules.length?h('ul',{cls:'widgetList'},d.rules.map(r=>h('li',{cls:r.aktiv?'':'done'},h('b',null,raw(r.name)),h('p',{cls:'ruleText'},ruleText(r)),h('small',{text:[r.takt==='taeglich'?'einmal täglich gesammelt':'sofort',r.kanaele.length?r.kanaele.map(k=>T(A_CHANNEL[k])).join(', '):'nur in Lagebild',r.eskalation.stunden?'Eskalation nach '+plural(r.eskalation.stunden,'Stunde','Stunden'):''].filter(Boolean).map(T).join(' · ')}),h('span',{cls:'tags'},tag(...A_LEVEL[r.stufe]),r.aktiv?null:tag('Aus','plain')),
  admin?[h('button',{type:'button',data:{key:'regel '+r.id},'aria-label':'Bearbeiten: '+r.name,onclick:()=>ruleForm(r),text:'Bearbeiten'}),h('button',{type:'button','aria-label':'Löschen: '+r.name,onclick:()=>sure('Regel löschen?','Bereits erzeugte Hinweise bleiben erhalten, wartende Nachrichten entfallen.','Löschen',()=>post('/regeln/loeschen',{id:r.id}).then(alertPage).catch(fail)),text:'Löschen'})]:null))):h('p',{cls:'caption',text:'Es gibt noch keine Regel.'}))
 $('hwAdmin').hidden=!admin
 if(!admin)return
 fill('hwTemplates',h('button',{type:'button',cls:'primary',data:{key:'neue regel'},onclick:()=>ruleForm(),text:'+ Neue Regel'}),d.templates.map(t=>h('button',{type:'button',data:{key:t.name},onclick:()=>ruleForm({...copyOf(t),name:T(t.name),id:null}),text:'+ '+T(t.name)})))
}
function ruleForm(r){
 const d=N.info,rule=r?copyOf(r):{name:'',stufe:'warnung',gruppen:[[{feld:'relevanz',op:'ab',wert:80}]],id:null},ops={zahl:[['ab','ab'],['bis','höchstens']],wahl:[['ist','ist'],['nicht','ist nicht']],land:[['ist','ist'],['nicht','ist nicht']],text:[['enthaelt','enthält']]}
 rule.kanaele??=[];rule.takt??='sofort';rule.aktiv??=true;rule.eskalation??={stunden:0,kanaele:[]}
 const start=key=>{const [,,kind,v]=fieldOf(key);return {feld:key,op:ops[kind][0][0],wert:kind==='zahl'?v[1]===10?9:70:kind==='wahl'?v[0][0]:kind==='land'?'DEU':''}}
 const groups=h('div'),error=h('p',{cls:'errorText',role:'alert'}),result=h('div',{role:'status'})
 const value=c=>{
  const [,name,kind,v]=fieldOf(c.feld),set=e=>{c.wert=kind==='zahl'?+e.target.value:e.target.value}
  if(kind==='zahl')return h('input',{type:'number',min:v[0],max:v[1],step:v[1]===10?.1:1,required:true,value:c.wert,'aria-label':'Wert: '+name,oninput:set})
  if(kind==='text')return h('input',{maxlength:80,required:true,minlength:3,value:c.wert,'aria-label':'Wert: '+name,oninput:set})
  const el=h('select',{'aria-label':'Wert: '+name,onchange:set},kind==='land'?[d.regions.map(([k,n])=>option(n,k)),Object.keys(world).sort((a,b)=>country(a).localeCompare(country(b),LANG)).map(k=>new Option(countryChoice(k),k))]:v.map(([k,n])=>option(n,k)));el.value=c.wert;return el
 }
 const draw=()=>fill(groups,rule.gruppen.map((g,i)=>[i?h('p',{cls:'or'},T('oder')):null,h('fieldset',{cls:'ruleGroup'},h('legend',{text:'Alle diese Bedingungen'}),g.map((c,k)=>{
   const feld=h('select',{'aria-label':'Merkmal',data:{key:'f'+i+'.'+k},onchange:e=>{g[k]=start(e.target.value);draw()}},d.fields.map(([key,n])=>option(n,key))),op=h('select',{'aria-label':'Vergleich',data:{key:'o'+i+'.'+k},onchange:e=>{c.op=e.target.value}},ops[fieldOf(c.feld)[2]].map(([v,n])=>option(n,v)))
   feld.value=c.feld;op.value=c.op
   return h('div',{cls:'ruleRow'},feld,op,value(c),h('button',{type:'button','aria-label':'Bedingung entfernen',disabled:rule.gruppen.length===1&&g.length===1,onclick:()=>{g.splice(k,1);if(!g.length)rule.gruppen.splice(i,1);draw()},text:'✕'}))
  }),h('button',{type:'button',disabled:g.length>=10,data:{key:'und'+i},onclick:()=>{g.push(start(['eigene_stufe','weltweite_stufe'].includes(g[0].feld)?'eigene_stufe':'cvss'));draw()},text:'+ und'}))]),h('button',{type:'button',disabled:rule.gruppen.length>=10,data:{key:'oder'},onclick:()=>{rule.gruppen.push([start('relevanz')]);draw()},text:'+ oder'}))
 const pick=(key,list)=>{const el=h('select',{onchange:e=>{rule[key]=e.target.value}},list.map(([v,n])=>option(n,v)));el.value=rule[key];return el}
 const boxes=target=>h('div',{cls:'checkRow'},Object.entries(A_CHANNEL).map(([k,n])=>h('label',{cls:'check'},h('input',{type:'checkbox',checked:target.kanaele.includes(k),disabled:!d.channels.includes(k)&&!target.kanaele.includes(k),onchange:e=>{target.kanaele=e.target.checked?[...target.kanaele,k]:target.kanaele.filter(x=>x!==k)}}),n,d.channels.includes(k)?null:h('small',{text:' nicht eingerichtet'}))))
 const body=()=>{const {id,changed,author,...data}=rule;return {...data,...(id!=null&&{id,changed})}}
 const go=async(path,then)=>{error.words='';try{then(await post(path,body()))}catch(e){error.words=e.message}}
 draw()
 formDialog(rule.id==null?'Neue Regel':'Regel bearbeiten',h('form',{cls:'aiForm',onsubmit:e=>{e.preventDefault();go('/regeln/speichern',async x=>{closeDialog();$('hwState').words=x.known?'Gespeichert. '+plural(x.known,'vorhandener Treffer gilt','vorhandene Treffer gelten')+' als bekannt, gemeldet wird ab jetzt Neues.':'Gespeichert.';await alertPage()})}},
  h('label',{cls:'wide'},'Name',h('input',{maxlength:120,required:true,value:rule.name,oninput:e=>{rule.name=e.target.value}})),h('div',null,groups),
  h('label',null,'Stufe',pick('stufe',[['info','Hinweis'],['warnung','Warnung'],['alarm','Alarm']])),h('label',null,'Versand',pick('takt',[['sofort','Sofort'],['taeglich','Einmal täglich gesammelt']])),
  h('div',null,h('b',{text:'Zusätzlich senden an'}),boxes(rule)),h('label',null,'Eskalation nach Stunden (0 = aus)',h('input',{type:'number',min:0,max:168,required:true,value:rule.eskalation.stunden,oninput:e=>{rule.eskalation.stunden=+e.target.value}})),h('div',null,h('b',{text:'Unbestätigtes dann erneut an'}),boxes(rule.eskalation)),
  h('div',null,h('label',{cls:'check'},h('input',{type:'checkbox',checked:rule.aktiv,onchange:e=>{rule.aktiv=e.target.checked}}),'Regel ist eingeschaltet')),error,
  h('div',{cls:'flex'},h('button',{type:'submit',cls:'primary',text:'Speichern'}),h('button',{type:'button',onclick:()=>go('/regeln/probe',x=>fill(result,h('p',null,h('b',{text:plural(x.total,'Treffer','Treffer')+' im aktuellen Bestand'})),x.rows.length?h('ul',null,x.rows.map(t=>h('li',null,raw(t.title),t.text?' · '+T(t.text):''))):null)),text:'Probelauf'})),h('div',null,result,h('p',{cls:'caption',text:'Fehlt zu einer Bedingung die Angabe, trifft sie nicht zu. Jeder Sachverhalt wird je Regel nur einmal gemeldet.'}))))
}
const C_FIELDS={hwQuiet:'ruhe',hwFrom:'von',hwTo:'bis',hwAlarm:'alarm',hwZone:'zone',hwDigest:'sammel',hwMax:'stunde',hwFull:'voll',mOn:'email_an',mHost:'email_host',mPort:'email_port',mSafe:'email_schutz',mName:'email_name',mPass:'email_passwort',mFrom:'email_von',mTo:'email_an_wen',teamsOn:'teams_an',teamsUrl:'teams_url',whOn:'webhook_an',whUrl:'webhook_url',whKey:'webhook_geheimnis'}
// Kanäle stehen in den Einstellungen unter „Integrationen“.
async function channelPage(){
 try{N.info=await get('/hinweise');if(N.info.settings&&!N.dirty)channelForm(N.info.settings)}catch(e){$('hwError').words=e.message}
}
function channelForm(s){
 $('hwZone').replaceChildren(...N.info.zones.map(([v,n])=>option(n,v)))
 for(const [id,key] of Object.entries(C_FIELDS)){
  const el=$(id)
  if(key+'_da' in s){el.value='';el.placeholder=s[key+'_da']?T('Gespeichert (leer = behalten)')+(key==='teams_url'?' · '+s.teams_ziel:key==='webhook_url'?' · '+s.webhook_ziel:''):''}
  else if(el.type==='checkbox')el.checked=s[key];else el.value=s[key]
 }
 for(const b of document.querySelectorAll('[data-test]'))b.disabled=!s[b.dataset.test+'_an']
 for(const b of document.querySelectorAll('[data-forget]'))b.hidden=!(s.email_host&&b.dataset.forget==='email'||s[b.dataset.forget+'_url_da'])
}
async function channelSend(path,data,text){
 $('hwError').words=$('hwDone').words=''
 try{await post(path,data);if(path==='/melden')N.dirty=false;$('hwDone').words=text;await channelPage()}catch(e){$('hwError').words=e.message}
}
function bindAlerts(){
 $('hwAll').onclick=()=>alertDone({all:true});$('hwOld').onclick=()=>{N.all=!N.all;alertDraw()}
 $('hwForm').oninput=()=>{N.dirty=true}
 $('hwForm').onsubmit=e=>{e.preventDefault();channelSend('/melden',Object.fromEntries(Object.entries(C_FIELDS).map(([id,key])=>[key,$(id).type==='checkbox'?$(id).checked:$(id).type==='number'?+$(id).value:$(id).value])),'Gespeichert.')}
 for(const b of document.querySelectorAll('[data-test]'))b.onclick=()=>channelSend('/melden/test',{kanal:b.dataset.test},'Testnachricht verschickt.')
 for(const b of document.querySelectorAll('[data-forget]'))b.onclick=()=>sure('Kanal löschen?','Adresse und Zugangsdaten dieses Kanals werden gelöscht, wartende Nachrichten entfallen.','Löschen',()=>{N.dirty=false;channelSend('/melden',{vergessen:b.dataset.forget},'Kanal gelöscht.')})
}
