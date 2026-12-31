'use strict'
// Seite „Risikoprofil“ und die Anzeige der eigenen Bedrohungsstufe. Regeln und Prüfung liegen auf dem Server in profil.py und risiko.py.
const P={info:null,data:null,saved:'',seq:0,exact:localStorage.getItem('gewichte')==='genau'}
const stepOf=v=>P.info.steps.reduce((a,b)=>Math.abs(b[1]-v)<Math.abs(a[1]-v)?b:a)
const isDirty=()=>!!P.data&&JSON.stringify(P.data)!==P.saved
const editable=()=>!!state?.me.admin

// Auswahl in Stufen oder als Zahl. Ein Wert zwischen zwei Stufen bleibt erhalten und steht als eigene Zeile da.
function weightField(name,value,set,{empty}={}){
 if(P.exact&&(value!=null||!empty))return h('input',{type:'number',min:0,max:100,required:!empty,value:value??0,'aria-label':'Gewicht: '+name,data:{key:'gewicht '+name},onchange:e=>{if(e.target.value===''&&empty)set(null);else if(e.target.checkValidity())set(Math.round(+e.target.value));else e.target.reportValidity()}})
 const steps=P.info.steps,known=value==null||steps.some(s=>s[1]===value)
 const el=h('select',{'aria-label':'Gewicht: '+name,data:{key:'gewicht '+name},onchange:e=>set(e.target.value===''?null:+e.target.value)},empty?option(empty,''):null,known?null:option('Eigener Wert '+value,value),steps.map(([text,v])=>option(text,v)))
 el.value=value??'';return el
}
const weightRow=(name,label,value,set,note,options)=>h('div',{cls:'weightRow'},h('span',null,label,note?h('small',null,note):null),h('span',{cls:'weightBar','aria-hidden':'true'},h('i',{style:'width:'+(value??0)+'%'})),weightField(name,value,set,options))
const setWeight=(part,key)=>v=>{if(v==null)delete P.data[part][key];else P.data[part][key]=v;P.data.vorlage='';profileDraw()}

const typing=()=>{const at=document.activeElement;return !!P.data&&!!at?.closest('#page-risikoprofil')&&at.matches('textarea,input:not([type=checkbox])')}
async function profilePage(){
 // Wer gerade tippt, wird nicht unterbrochen. Die nächste Aktualisierung holt es nach.
 if(typing())return
 if(isDirty())return profileDraw() // Angefangene Änderungen überstehen eine Aktualisierung im Hintergrund.
 const token=++P.seq
 let info
 try{info=await get('/profil')}catch(e){return token===P.seq&&fail(e)}
 // Auch was während des Abrufs dazukam, bleibt stehen, samt dem Stand, auf dem es beruht.
 if(token!==P.seq||isDirty()||typing())return
 P.info=info;P.data=info.data;P.saved=JSON.stringify(P.data)
 if(page==='risikoprofil')profileDraw()
}
function profileDraw(){
 const d=P.data,i=P.info,org=d.organisation,name=i.templates.find(t=>t.key===(P.info.mark==='standard'&&!d.vorlage?'standard':d.vorlage))?.name
 $('prInfo').words=(i.mark==='standard'?'Es gilt das Standardprofil mit den bisherigen festen Gewichten.':'Gespeichert '+stamp(i.created)+(i.author?' von '+i.author:'')+'.')+(name&&i.mark!=='standard'?' Ausgangspunkt: '+name+'.':'')+(editable()?'':' Ändern kann es ein Verwalter.')
 $('prSave').disabled=$('prDiscard').disabled=!isDirty();$('prState').words=isDirty()?'Nicht gespeicherte Änderungen':P.note||''
 if(isDirty())P.note=''
 $('prTools').hidden=!editable();for(const f of document.querySelectorAll('#page-risikoprofil fieldset'))f.disabled=!editable()
 $('prExact').checked=P.exact
 fill('prBranches',Object.entries(Object.groupBy?.(i.branches,b=>b[1])??i.branches.reduce((a,b)=>((a[b[1]]??=[]).push(b),a),{})).map(([,list])=>list.map(([n])=>weightRow(n,[SYMBOLS[n]?symbol(n,'small'):null,T(n)],d.branchen[n]??0,setWeight('branchen',n),n==='Kritische Infrastruktur'?'gilt zusätzlich für alle Branchen der Versorgung':''))))
 fill('prOwn',d.eigene_branchen.map((b,n)=>h('div',{cls:'ownBranch'},h('input',{maxlength:60,value:b.name,placeholder:'Name der Branche','aria-label':'Name der Branche',data:{key:'eigene '+n},onchange:e=>{b.name=e.target.value;profileDraw()}}),
   h('input',{maxlength:1000,value:b.woerter.join(', '),placeholder:'Erkennungswörter, durch Komma getrennt','aria-label':'Erkennungswörter, durch Komma getrennt',data:{key:'woerter '+n},onchange:e=>{b.woerter=words(e.target.value);profileDraw()}}),weightField(b.name||'neue Branche',b.gewicht,v=>{b.gewicht=v;profileDraw()}),
   h('button',{type:'button','aria-label':'Entfernen: '+(b.name||'neue Branche'),onclick:()=>{d.eigene_branchen.splice(n,1);profileDraw()},text:'✕'}))),
  h('button',{type:'button',data:{key:'neue branche'},onclick:()=>{d.eigene_branchen.push({name:'',woerter:[],gewicht:75});profileDraw();$('prOwn').querySelector('[data-key="eigene '+(d.eigene_branchen.length-1)+'"]').focus()},text:'+ Eigene Branche'}))
 termRows(d)
 fill('prRegions',i.regions.map(([k,n])=>weightRow(n,[symbol(n,'small'),T(n)],d.regionen[k]??0,setWeight('regionen',k))))
 fill('prLands',Object.entries(d.laender).sort((a,b)=>b[1]-a[1]).map(([c,v])=>weightRow(country(c),raw(flagged(c)),v,setWeight('laender',c),'',{empty:'Entfernen'})),landPicker('Land hinzufügen',c=>{d.laender[c]=100;d.vorlage='';profileDraw()},c=>c in d.laender))
 fill('prGroups',d.gruppen.map((g,n)=>h('div',{cls:'ownBranch'},h('input',{maxlength:60,value:g.name,placeholder:'Name der Gruppe','aria-label':'Name der Gruppe',data:{key:'gruppe '+n},onchange:e=>{g.name=e.target.value;profileDraw()}}),
   h('span',{cls:'chips'},g.laender.map(c=>h('button',{type:'button',cls:'chip','aria-label':'Entfernen: '+country(c),onclick:()=>{g.laender=g.laender.filter(x=>x!==c);profileDraw()}},raw(flagged(c)),' ✕')),landPicker('Land hinzufügen',c=>{g.laender.push(c);profileDraw()},c=>g.laender.includes(c))),
   weightField(g.name||'neue Gruppe',g.gewicht,v=>{g.gewicht=v;profileDraw()}),h('button',{type:'button','aria-label':'Entfernen: '+(g.name||'neue Gruppe'),onclick:()=>{d.gruppen.splice(n,1);profileDraw()},text:'✕'}))),
  h('button',{type:'button',data:{key:'neue gruppe'},onclick:()=>{d.gruppen.push({name:'',laender:[],gewicht:75});profileDraw();$('prGroups').querySelector('[data-key="gruppe '+(d.gruppen.length-1)+'"]').focus()},text:'+ Ländergruppe'}))
 fill('prOrigin',Object.entries(d.herkunft).map(([c,v])=>weightRow('Herkunft '+country(c),raw(flagged(c)),v,setWeight('herkunft',c),'',{empty:'Entfernen'})),landPicker('Herkunftsland hinzufügen',c=>{d.herkunft[c]=75;profileDraw()},c=>c in d.herkunft))
 fill('prKinds',i.kinds.map(n=>weightRow(n,[SYMBOLS[n]?symbol(n,'small'):null,T(n)],d.arten[n]??0,setWeight('arten',n))))
 const area=(field,rows=3)=>h('label',null,i.lists[field],h('textarea',{rows,data:{key:field},placeholder:'Ein Eintrag je Zeile',onchange:e=>{org[field]=e.target.value.split('\n').map(x=>x.trim()).filter(Boolean);profileDraw()}},raw(org[field].join('\n'))))
 const pick=(field,label,list)=>{const el=h('select',{data:{key:field},onchange:e=>{org[field]=e.target.value;profileDraw()}},list.map(v=>option(v||'Keine Angabe',v)));el.value=org[field];return h('label',null,label,el)}
 fill('prOrg',h('label',null,'Unternehmensname',h('input',{maxlength:120,value:org.name,data:{key:'name'},onchange:e=>{org.name=e.target.value;profileDraw()}})),pick('branche','Unternehmensbranche',['',...i.branches.map(b=>b[0]),...d.eigene_branchen.map(b=>b.name).filter(Boolean)]),pick('groesse','Zahl der Beschäftigten',i.sizes),
  area('synonyme'),area('standorte'),area('prozesse'),area('systeme'),area('dienstleister'),area('schluesselwoerter'),area('ausschluss'),
  h('div',null,h('b',{text:'Regulatorische Rahmenbedingungen'}),h('div',{cls:'checkRow'},i.frameworks.map(f=>h('label',{cls:'check'},h('input',{type:'checkbox',checked:org.regeln.includes(f),data:{key:'regel '+f},onchange:e=>{org.regeln=e.target.checked?[...org.regeln,f]:org.regeln.filter(x=>x!==f);profileDraw()}}),raw(f))))))
 technologyRows()
 fill('prRules',rulesTable())
}
function termRows(d){
 fill('prTerms',d.begriffe.map((t,n)=>h('div',{cls:'ownBranch'},h('input',{maxlength:80,value:t.name,placeholder:'Name oder Firma','aria-label':'Name oder Firma',data:{key:'begriff '+n},onchange:e=>{t.name=e.target.value.trim();profileDraw()}}),
   h('input',{maxlength:1000,value:t.auch.join(', '),placeholder:'Weitere Schreibweisen, zum Beispiel Gmail','aria-label':'Weitere Schreibweisen von '+(t.name||'neuer Name'),data:{key:'auch '+n},onchange:e=>{t.auch=words(e.target.value);profileDraw()}}),weightField(t.name||'neuer Name',t.gewicht,v=>{t.gewicht=v;profileDraw()}),
   h('button',{type:'button','aria-label':'Entfernen: '+(t.name||'neuer Name'),onclick:()=>{d.begriffe.splice(n,1);profileDraw()},text:'✕'}))),
  h('button',{type:'button',data:{key:'neuer begriff'},onclick:()=>{d.begriffe.push({name:'',auch:[],gewicht:100});profileDraw();$('prTerms').querySelector('[data-key="begriff '+(d.begriffe.length-1)+'"]').focus()},text:'+ Name oder Firma'}))
}
// Die Aufbewahrung steht in den Einstellungen unter „Datenquellen“.
async function keepPage(){try{keepRow(await get('/profil'))}catch(e){fail(e)}}
function keepRow(i){
 const el=h('select',{'aria-label':'Aufbewahrung',data:{key:'aufbewahrung'},onchange:()=>{
  const days=+el.value,send=sure=>post('/archiv/dauer',{days,sure}).then(()=>{i.keep=days;keepRow(i)}).catch(e=>{settingsSay(e.message,true);keepRow(i)})
  days<i.keep?(keepRow(i),window.sure('Aufbewahrung verkürzen?','Ältere Tageswerte und archivierte Vorfälle werden endgültig gelöscht.','Verkürzen und löschen',()=>send(true))):send(false)
 }},i.keeps.map(([v,text])=>option(text,v)))
 el.value=i.keep;fill('prKeep',el,i.since?h('small',{text:'Daten liegen seit '+date(i.since)+' vor.'}):null)
}
const words=text=>[...new Set(text.split(/[,;\n]/).map(x=>x.trim()).filter(Boolean))]
function landPicker(label,add,taken){
 const el=h('select',{'aria-label':label,data:{key:label},onchange:e=>{if(e.target.value)add(e.target.value)}},option('+ '+T(label),''),Object.keys(world).filter(c=>!taken(c)).sort((a,b)=>country(a).localeCompare(country(b),LANG)).map(c=>new Option(countryChoice(c),c)))
 return el
}
// Die Watchlist wird sofort gespeichert, sie gehört nicht zum Profil und jeder darf sie pflegen.
function technologyRows(){
 const rate=(w,change)=>post('/watch/rate',{id:w.id,weight:w.weight,category:w.category||'',...change}).then(refreshOverview).then(technologyRows).catch(e=>{$('prError').words=e.message})
 fill('prTech',state.watch.length?state.watch.map(w=>{
  const name=[w.vendor,w.product,w.version].filter(Boolean).join(' '),kind=h('select',{'aria-label':'Art: '+name,data:{key:'art '+w.id},onchange:e=>rate(w,{category:e.target.value})},P.info.technologies.map(t=>option(t||'Art wählen',t)))
  kind.value=w.category||''
  return h('div',{cls:'weightRow tech'},h('span',null,raw(name)),kind,weightField(name,w.weight,v=>rate(w,{weight:v}),{empty:'Keine Angabe (gilt als hoch)'}))
 }):[h('p',{cls:'caption',text:'Deine Watchlist ist leer.'}),pageLink('watchlist','Produkte eintragen','button')])
}
const rulesTable=()=>{const r=P.info.rules;return [h('h3',{text:'Schwachstellen'}),table(['Merkmal','Höchstpunkte'],r.cve.map(([n,m])=>[n,num(m)])),h('h3',{text:'Vorfälle und Berichte'}),table(['Merkmal','Höchstpunkte'],r.case.map(([n,m])=>[n,num(m)])),
 h('ul',{cls:'points'},['Verwandte Merkmale zählen als Gruppe, darin gilt nur das stärkste. KEV, Zero-Day-Hinweis und EPSS ergeben zusammen höchstens die Punkte für Ausnutzung.','Behauptungen der Täter zählen 70 %, Berichte 90 %, Bestätigungen 100 %.','Ist Branche oder Land unbekannt, zählen 40 % der Punkte. Unbekannt gilt nie als ungefährlich.','Eigene Stufe: höchstens '+r.own+' Punkte aus eigenen Risiken, höchstens '+r.around+' aus dem Umfeld.','Der Wert ordnet nach Dringlichkeit. Er ist keine Eintrittswahrscheinlichkeit.'].map(text=>h('li',{text}))),h('p',{cls:'caption',text:'Fassung der Formel: '+r.formula})]}

// Vorlagen werden erst gezeigt und verglichen, dann übernommen. Angaben zur Organisation bleiben dabei stehen.
function profileTemplates(){
 dialog('Vorlage wählen',h('p',{cls:'caption',text:'Du siehst zuerst alle Gewichte. Übernommen wird nichts, bevor du es bestätigst, und danach bleibt alles änderbar.'}),h('div',{cls:'tiles'},P.info.templates.map(t=>tile({title:t.name,foot:h('button',{type:'button','aria-label':'Ansehen: '+T(t.name),onclick:()=>profilePreview(t),text:'Ansehen'})},h('p',{cls:'caption',text:t.text})))))
}
function profilePreview(t){
 const say=v=>v==null?'–':T(stepOf(v)[0])+(P.info.steps.some(s=>s[1]===v)?'':' ('+v+')')
 const rows=(list,now,next,name)=>list.filter(k=>(now[k]??null)!==(next[k]??null)).map(k=>[name(k),say(now[k]),h('b',{text:say(next[k])})])
 const part=(title,list)=>list.length?[h('h3',{text:title}),table(['Merkmal','Bisher','Neu'],list)]:null,d=P.data,n=t.data,all=[part('Branchen',rows(P.info.branches.map(b=>b[0]),d.branchen,n.branchen,k=>T(k))),part('Regionen',rows(P.info.regions.map(r=>r[0]),d.regionen,n.regionen,k=>T(P.info.regions.find(r=>r[0]===k)[1]))),
  part('Länder',rows([...new Set([...Object.keys(d.laender),...Object.keys(n.laender)])],d.laender,n.laender,flagged)),part('Angriffsarten',rows(P.info.kinds,d.arten,n.arten,k=>T(k)))]
 dialog(h('span',null,'Vorlage: ',T(t.name)),h('p',{cls:'caption',text:t.text}),all.some(Boolean)?all:h('p',{text:'Diese Gewichte gelten schon.'}),h('p',{cls:'caption',text:'Angaben zur Organisation, eigene Branchen, Ländergruppen und zugeschriebene Herkunft bleiben unverändert.'}),
  h('div',{cls:'flex'},h('button',{type:'button',cls:'primary',onclick:()=>{for(const k of ['branchen','laender','regionen','arten'])P.data[k]=copyOf(n[k]);P.data.vorlage=t.key==='standard'?'':t.key;closeDialog();profileDraw();$('prSave').focus()},text:'Ins Formular übernehmen'}),h('button',{type:'button',onclick:profileTemplates,text:'Zurück'})))
}
async function profileSave(){
 $('prError').words=''
 const sent=JSON.stringify(P.data)
 try{const r=await post('/profil/speichern',{data:JSON.parse(sent),mark:P.info.mark});P.seq++;P.info.mark=r.mark;P.saved=sent;P.note='Gespeichert. Die eigene Stufe ist neu berechnet.';await refreshOverview()}catch(e){$('prError').words=e.message}
}
function bindProfile(){
 $('prSave').onclick=profileSave
 $('prDiscard').onclick=()=>{P.data=JSON.parse(P.saved);$('prError').words='';profileDraw()}
 $('prTemplates').onclick=profileTemplates
 $('prReset').onclick=()=>profilePreview(P.info.templates.find(t=>t.key==='standard'))
 $('prExact').onchange=e=>{P.exact=e.target.checked;localStorage.setItem('gewichte',P.exact?'genau':'');profileDraw()}
 addEventListener('beforeunload',e=>{if(isDirty())e.preventDefault()})
}

// --- Eigene Bedrohungsstufe -----------------------------------------------
const changeText=(c,name)=>c?(c.value>0?'▲ +':c.value<0?'▼ −':'＝ ')+Math.abs(c.value)+' '+T(name)+(c.same?'':' *'):null
function ownChanges(m){
 const list=[changeText(m.changes.day,'zum Vortag'),changeText(m.changes.week,'zur Vorwoche')].filter(Boolean)
 return list.length?h('p',{cls:'caption changes'},list.map(t=>h('span',null,t)),[m.changes.day,m.changes.week].some(c=>c&&!c.same)?h('small',{text:'* Profil oder Formel haben sich seither geändert'}):null):h('p',{cls:'caption',text:'Ein Vergleich ist ab dem zweiten Tag möglich.'})
}
const ownGauge=m=>[gauge(m,true,'Eigene Bedrohungsstufe'),ownChanges(m),h('button',{type:'button',data:{key:'eigene stufe'},onclick:()=>ownDetails(state.mine),text:'Begründung ansehen'})]
const riskOpen=r=>r.cve?showCve(r.cve):dialog(raw(r.title),h('p',{cls:'caption',text:date(r.day)}),r.reports.length?h('ul',null,r.reports.map(a=>h('li',null,link(raw(a.title),a.url),' ',h('small',null,raw(a.source))))):h('p',{text:'Unbestätigte Behauptung einer Ransomware-Gruppe.'}))
function ownDetails(m){
 const list=rows=>rows.length?h('ul',{cls:'widgetList'},rows.map(r=>h('li',null,h('button',{type:'button',cls:'linkish',onclick:()=>riskOpen(r)},raw(r.title)),h('small',{text:'Relevanz '+r.score+' von 100 · '+date(r.day)})))):h('p',{cls:'caption',text:'Keine.'})
 dialog('Eigene Bedrohungsstufe',h('p',{cls:'leadText'},h('b',{text:m.level+(m.score==null?'':' · '+m.score+' von 100 Punkten')})),h('p',{text:m.reason}),ownChanges(m),
  table(['Faktor','Höchstens','Punkte','Beitrag','Grundlage'],m.factors.map(f=>[f.name,num(f.weight),num(f.score),f.share.toLocaleString(LOCALE),[f.value,h('br'),h('small',{text:f.rule})]])),
  h('h3',{text:'Eigene Risiken'}),list(m.top),h('h3',{text:'Umfeld'}),list(m.near),
  h('h3',{text:'Datenqualität'}),h('p',{text:'Datenabdeckung '+m.coverage+' %'+(m.until?' · Datenstand '+stamp(m.until):'')}),m.missing.length?[h('p',{text:'Was fehlt:'}),h('ul',null,m.missing.map(t=>h('li',{text:t})))]:null,
  h('p',{cls:'caption',text:'Stufen: Niedrig unter 30, Erhöht ab 30, Hoch ab 55, Kritisch ab 75 Punkten. Unter 70 % Abdeckung lautet die Stufe „Unbekannt“. Die weltweite Stufe wird davon nicht verändert.'}),h('a',{class:'button',href:'#risikoprofil',onclick:closeDialog,text:'Risikoprofil öffnen'}))
}
// Verlauf beider Stufen. Senkrechte Striche markieren Tage, an denen sich Profil oder Formel geändert haben.
function levelCourse(box,course){
 const days=dayList(course[0].day,course.at(-1).day),W=600,H=200,x=i=>days.length<2?W/2:40+i*(W-50)/(days.length-1),y=v=>H-24-(H-40)*v/100,by=Object.fromEntries(course.map(c=>[c.day,c]))
 const path=key=>{let open=false;return days.map((d,i)=>{const v=by[d]?.[key];if(v==null){open=false;return ''}const s=(open?'L':'M')+x(i).toFixed(1)+' '+y(v).toFixed(1);open=true;return s}).join('')}
 const marks=course.filter((c,i)=>i&&(c.profile!==course[i-1].profile||c.formula!==course[i-1].formula))
 // Ein Tabstopp für alle Punkte beider Reihen, die Pfeiltasten gehen sie nach Tagen durch.
 const points=course.flatMap(c=>[['world','Weltweite Stufe','var(--axis)'],['own','Eigene Stufe','var(--accent)']].filter(([key])=>c[key]!=null).map(([key,name,color])=>{
  const text=T(name)+' '+c[key]+' · '+date(c.day)
  return [key,hover(svg('circle',{cx:x(days.indexOf(c.day)),cy:y(c[key]),r:4,fill:color,tabindex:-1,role:'img','aria-label':text}),text)]
 })),dots=key=>points.filter(p=>p[0]===key).map(p=>p[1])
 points.at(-1)?.[1].setAttribute('tabindex',0)
 points.forEach(([,dot],i)=>{dot.onkeydown=e=>{
  const to=points[{ArrowLeft:i-1,ArrowRight:i+1,Home:0,End:points.length-1}[e.key]]?.[1]
  if(!to)return
  e.preventDefault();dot.setAttribute('tabindex',-1);to.setAttribute('tabindex',0);to.focus()
 }})
 fill(box,h('div',{cls:'legend'},h('span',null,h('i',{style:'background:var(--accent)'}),'Eigene Stufe'),h('span',null,h('i',{style:'background:var(--axis)'}),'Weltweite Stufe')),
  svg('svg',{cls:'course',viewBox:`0 0 ${W} ${H}`,role:'group','aria-label':'Verlauf der Bedrohungsstufen'},[0,30,55,75,100].map(v=>[svg('path',{stroke:'var(--gridline)',d:`M40 ${y(v)}H${W-10}`}),svg('text',{x:32,y:y(v)+4,'text-anchor':'end'},v)]),
   marks.map(c=>svg('path',{stroke:'var(--warning)','stroke-dasharray':'4 4',d:`M${x(days.indexOf(c.day))} 14V${H-24}`})),svg('path',{d:path('world'),fill:'none',stroke:'var(--axis)','stroke-width':2,'stroke-dasharray':'6 3'}),svg('path',{d:path('own'),fill:'none',stroke:'var(--accent)','stroke-width':2.5}),dots('world'),dots('own'),
   [...new Set([0,days.length-1])].map(i=>svg('text',{x:x(i),y:H-6,'text-anchor':days.length<2?'middle':i?'end':'start'},shortDate(days[i])))),
  marks.length?h('p',{cls:'caption',text:'Gestrichelt: Profil oder Formel geändert, die Werte davor und danach sind nicht direkt vergleichbar.'}):null,course.length<2?h('p',{cls:'caption',text:'Der Verlauf beginnt mit dem ersten Abruf in dieser Version.'}):null)
}
