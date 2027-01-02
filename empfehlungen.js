'use strict'
// Seite „Empfehlungen“: Fristen und Empfehlungen von NIST und BSI. Die Einträge stehen in empfehlungen.json, die Fristen je Verfahren kommen aus dem Katalog von NIST.
const EM={stelle:'',alle:false,mehr:false,data:null,seq:0}
const EM_STATUS={acceptable:['zulässig','green'],deprecated:['veraltet','orange'],'legacy-use':['nur für alte Daten','red'],disallowed:['nicht zulässig','red']}
const dueTag=({tage:days,katalog})=>katalog==='verboten'?tag('nicht zulässig','red'):days==null?tag('Ohne festes Datum','plain'):days===0?tag('Heute','red'):days<0?tag('Abgelaufen','red'):tag('noch '+(days<=365?plural(days,'Tag','Tage'):num(Math.floor(days/30.44))+' Monate'),days<=90?'red':days<=365?'orange':'plain')
// Was im Katalog von NIST inzwischen anders steht als im geprüften Text, siehe check() in empfehlungen.py
const EM_CHANGED={verboten:'NIST lässt mindestens eines dieser Verfahren inzwischen nicht mehr zu. Der Text hier ist überholt.',veraltet:'NIST stuft mindestens eines dieser Verfahren inzwischen schon als veraltet ein. Der Text hier kann überholt sein.',datum:'NIST nennt für mindestens eines dieser Verfahren inzwischen ein anderes Datum. Der Text hier kann überholt sein.',
 fehlt:'NIST führt mindestens eines dieser Verfahren nicht mehr auf. Der Text hier kann überholt sein.',keine:'NIST nennt für mindestens eines dieser Verfahren kein Datum mehr. Der Text hier kann überholt sein.'}
const guideState=e=>e.katalog?h('p',{cls:'warning',text:EM_CHANGED[e.katalog]}):null
const guideTask=e=>({titel:T(e.titel),prioritaet:e.katalog==='verboten'||e.tage!=null&&e.tage<=365?'hoch':'mittel',faellig:e.tage>0?e.faellig||e.frist:e.tage===0?e.frist:'',beschreibung:[EM_CHANGED[e.katalog],e.kurz,e.grenzen].filter(Boolean).map(T).join('\n\n'),empfehlung:e.tun.map(t=>'– '+T(t)).join('\n'),bezug:[refOf('meldung','empfehlung '+e.id,T(e.titel),e.quellen[0].url)]})
function showGuide(e){
 dialog(T(e.titel),h('p',{cls:'caption',text:e.stelle+' · '+date(e.datum)}),h('p',{cls:'tags'},dueTag(e)),guideState(e),h('p',{text:e.kurz}),
  e.frist?h('p',null,T(e.fristart),': ',h('b',{text:date(e.frist)})):null,taskSource('tasks.fromNews',guideTask(e)),
  h('h3',{text:'Was ihr tun könnt'}),h('ul',{cls:'points'},e.tun.map(text=>h('li',{text}))),h('h3',{text:'Was zu beachten ist'}),h('p',{text:e.grenzen}),h('h3',{text:'Für wen das gilt'}),h('p',{text:e.fuer}),
  h('h3',{text:'Quellen'}),h('ul',null,e.quellen.map(q=>h('li',null,link(T(q.text),q.url)))),h('p',{cls:'caption',text:'Zusammenfassung von Lagebild, geprüft am '+date(EM.data?.geprueft)+'. Verbindlich ist nur der Wortlaut der Quelle.'}))
}
const guideTile=e=>tile({key:'empfehlung '+e.id,tone:e.katalog==='verboten'||e.tage!=null&&e.tage<=90?'berichtet':e.tage!=null&&e.tage<=365?'behauptet':'',sign:e.stelle,title:h('button',{type:'button',cls:'linkish',onclick:()=>showGuide(e),text:e.titel}),tags:[tag(e.stelle),dueTag(e)],
 facts:[e.frist?[e.fristart,date(e.frist)]:null,['Veröffentlicht',date(e.datum)]]},guideState(e),h('p',{text:e.kurz}))
const planRow=r=>[[h('b',null,raw(r.verfahren.join(', '))),r.umfang?[h('br'),h('small',{text:r.umfang})]:null],r.einsatz.map(T).join(', '),tag(...EM_STATUS[r.status]),r.danach?h('span',null,T('ab')+' '+date(nextDay(r.bis))+' ',tag(...EM_STATUS[r.danach])):'–',
 h('span',null,date(r.ende),r.geaendert&&r.vorher_ende&&r.vorher_ende!==r.ende?[h('br'),h('small',{text:'geändert am '+date(r.geaendert)+', vorher '+date(r.vorher_ende)})]:r.geaendert?[h('br'),h('small',{text:'geändert am '+date(r.geaendert)})]:null)]
const nextDay=day=>{const d=new Date(day+'T00:00:00Z');d.setUTCDate(d.getUTCDate()+1);return d.toISOString().slice(0,10)}
const goneTable=rows=>table(['Verfahren','Einsatz'],rows.map(r=>planRow(r).slice(0,2)))
const planTable=rows=>table(['Verfahren','Einsatz','Heute','Danach','Neuer Schutz bis'],rows.map(planRow))
const guideNews=m=>[h('span',null,link(raw(m.title),m.url)),h('small',null,raw(m.source),' · '+date(m.day)),h('span',{cls:'tags'},m.state==='new'?tag('Neu','green'):m.state==='changed'?tag('Geändert','orange'):null,m.krypto?tag('Kryptografie'):null)]
async function guidePage(){
 const token=++EM.seq
 try{const d=await get('/empfehlungen');if(token!==EM.seq||page!=='empfehlungen')return;EM.data=d;guideDraw()}
 catch(e){if(token===EM.seq)fail(e)}
}
function guideDraw(){
 const d=EM.data,of=s=>!EM.stelle||s.startsWith(EM.stelle),pick=(id,list,now,set)=>fill(id,list.map(([v,text])=>h('button',{type:'button',data:{key:String(v)},'aria-pressed':String(now===v),onclick:()=>{set(v);guideDraw()},text})))
 const failed=d.quellen.filter(q=>q.error).map(q=>q.name),news=d.meldungen.filter(m=>of(m.source)&&(EM.alle||m.krypto))
 fill('emFailed',failed.length?h('p',{cls:'warning',text:'Diese Quellen liefern gerade keine aktuellen Daten: '+failed.join(', ')+'. Es können Meldungen fehlen.'}):null)
 pick('emPick',[['','Alle Stellen'],['NIST','NIST'],['BSI','BSI']],EM.stelle,v=>{EM.stelle=v})
 fill('emRows',h('div',{cls:'tiles'},d.eintraege.filter(e=>of(e.stelle)).map(guideTile)))
 $('emChecked').words='Geprüft am '+date(d.geprueft)+' auf den Seiten von NIST und BSI.'
 $('emPlanPart').hidden=EM.stelle==='BSI'
 const main=d.plan.filter(r=>r.quanten),more=d.plan.filter(r=>!r.quanten)
 fill('emPlan',!d.plan.length?none('Die Fristen erscheinen nach dem nächsten Abruf.'):[main.length?planTable(main):null,more.length?h('details',null,h('summary',{text:'Hashfunktionen, MAC und Schlüsselableitung'}),planTable(more)):null,d.verboten.length?h('details',null,h('summary',{text:'Schon heute nicht zulässig'}),goneTable(d.verboten)):null])
 pick('emKind',[[false,'Nur Kryptografie'],[true,'Alle Meldungen']],EM.alle,v=>{EM.alle=v})
 fill('emNews',news.length?[lines((EM.mehr?news:news.slice(0,20)).map(guideNews)),news.length>20?h('button',{type:'button',cls:'moreTiles',data:{key:'mehr'},'aria-expanded':String(EM.mehr),onclick:()=>{EM.mehr=!EM.mehr;guideDraw()},text:EM.mehr?'Weniger anzeigen':'Alle '+num(news.length)+' anzeigen'}):null]:none(d.meldungen.length?'Keine Meldungen in dieser Auswahl.':'Die Meldungen erscheinen nach dem nächsten Abruf.'))
}
Object.assign(VIEWS,{
 empfehlungen:async({o,tiny})=>{
  const d=await shared('/empfehlungen'),near=d.eintraege.filter(e=>e.tage>=0&&e.tage!=null&&e.tage<=d.bald);EM.data??=d
  return tiny?big(near.length,'Fristen in 12 Monaten',near.length?'betroffen':''):[lines(d.eintraege.slice(0,o.anzahl).map(e=>[h('button',{type:'button',cls:'linkish',onclick:()=>showGuide(e),text:e.titel}),h('small',{text:e.stelle+' · '+(e.frist?date(e.frist):date(e.datum))}),h('span',{cls:'tags'},dueTag(e))])),pageLink('empfehlungen','Alle Empfehlungen')]
 }
})
