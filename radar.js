'use strict'
// Persönliche Relevanz an jeder Meldung, „Was betrifft uns wirklich?“ und die Seite „Branchenradar“.
const REL_TONE={4:'red',3:'orange',2:'',1:'plain'}
const relevanceTag=r=>r&&isFeatureEnabled('relevance')?h('span',{cls:'tag relevance '+REL_TONE[r.step],title:T(r.level)+(r.reasons.length?': '+r.reasons.map(T).join(', '):'')},h('span',{cls:'sr',text:'Relevanz '}),'◎ '+r.score):null
const nameTags=names=>(isFeatureEnabled('relevance')&&names||[]).map(n=>h('span',{cls:'tag named'},'★ ',raw(n)))
function relevancePart(r){
 return r&&isFeatureEnabled('relevance')?h('section',{cls:'relevanceBox'},h('h3',{text:'Persönliche Relevanz'}),h('p',null,h('b',{text:r.score+'/100'}),' – ',T(r.level),' ',nameTags(r.names)),r.reasons.length?h('ul',null,r.reasons.map(text=>h('li',{text}))):null,
  h('details',null,h('summary',{text:'Berechnung ansehen'}),table(['Merkmal','Punkte','Höchstens','Grundlage'],r.parts.map(p=>[p.name,p.points.toLocaleString(LOCALE),num(p.most),p.text||'–'])),r.gaps.length?[h('p',{text:'Was fehlt:'}),h('ul',null,r.gaps.map(text=>h('li',{text})))]:null,h('p',{cls:'caption',text:'Der Wert ordnet nach Dringlichkeit. Er ist keine Eintrittswahrscheinlichkeit.'}))):null
}
// --- Was betrifft uns wirklich? -------------------------------------------
const URGENCY_TONE={4:'red',3:'orange',2:'yellow',1:'plain'}
const riskTile=r=>tile({key:'risiko '+r.key,sign:r.kind==='vorfall'?'Lieferant':'updates',tone:r.step===4?'berichtet':r.step===3?'behauptet':'',title:h('button',{type:'button',cls:'linkish',onclick:()=>showRisk(r)},raw(r.title)),tags:[tag(r.urgency,URGENCY_TONE[r.step]),relevanceTag(r),nameTags(r.names),r.task&&isFeatureEnabled('tasks.atSource')?tag(...T_STATE[r.task.status]):null],
 foot:[h('b',{text:r.advice}),h('small',{text:date(r.day)})]},r.subject&&r.subject!==r.title?h('p',null,raw(r.subject),r.count>1?h('small',{text:' und '+plural(r.count-1,'weitere Schwachstelle','weitere Schwachstellen')}):null):null,h('ul',{cls:'points'},r.reasons.slice(0,3).map(text=>h('li',{text}))))
function showRisk(r){
 dialog(raw(r.title),h('p',{cls:'tags'},tag(r.urgency,URGENCY_TONE[r.step]),r.status?tag(...STATUS[r.status]):null),relevancePart(r),taskSource('tasks.fromRisks',{titel:r.title,prioritaet:r.step>=4?'kritisch':r.step===3?'hoch':'mittel',beschreibung:r.reasons.map(T).join('\n'),empfehlung:[r.advice,r.note].filter(Boolean).map(T).join('\n'),bezug:[refOf('risiko',r.key,r.title,r.sources[0]?.url),...(r.cve?[refOf('cve',r.cve,r.cve,'https://nvd.nist.gov/vuln/detail/'+r.cve)]:[])]}),
  h('h3',{text:'Empfohlene Maßnahme'}),h('p',null,h('b',{text:r.advice}),r.note?[h('br'),raw(T(r.note))]:null),
  table(['Betroffen','Angabe'],[['Produkte',r.products.join(', ')||'–'],['Eigene Systeme',r.systems.length?h('span',null,r.systems.map((s,i)=>[i?', ':'',h('button',{type:'button',cls:'linkish',onclick:()=>showSystem(s.id)},raw(s.name))]),r.hosts>r.systems.length?' '+T('und '+num(r.hosts-r.systems.length)+' weitere'):''):r.hosts?num(r.hosts):'–'],['Lieferanten',r.suppliers.join(', ')||'–'],['Letzte Änderung',date(r.day)]]),
  r.cves.length?[h('h3',{text:plural(r.count,'Schwachstelle','Schwachstellen')}),h('p',{cls:'flex'},r.cves.map(id=>cveButton(id)),r.count>r.cves.length?h('small',{text:'und '+num(r.count-r.cves.length)+' weitere'}):null)]:null,
  h('h3',{text:'Quellen'}),h('ul',null,r.sources.map(s=>h('li',null,link(raw(T(s.text)),s.url),' ',h('small',null,raw(s.source))))))
}
Object.assign(VIEWS,{
 betrifft:async({o,d,tiny})=>{
  const a=await shared('/risiken'),level=a.level
  if(tiny)return big(a.total,'eigene Risiken',a.total?'betroffen':'gut')
  return [h('p',{cls:'flex'},tag(level.score==null?'Eigene Stufe unbekannt':'Eigene Stufe '+level.level+' · '+level.score,['plain','green','orange','orange','red'][level.step]),h('span',{cls:'caption',text:a.total?plural(a.total,'Risiko','Risiken')+' mit eigener Betroffenheit':'Kein eigenes Risiko gefunden.'})),
   a.rows.length?h('div',{cls:'tiles'},a.rows.slice(0,o.anzahl).map(riskTile)):null,!a.rows.length&&level.missing.length?[h('p',{text:'Das heißt nicht „sicher“. Was fehlt:'}),h('ul',{cls:'points'},level.missing.map(text=>h('li',{text})))]:null,pageLink('risikoprofil','Risikoprofil anpassen')]
 },
 radarlage:async({o})=>{const r=await radarOf(o);return radarReady(r)&&[big(r.total.now,r.total.now===1?'Vorfall':'Vorfälle'),radarActivity(r),radarSpan(r)]},
 radarverlauf:async ctx=>{const r=await radarOf(ctx.o),box=h('div');if(!radarReady(r))return radarEmpty();ctx.after(()=>radarChart(box,r,!ctx.tiny));return [box,radarSpan(r)]},
 radarvergleich:async({o})=>{const r=await radarOf(o);return radarReady(r)?[barBox(r.sectors.filter(s=>s.now).slice(0,o.anzahl).map(s=>[s.name,s.now,trendText(s)])),radarSpan(r)]:radarEmpty()},
 radararten:async({o})=>{const r=await radarOf(o);return radarReady(r)?[barBox(r.kinds.slice(0,o.anzahl).map(s=>[s.name,s.now,trendText(s)])),radarSpan(r)]:radarEmpty()}
})

// --- Branchenradar --------------------------------------------------------
const RR={chosen:JSON.parse(localStorage.getItem('radar')||'[]'),span:'30',data:null,seq:0}
const radarOf=o=>shared('/radar',{branche:o.radar,tage:o.spanne})
const radarReady=r=>!!r?.since
const radarEmpty=()=>none('Das Archiv entsteht mit dem ersten Abruf in dieser Version.')
const trendText=c=>c.before==null?'':c.percent==null?T('davor keiner'):(c.percent>0?'▲ +':c.percent<0?'▼ −':'＝ ')+Math.abs(c.percent)+' %'
const radarSpan=r=>note('Daten vom '+date(r.start)+' bis '+date(r.end)+(r.complete?'':'. Ältere Daten liegen noch nicht vor')+(r.comparable?', verglichen mit dem gleich langen Zeitraum davor':r.sparse?'. Für einen Vergleich fehlen Daten von zu vielen Tagen':'. Für einen Vergleich reicht der Bestand noch nicht')+'.')
const radarActivity=r=>{const a=r.activity;return h('p',null,tag((a.step?['','● ','● ','▲ ','■ '][a.step]:'? ')+T(a.level),['plain','green','','orange','red'][a.step]),' ',h('small',{text:a.usual==null?a.sparse?'Für eine Einordnung fehlen Daten von zu vielen Tagen.':'Für eine Einordnung braucht es zwei Wochen Vergleich.':plural(a.now,'Vorfall','Vorfälle')+' in 7 Tagen, üblich sind '+a.usual.toLocaleString(LOCALE)}))}
const radarChart=(box,r,table)=>columns(box,{days:r.series.map(s=>s.day),series:[{name:'mit Bericht oder Bestätigung',short:'belegt',color:'var(--s1)',values:r.series.map(s=>s.sure)},{name:'unbestätigt',color:'var(--axis)',values:r.series.map(s=>s.claimed)}],unit:'Vorfälle',per:r.step===7?'Woche bis':'Tag',table,pick:()=>{}})
async function radarPage(){
 const token=++RR.seq
 try{
  if(!P.info)P.info=await get('/profil')
  // Presseberichte kennen nur die groben Branchen, deshalb je gewählter Familie eine Abfrage.
  const parents=!isFeatureEnabled('news')?[]:[...new Set(RR.chosen.flatMap(n=>{const own=P.info.branches.find(b=>b[0]===n)?.[1];return own?[own]:P.info.supply}))]
  const [r,...news]=await Promise.all([get('/radar',{branche:RR.chosen.join('|'),tage:RR.span}),...(parents.length||!isFeatureEnabled('news')?parents:['']).map(sector=>get('/data',{filter:'news',days:'30',sort:'relevance',sector}))])
  if(token!==RR.seq||page!=='radar')return
  RR.data=r;radarDraw(r,news.flatMap(n=>n.rows).sort((a,b)=>(b.relevance?.score??-1)-(a.relevance?.score??-1)))
 }catch(e){if(token===RR.seq)fail(e)}
}
function radarSet(change){Object.assign(RR,change);localStorage.setItem('radar',JSON.stringify(RR.chosen));radarPage()}
function radarDraw(r,news){
 const names=P.info.branches.map(b=>b[0])
 fill('raPick',h('button',{type:'button',data:{key:'alle'},'aria-pressed':String(!RR.chosen.length),onclick:()=>radarSet({chosen:[]}),text:'Alle Branchen'}),names.map(n=>h('button',{type:'button',data:{key:n},'aria-pressed':String(RR.chosen.includes(n)),onclick:()=>radarSet({chosen:RR.chosen.includes(n)?RR.chosen.filter(x=>x!==n):[...RR.chosen,n]})},symbol(n,'small'),T(n))))
 fill('raSpan',[['7','7 Tage'],['30','30 Tage'],['90','90 Tage'],['365','365 Tage']].map(([v,text])=>h('button',{type:'button',data:{key:v},'aria-pressed':String(RR.span===v),onclick:()=>radarSet({span:v}),text})))
 $('raBody').hidden=!radarReady(r);fill('raEmpty',radarReady(r)?null:radarEmpty())
 if(!radarReady(r))return
 $('raTitle').words=RR.chosen.length?RR.chosen.map(T).join(', '):'Alle Branchen'
 fill('raLage',h('div',{cls:'flex'},big(r.total.now,(r.total.now===1?T('Vorfall'):T('Vorfälle'))+' '+trendText(r.total)),shares([['bestätigt',r.states.bestaetigt||0,'var(--critical)'],['berichtet',r.states.berichtet||0,'var(--info)'],['nur behauptet',r.states.behauptet||0,'var(--serious)']])),radarActivity(r),radarSpan(r))
 fill('raNotable',r.notable.length?h('ul',{cls:'points'},r.notable.map(n=>h('li',null,T(n.what),' ',h('b',null,raw(T(n.name))),': '+num(n.now)+' '+T('statt')+' '+num(n.before)))):note(r.comparable?'Keine Angriffsart oder Gruppe hat sich mindestens verdoppelt.':'Auffälligkeiten zeigt der Radar, sobald ein vollständiger Zeitraum davor vorliegt.'))
 if(isFeatureEnabled('charts'))radarChart('raChart',r,true)
 const rows=list=>list.map(s=>[s.name,s.now,trendText(s)])
 bars('raGroups',rows(r.groups),{pick:groupPick()});bars('raKinds',rows(r.kinds));bars('raLands',r.countries.map(([c,n])=>[flagged(c),n]),{note:r.unknown?num(r.unknown)+' Vorfälle ohne bekanntes Land':''})
 bars('raSectors',rows(r.sectors.filter(s=>s.now)),{pick:n=>radarSet({chosen:RR.chosen.length===1&&RR.chosen[0]===n?[]:[n]}),active:RR.chosen.length===1?RR.chosen[0]:'',note:'Nur Vorfälle mit erkennbarer Branche. Ohne feinere Angabe zählt die allgemeine Branche.'})
 fill('raVictims',r.victims.length?h('ul',{cls:'widgetList'},r.victims.slice(0,15).map(v=>h('li',null,h('span',null,link(raw(v.title),v.url)),h('small',{text:[v.groups.join(', '),v.countries.map(flagged).join(', '),date(v.day)].filter(Boolean).join(' · ')}),h('span',{cls:'tags'},tag(...STATUS[v.status]))))):none('Keine Vorfälle in dieser Auswahl.'))
 fill('raSuppliers',r.suppliers.length?h('ul',{cls:'widgetList'},r.suppliers.map(s=>h('li',null,h('a',{href:'#lieferketten'},raw(s.suppliers.join(', '))),h('small',null,raw(s.title),' · '+date(s.day)),h('span',{cls:'tags'},tag(...STATUS[s.status]))))):note('Keiner eurer Lieferanten ist in dieser Auswahl betroffen.'))
 $('raNews').className='grid article';fill('raNews',news.length?news.slice(0,10).map(articleRow):none('Keine Berichte in dieser Auswahl.'))
}
