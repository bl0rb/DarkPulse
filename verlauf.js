'use strict'
// Seiten „Verlauf“ und „Angreifergruppen“ sowie Abhängigkeiten von Lieferanten.
const V={span:'90',a:'',b:'',data:null,seq:0},G={q:'',id:'',seq:0,data:null}
const REASON={behoben:['Behoben','green'],geklaert:['Geklärt','green'],entfernt:['Produkt entfernt','plain'],abgelaufen:['Nicht mehr im Datenbestand','plain'],'neu bewertet':['Neu bewertet','plain'],'nicht mehr gemeldet':['Nicht mehr gemeldet','plain']}
async function coursePage(){
 const token=++V.seq
 try{const d=await get('/verlauf',{tage:V.span,...(V.a&&V.b&&{a:V.a,b:V.b})});if(token!==V.seq||page!=='verlauf')return;V.data=d;courseDraw()}
 catch(e){if(token!==V.seq)return;if(V.a&&V.b){$('veError').words=e.message;V.a=V.b='';if(V.data)courseDraw()}else fail(e)}
}
const riskLine=r=>[h('b',null,raw(r.title)),h('small',{text:'offen seit '+date(r.first)+' · '+plural(r.days,'Tag','Tage')+' · höchste Relevanz '+r.peak}),h('span',{cls:'tags'},tag('Relevanz '+r.score,r.score>=80?'red':r.score>=60?'orange':'plain'))]
const goneLine=r=>[h('b',null,raw(r.title)),h('small',{text:'beendet '+date(r.gone)+' nach '+plural(r.days,'Tag','Tagen')}),h('span',{cls:'tags'},tag(...(REASON[r.reason]||[r.reason,'plain'])))]
function courseDraw(){
 const d=V.data
 fill('veSpan',[['7','7 Tage'],['30','30 Tage'],['90','90 Tage'],['365','365 Tage']].map(([v,text])=>h('button',{type:'button',data:{key:v},'aria-pressed':String(V.span===v),onclick:()=>{V.span=v;coursePage()},text})))
 $('veInfo').words=d.first?'Tageswerte liegen seit '+date(d.first)+' vor.':'Der Verlauf beginnt mit dem ersten Abruf in dieser Version.'
 if(d.course.length)levelCourse($('veChart'),d.course);else fill('veChart')
 fill('veOpen',d.open.length?lines(d.open.slice(0,30).map(riskLine)):none('Zurzeit ist kein eigenes Risiko offen.'));fill('veGone',d.gone.length?lines(d.gone.slice(0,30).map(goneLine)):none('In diesem Zeitraum endete kein Risiko.'))
 $('veFresh').words=d.fresh?plural(d.fresh,'Risiko kam','Risiken kamen')+' in den letzten 7 Tagen dazu.':''
 for(const [id,v] of [['veA',V.a],['veB',V.b]]){$(id).min=d.first||'';$(id).max=d.end;if(document.activeElement!==$(id))$(id).value=v}
 const c=d.compare,arrow=(a,b)=>a==null||b==null?(a??'–')+' → '+(b??'–'):a+' → '+b+(b===a?'':' ('+(b>a?'+':'−')+Math.abs(b-a)+')'),list=(title,rows,view)=>rows.length?[h('h3',{text:title}),h('ul',{cls:'points'},rows.slice(0,20).map(r=>h('li',null,raw(r.title),' ',h('small',{text:view(r)}))),rows.length>20?h('li',{text:'und '+num(rows.length-20)+' weitere'}):null)]:null
 fill('veCompare',c?[table(['Wert',date(c.old.day)+' → '+date(c.new.day)],[['Eigene Stufe',arrow(c.old.own,c.new.own)],['Weltweite Stufe',arrow(c.old.world,c.new.world)],['Eigene Risiken',arrow(c.old.risks,c.new.risks)],['Datenabdeckung',arrow(c.old.coverage,c.new.coverage)]]),c.same?null:h('p',{cls:'warning',text:'Zwischen beiden Tagen haben sich Risikoprofil oder Formel geändert. Die Werte sind nicht direkt vergleichbar.'}),
  list('Neu hinzugekommen',c.added,r=>'Relevanz '+r.score),list('Nicht mehr dabei',c.removed,r=>'Relevanz '+r.score),list('Verändert',c.moved,r=>arrow(r.before,r.score)),!c.added.length&&!c.removed.length&&!c.moved.length?note('Die Risiken sind an beiden Tagen gleich.'):null]:null)
 fill('veProfiles',d.profiles.length?[h('h3',{text:'Änderungen am Risikoprofil'}),h('ul',{cls:'points'},d.profiles.map(p=>h('li',null,date(p.day),p.author?[' · ',raw(p.author)]:null)))]:null)
}

// --- Angreifergruppen -----------------------------------------------------
async function groupPage(){
 const token=++G.seq
 try{const d=await get('/akteure',G.id?{id:G.id}:{q:G.q});if(token!==G.seq||page!=='gruppen')return;G.data=d;G.id?groupDraw(d):groupList(d)}
 catch(e){if(token!==G.seq)return;if(G.id){G.id='';$('grInfo').words=e.message;groupPage()}else fail(e)}
}
// Ohne die Seite der Gruppen bleibt der Name reiner Text, statt ein Knopf ohne Wirkung zu sein.
const groupPick=()=>isFeatureEnabled('threatActors')?groupOpen:undefined
const groupOpen=id=>{G.id=id;if(page==='gruppen')groupPage().then(()=>$('pageTitle').focus({preventScroll:true}));else location.hash='#gruppen'}
const groupSave=async(change,field)=>{try{await post('/akteure/merken',change);if(field)field.value='';pool=new Map();await groupPage()}catch(e){$('grInfo').words=e.message}}
const watchButton=a=>h('button',{type:'button',data:{key:'beobachten '+a.key},'aria-pressed':String(a.watched),'aria-label':(a.watched?'Nicht mehr beobachten: ':'Beobachten: ')+a.name,onclick:()=>groupSave({key:a.key,watched:!a.watched}),text:a.watched?'★ Beobachtet':'☆ Beobachten'})
function groupList(d){
 $('grSearch').hidden=false;$('grBody').className='tiles'
 $('grInfo').words=d.total?plural(d.total,'Gruppe','Gruppen')+' mit Vorfällen seit '+date(d.since)+(d.rows.length<d.total?', '+num(d.rows.length)+' angezeigt':''):'Keine Gruppe gefunden.'
 fill('grBody',d.rows.map(a=>tile({key:a.key,sign:'Ransomware',title:h('button',{type:'button',cls:'linkish',data:{key:'gruppe '+a.key},onclick:()=>groupOpen(a.key)},raw(a.name)),figure:num(a.month),unit:'Vorfälle in 30 Tagen',facts:[['Seit '+date(d.since),num(a.total)],['Davon belegt',num(a.sure)],['Zuletzt',date(a.last)]],foot:watchButton(a)})))
}
function groupDraw(a){
 $('grSearch').hidden=true;$('grInfo').words='';$('grBody').className=''
 const rows=list=>list.map(x=>[x.name,x.now,x.sure==null?'':num(x.sure)+' '+T('belegt')]),chart=h('div'),merge=h('input',{maxlength:100,placeholder:'Andere Schreibweise','aria-label':'Andere Schreibweise dieser Gruppe',data:{key:'zuordnen '+a.key}})
 fill('grBody',h('p',null,h('button',{type:'button',data:{key:'zurueck'},onclick:()=>{G.id='';groupPage()},text:'← Alle Gruppen'})),
  h('article',{cls:'panel pad'},h('div',{cls:'flex'},signHead(h('h2',null,raw(a.name)),'maske'),h('span',{cls:'right'},watchButton(a))),
   h('p',{cls:'warning',text:'Zuordnungen stammen von Leak-Seiten und Presseberichten. Ob eine Gruppe wirklich verantwortlich ist, ist damit nicht bewiesen.'}),
   h('div',{cls:'flex'},big(a.total,a.total===1?'Vorfall':'Vorfälle'),shares([['bestätigt',a.states.bestaetigt||0,'var(--critical)'],['berichtet',a.states.berichtet||0,'var(--info)'],['nur behauptet',a.states.behauptet||0,'var(--serious)']])),
   h('dl',{cls:'facts'},[['Schreibweisen in den Quellen',a.names.join(', ')],['Eigene Zuordnung',a.aliases.length?a.aliases.join(', '):''],['Erster Vorfall im Archiv',date(a.first)],['Letzter Vorfall',date(a.last)],['Persönliche Relevanz',a.current?'höchstens '+a.relevance+' von 100, '+num(a.relevant)+' von '+num(a.current)+' aktuellen Vorfällen ab 60':'Keine aktuellen Vorfälle']].filter(f=>f[1]).map(([k,v])=>h('div',null,h('dt',{text:k}),h('dd',{text:v}))))),
  h('article',{cls:'panel pad'},headline('Aktivität','verlauf'),chart,note('Daten vom '+date(a.since)+' bis '+date(a.end)+'.')),
  h('div',{cls:'columns'},h('article',{cls:'panel pad'},headline('Betroffene Branchen','raster'),barBox(rows(a.sectors))),h('article',{cls:'panel pad'},headline('Betroffene Länder','globus'),barBox(a.countries.map(([c,n])=>[flagged(c),n])))),
  h('article',{cls:'panel pad'},headline('Beobachtete Angriffsarten','angriff'),barBox(rows(a.kinds)),note('Abgeleitet aus Themen und Überschriften. Einzelne Angriffstechniken nennen die angebundenen Quellen nicht, deshalb stehen hier keine.')),
  h('article',{cls:'panel pad'},headline('Vorfälle','angriff'),lines(a.cases.map(c=>[h('span',null,link(raw(c.title),c.url)),h('small',{text:[c.exact?c.branches.map(T).join(', '):c.sector==='Unbekannt'?'':T(c.sector),c.countries.map(flagged).join(', '),date(c.day)].filter(Boolean).join(' · ')}),h('span',{cls:'tags'},tag(...STATUS[c.status]))]))),
  h('article',{cls:'panel pad'},headline('Schreibweisen zusammenlegen','maske'),h('p',{cls:'caption',text:'Führt eine Quelle dieselbe Gruppe unter einem anderen Namen, lässt sich dieser hier zuordnen. Das ist eure Entscheidung und wird als eigene Zuordnung gekennzeichnet.'}),
   h('form',{cls:'inlineForm',onsubmit:e=>{e.preventDefault();groupSave({key:merge.value,target:a.key},merge)}},merge,h('button',{type:'submit',text:'Zuordnen'})),a.aliases.length?h('p',{cls:'chips'},a.aliases.map(n=>h('button',{type:'button',cls:'chip','aria-label':'Zuordnung aufheben: '+n,onclick:()=>groupSave({key:n,target:''})},raw(n),' ✕'))):null))
 radarChart(chart,a,true)
}

// --- Abhängigkeiten -------------------------------------------------------
const dependencyLine=r=>[h('b',null,raw(r.name)),h('small',null,[...r.reasons,...r.gaps].map(T).join(' · ')),h('span',{cls:'tags'},r.state==='gemeldet'||r.state==='behauptet'?tag(...O_STATES[r.state]):null,r.until?tag('Vertrag endet '+date(r.until),'orange'):null,tag('Abhängigkeit '+r.score,r.score>=80?'red':r.score>=60?'orange':'plain'))]
const dependencyBox=(d,most)=>d.total?[h('div',{cls:'figures'},[['Lieferanten',d.total],['hohe Abhängigkeit ohne Ersatz',d.alone],['Verträge enden in 90 Tagen',d.expiring]].map(([n,v])=>h('div',null,h('strong',{text:num(v)}),h('span',{text:n})))),lines(d.rows.slice(0,most).map(dependencyLine)),d.groups.length?[h('h3',{text:'Mehrere Lieferanten im selben Konzern'}),h('ul',{cls:'points'},d.groups.map(g=>h('li',null,h('b',null,raw(g.name)),': ',raw(g.names.join(', ')))))]:null]:none('Noch keine eigenen Lieferanten hinterlegt.')
async function dependencyPanel(){try{const d=await shared('/abhaengigkeiten');if(page==='lieferketten')fill('depRows',dependencyBox(d,20))}catch(e){fill('depRows',h('p',{cls:'errorText',text:e.message}))}}

Object.assign(VIEWS,{
 risikoverlauf:async({o})=>{const d=await shared('/verlauf',{tage:o.spanne});return d.course.length?[h('div',{cls:'figures'},[['offen',d.open.length],['neu in 7 Tagen',d.fresh],['beendet',d.gone.length]].map(([n,v])=>h('div',null,h('strong',{text:num(v)}),h('span',{text:n})))),d.open.length?lines(d.open.slice(0,o.anzahl).map(riskLine)):null,pageLink('verlauf','Verlauf öffnen')]:none('Der Verlauf beginnt mit dem ersten Abruf in dieser Version.')},
 behoben:async({o})=>{const d=await shared('/verlauf',{tage:o.spanne}),fixed=d.gone.filter(r=>r.reason==='behoben'||r.reason==='geklaert');return fixed.length?lines(fixed.slice(0,o.anzahl).map(goneLine)):none('Im Zeitraum ist kein Risiko nachweislich behoben. Was nur aus dem Datenbestand fiel oder was Tenable nicht mehr meldet, zählt hier nicht.')},
 beobachtet:async({o})=>{const d=await shared('/akteure'),list=d.rows.filter(a=>a.watched);return list.length?lines(list.slice(0,o.anzahl).map(a=>[h('button',{type:'button',cls:'linkish',onclick:()=>groupOpen(a.key)},raw(a.name)),h('small',{text:plural(a.month,'Vorfall','Vorfälle')+' in 30 Tagen · zuletzt '+date(a.last)})])):[none('Noch keine Gruppe beobachtet.'),pageLink('gruppen','Gruppen ansehen')]},
 abhaengig:async({o})=>dependencyBox(await shared('/abhaengigkeiten'),o.anzahl)
})
function bindCourse(){
 $('veForm').onsubmit=e=>{e.preventDefault();$('veError').words='';V.a=$('veA').value;V.b=$('veB').value;coursePage()}
 let wait;$('grQ').oninput=()=>{clearTimeout(wait);wait=setTimeout(()=>{G.q=$('grQ').value;groupPage()},250)}
}
