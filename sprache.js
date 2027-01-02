'use strict'
// Sprache der Oberfläche. Im Programm und in den Daten stehen alle Texte auf Deutsch, englisch.js enthält die Übersetzung.
// Übersetzt wird erst beim Anzeigen, an einer Stelle: T(text). Was nicht im Wörterbuch steht, etwa eine Schlagzeile, bleibt wie es ist.
const wantedLang=()=>{const v=localStorage.getItem('sprache');return v==='de'||v==='en'?v:'auto'}
const browserLang=()=>(navigator.languages||[navigator.language]).map(l=>String(l).slice(0,2).toLowerCase()).find(l=>l==='de'||l==='en')||'en'
const LANG=wantedLang()==='auto'?browserLang():wantedLang(),EN=LANG==='en',LOCALE=EN?'en-GB':'de-DE'
document.documentElement.lang=LANG

const MONTHS=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec']
// Platzhalter im Wörterbuch: {n} Zahl, {d} Datum oder Zeit, {v} Version, {=} Name, der bleibt wie er ist, {} Text, der selbst wieder übersetzt wird.
const HOLES={'{n}':'(\\d+(?:[.,]\\d+)*(?:[ \\u00a0]?%)?|–)','{d}':'((?:\\d\\d\\.\\d\\d\\.(?:\\d{4})?|\\d\\d? (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sept?|Oct|Nov|Dec)(?: \\d{4})?)(?:, \\d\\d:\\d\\d(?: Uhr)?)?(?: UTC)?|\\d\\d:\\d\\d(?: Uhr)?(?: UTC)?|–|noch nie|never)',
 '{v}':'((?:[^\\s;]*\\d[^\\s;]*|[A-Z][^\\s;]*(?= [^;]*\\d))(?: [^a-zäöüß\\s;][^\\s;]*){0,8})','{=}':'(.+?)','{}':'(.+?)'}
const HOLE=/(\{[ndv=]?\})/
// Zahlen und Tage, die der Server in deutscher Schreibweise schickt
const localNumber=s=>(/^[1-9]\d{0,2}(\.\d{3})+(?=$|[ \u00a0]?%)/.test(s)?s.replace(/\./g,','):s.replace(/^(\d+),(\d{1,2})(?!\d)/,'$1.$2')).replace(/[ \u00a0]%/,'%')
const localDate=s=>s==='noch nie'?'never':s.replace(/(\d\d)\.(\d\d)\.(\d{4})?/,(all,d,m,y)=>MONTHS[m-1]?+d+' '+MONTHS[m-1]+(y?' '+y:''):all).replace(' Uhr','')
const RULES=!EN?[]:Object.entries(ENGLISH).filter(([k])=>HOLE.test(k)).map(([key,value])=>{
 const parts=key.split(HOLE),fixed=parts.filter(p=>!(p in HOLES)),kinds=parts.filter(p=>p in HOLES)
 return {kinds,value,size:fixed.join('').length,sign:fixed.reduce((a,b)=>b.length>a.length?b:a,''),
  rule:new RegExp('^'+parts.map(p=>HOLES[p]||p.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')).join('')+'$','s')}
}).sort((a,b)=>b.size-a.size||a.kinds.filter(k=>k==='{}').length-b.kinds.filter(k=>k==='{}').length)
function insert({kinds,value},found){
 const texts=found.map((v,i)=>kinds[i]==='{n}'?localNumber(v):kinds[i]==='{d}'?localDate(v):kinds[i]==='{}'?T(v):v)
 let next=0,last=''
 // {1} nennt eine Stelle ausdrücklich, {eins|viele} richtet sich nach der Zahl davor.
 return value.replace(/\{(?:([ndv=]?)|(\d)|([^{}|]*)\|([^{}|]*))\}/g,(_,kind,place,one,many)=>{
  if(many!==undefined)return last==='1'?one:many
  const text=texts[place?place-1:next++]??''
  if(kind==='n'||place&&kinds[place-1]==='{n}')last=text
  return text
 })
}
function lookup(text){
 if(Object.hasOwn(ENGLISH,text))return ENGLISH[text]
 if(DATE.test(text))return localDate(text)
 if(text.includes(' · '))return text.split(' · ').map(T).join(' · ')
 for(const r of RULES)if(text.includes(r.sign)){const m=r.rule.exec(text);if(m)return insert(r,m.slice(1))}
 // Versionsbereiche: „ab 7.0 vor 7.4; vor 6.4“ und „FortiOS (ab 7.0 vor 7.4)“
 const list=text.split(/; (?![^(]*\))/)
 if(list.length>1)return list.map(T).join('; ')
 const [,name,inner]=/^([^(]+) \((.+)\)$/s.exec(text)||[]
 if(inner&&T(inner)!==inner)return T(name)+' ('+T(inner)+')'
 if(/[^.]\.$/.test(text)){const bare=text.slice(0,-1),hit=lookup(bare);if(hit!==bare)return hit+'.'}
 // Satz für Satz, aber nur wenn schon der erste aus dem Programm stammt. Fremde Texte bleiben so unberührt.
 const sentences=text.split(/(?<=[.!?…:]) (?=[A-ZÄÖÜ„\d])/),first=sentences.length>1&&T(sentences[0])
 return first&&first!==sentences[0]?sentences.map(T).join(' '):text
}
const DATE=new RegExp('^'+HOLES['{d}']+'$'),spoken=new Map()
function T(text){
 if(!EN||typeof text!=='string'||!/\p{L}|\d\.\d/u.test(text))return text
 let hit=spoken.get(text)
 if(hit===undefined){
  const [,before,core,after]=/^(\s*)(.*?)(\s*(?:↗)?\s*)$/s.exec(text)
  hit=before+lookup(core.replace(/\s+/g,' '))+after
  if(hit===before+core.replace(/\s+/g,' ')+after)hit=text
  if(spoken.size>8000)spoken.clear()
  spoken.set(text,hit)
 }
 return hit
}
const SPOKEN=['title','aria-label','placeholder','alt','aria-valuetext']
// Wie textContent, nur in der gewählten Sprache.
Object.defineProperty(Element.prototype,'words',{set(value){this.textContent=T(value)}})
// Fremder Text, der auch bei zufällig gleichem Wortlaut nie übersetzt wird
const raw=text=>document.createTextNode(text??'')
const option=(text,value)=>new Option(T(text),value)
// Die festen Texte der HTML-Datei. Bis dahin hält style.css die Seite verborgen, damit nicht kurz Deutsch erscheint.
function translatePage(){
 if(EN){
  const walk=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT)
  while(walk.nextNode())if(!walk.currentNode.parentNode.closest('script,style,[translate=no]'))walk.currentNode.data=T(walk.currentNode.data)
  for(const name of SPOKEN)for(const el of document.querySelectorAll('['+name+']'))el.setAttribute(name,T(el.getAttribute(name)))
  for(const a of document.querySelectorAll('a[href^="/briefing.pdf"]'))a.href+='&lang=en'
  document.title=T(document.title)
 }
 for(const el of document.querySelectorAll('.langSelect')){
  el.value=wantedLang()
  el.onchange=()=>{localStorage.setItem('sprache',el.value);location.reload()}
 }
 document.documentElement.classList.add('ready')
}
