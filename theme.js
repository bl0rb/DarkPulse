'use strict'
// Aussehen: Farbschema, Akzent, Dichte und Bewegung, dazu Name, Logo und Farben dieses Servers. Läuft vor dem ersten Zeichnen, damit nie kurz ein falsches Design erscheint.
// Die Farben stehen in style.css, die sechs älteren Designs mit ihren Effekten in designs.css. Dieselben Namen prüft funktionen.py.
const THEMES={graphite:['Graphite','Neutrales Anthrazit mit Stahlblau'],slate:['Slate','Kühles, sachliches Dunkelblau'],sage:['Sage','Dunkelgrau mit gedämpftem Grün'],carbon:['Carbon','Nahezu ohne Farbe'],paper:['Paper','Hell, für helle Räume'],system:['System','Folgt der Einstellung des Geräts'],
 strix:['Strix','Orange auf dunklem Violett'],flux:['Flux','Leuchtendes Türkisgrün'],eclipse:['Eclipse','Violett mit Radar-Ringen'],signal:['Signal','Heller Kopf in Mintgrün'],prism:['Prism','Violett und Blau'],klassisch:['Klassisch','Das erste Design in Blau und Türkis'],
 eigen:['Firmenfarben','Die Farben dieses Servers']}
const CLASSIC=['strix','flux','eclipse','signal','prism','klassisch']
const ACCENTS={'':'Wie das Design',blau:'Blau',tuerkis:'Türkis',gruen:'Grün',grau:'Grau',violett:'Violett'}
const root=document.documentElement,lightDevice=matchMedia('(prefers-color-scheme:light)')

// Die Seite bringt das gespeicherte Aussehen der angemeldeten Person mit. Wechselt die Person in diesem Browser, verschwindet vorher alles Persönliche der vorigen.
const OWNER=root.dataset?.person||''
if(OWNER){
 const before=localStorage.getItem('person')
 if(before&&before!==OWNER){for(const key of Object.keys(localStorage))if(key!=='sprache')localStorage.removeItem(key);sessionStorage.clear()}
 localStorage.setItem('person',OWNER)
}
const parsed=text=>{try{const v=JSON.parse(text||'{}');return v&&typeof v==='object'?v:{}}catch{return {}}}
// Personalisierung des Servers, siehe marke.py. Ohne eigene Farben gibt es das Design „eigen“ nicht.
const MARKE=parsed(root.dataset?.marke),APP_NAME=MARKE.name||'DarkPulse',ownColours=!!MARKE.farben?.seite
const themeExists=name=>Object.hasOwn(THEMES,name)&&(name!=='eigen'||ownColours)
const PLAIN={thema:ownColours?'eigen':'graphite',akzent:'',dichte:'standard',bewegung:'dezent'}
// Früher stand die Wahl nur im Browser. Sie gilt weiter, bis jemand etwas anderes wählt.
const oldTheme=localStorage.getItem('theme'),oldLook=oldTheme&&Object.hasOwn(THEMES,oldTheme)?{thema:oldTheme}:{}
if(localStorage.getItem('bewegung')==='aus')oldLook.bewegung='aus'
const given=root.dataset?.aussehen
let look={...PLAIN,...oldLook,...parsed(given??localStorage.getItem('aussehen'))}
// Die Anmeldeseite ist das Gesicht des Servers und zeigt immer dessen Farben.
if(given===undefined&&ownColours)look.thema='eigen'

const shownTheme=()=>look.thema==='system'?(lightDevice.matches?'paper':'graphite'):look.thema
const isLight=(theme=shownTheme())=>theme==='paper'||theme==='eigen'&&!!MARKE.hell
// Ein Icon für alles, der Server färbt es passend zum Design.
const iconOf=theme=>'/icons/darkpulse.svg?design='+theme
const isClassic=()=>CLASSIC.includes(look.thema)
const fixedAccent=()=>isClassic()||look.thema==='eigen'
function applyLook(change={}){
 look={...look,...change}
 if(!themeExists(look.thema))look.thema=PLAIN.thema
 delete look.icon // Bis 1.0.5 eine eigene Wahl
 const theme=shownTheme()
 Object.assign(root.dataset,{theme,look:isClassic()?'alt':'klar',akzent:fixedAccent()?'':look.akzent,dichte:look.dichte})
 root.classList.toggle('still',look.bewegung==='aus')
 document.querySelector('meta[name=color-scheme]')?.setAttribute('content',isLight(theme)?'light':'dark')
 for(const el of document.querySelectorAll('[data-appicon]')){
  if(MARKE.logo)el.removeAttribute('type') // Ein Logo ist nicht immer ein SVG.
  el.setAttribute(el.tagName==='LINK'?'href':'src',MARKE.logo||iconOf(theme))
 }
 // Für die Anmeldeseite, die noch niemanden kennt, und für andere offene Fenster
 localStorage.setItem('aussehen',JSON.stringify(look))
}
applyLook()
lightDevice.onchange=()=>applyLook()
// Zustand der Leiste, auf jedem Gerät für sich. Schmale Fenster beginnen eingeklappt.
const sideNow=preset=>localStorage.getItem('leiste')||(preset==='offen'||preset==='schmal'?preset:innerWidth<1100?'schmal':'offen')
if(root.dataset)root.dataset.side=sideNow()
