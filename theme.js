'use strict'
// Aussehen: Farbschema, Akzent, Dichte, Bewegung und App-Icon. Läuft vor dem ersten Zeichnen, damit nie kurz ein falsches Design erscheint.
// Die Farben stehen in style.css, die sechs älteren Designs mit ihren Effekten in designs.css. Dieselben Namen prüft funktionen.py.
const THEMES={graphite:['Graphite','Neutrales Anthrazit mit Stahlblau'],slate:['Slate','Kühles, sachliches Dunkelblau'],sage:['Sage','Dunkelgrau mit gedämpftem Grün'],carbon:['Carbon','Nahezu ohne Farbe'],paper:['Paper','Hell, für helle Räume'],system:['System','Folgt der Einstellung des Geräts'],
 strix:['Strix','Orange auf dunklem Violett'],flux:['Flux','Leuchtendes Türkisgrün'],eclipse:['Eclipse','Violett mit Radar-Ringen'],signal:['Signal','Heller Kopf in Mintgrün'],prism:['Prism','Violett und Blau'],klassisch:['Klassisch','Das erste Design in Blau und Türkis']}
const CLASSIC=['strix','flux','eclipse','signal','prism','klassisch']
const ICONS={graphite:'Graphite',strix:'Strix',flux:'Flux',eclipse:'Eclipse',signal:'Signal',prism:'Prism',klassisch:'Klassisch'}
const ACCENTS={'':'Wie das Design',blau:'Blau',tuerkis:'Türkis',gruen:'Grün',grau:'Grau',violett:'Violett'}
const PLAIN={thema:'graphite',akzent:'',dichte:'standard',bewegung:'dezent',icon:'graphite'}
const root=document.documentElement,lightDevice=matchMedia('(prefers-color-scheme:light)')

// Die Seite bringt das gespeicherte Aussehen der angemeldeten Person mit. Wechselt die Person in diesem Browser, verschwindet vorher alles Persönliche der vorigen.
const OWNER=root.dataset?.person||''
if(OWNER){
 const before=localStorage.getItem('person')
 if(before&&before!==OWNER){for(const key of Object.keys(localStorage))if(key!=='sprache')localStorage.removeItem(key);sessionStorage.clear()}
 localStorage.setItem('person',OWNER)
}
const parsed=text=>{try{const v=JSON.parse(text||'{}');return v&&typeof v==='object'?v:{}}catch{return {}}}
// Bis zu dieser Fassung stand die Wahl nur im Browser, und das Icon folgte dem Design. Beides gilt weiter, bis jemand etwas anderes wählt.
const oldTheme=localStorage.getItem('theme'),oldLook=oldTheme&&Object.hasOwn(THEMES,oldTheme)?{thema:oldTheme,icon:oldTheme}:{}
if(localStorage.getItem('bewegung')==='aus')oldLook.bewegung='aus'
const given=root.dataset?.aussehen
let look={...PLAIN,...oldLook,...parsed(given??localStorage.getItem('aussehen'))}

const shownTheme=()=>look.thema==='system'?(lightDevice.matches?'paper':'graphite'):look.thema
const isClassic=()=>CLASSIC.includes(look.thema)
function applyLook(change={}){
 look={...look,...change}
 if(!Object.hasOwn(THEMES,look.thema))look.thema=PLAIN.thema
 if(!Object.hasOwn(ICONS,look.icon))look.icon=PLAIN.icon
 const theme=shownTheme()
 Object.assign(root.dataset,{theme,look:isClassic()?'alt':'klar',akzent:isClassic()?'':look.akzent,dichte:look.dichte})
 root.classList.toggle('still',look.bewegung==='aus')
 document.querySelector('meta[name=color-scheme]')?.setAttribute('content',theme==='paper'?'light':'dark')
 for(const el of document.querySelectorAll('[data-appicon]'))el.setAttribute(el.tagName==='LINK'?'href':'src','/icons/'+look.icon+'.svg')
 // Für die Anmeldeseite, die noch niemanden kennt, und für andere offene Fenster
 localStorage.setItem('aussehen',JSON.stringify(look))
}
applyLook()
lightDevice.onchange=()=>applyLook()
// Zustand der Leiste, auf jedem Gerät für sich. Schmale Fenster beginnen eingeklappt.
const sideNow=preset=>localStorage.getItem('leiste')||(preset==='offen'||preset==='schmal'?preset:innerWidth<1100?'schmal':'offen')
if(root.dataset)root.dataset.side=sideNow()
