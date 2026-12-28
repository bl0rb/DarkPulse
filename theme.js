'use strict'
// Läuft vor dem ersten Zeichnen, damit die Seite nicht kurz im falschen Design erscheint.
const THEMES={flux:['Flux','Dynamisches, modernes D'],eclipse:['Eclipse','Futuristischer Radar-Look'],strix:['Strix','Wachsamkeit durch stilisierte Eule'],
 signal:['Signal','Minimalistische Pulswelle'],prism:['Prism','Geometrisches Sicherheitsschild'],klassisch:['Klassisch','Bisheriges Icon in Blau und Türkis']}
const currentTheme=()=>document.documentElement.dataset.theme
function setTheme(name){
 if(!Object.hasOwn(THEMES,name))name='strix'
 document.documentElement.dataset.theme=name
 document.getElementById('icon').href='/icons/'+name+'.svg'
 return name
}
setTheme(localStorage.getItem('theme'))
