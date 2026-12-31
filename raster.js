'use strict'
// Raster der Dashboards: Anordnung, Verschieben und Größe mit Maus, Finger und Tastatur. Was in den Widgets steht, regelt widgets.js.
// Die Regeln für Überschneidungen sind dieselben wie in tafeln.py, geprüft in test_tafeln.py.
const GRIDS={gross:12,mittel:6,klein:2},TALLEST=40
const hits=(a,b)=>a.x<b.x+b.w&&b.x<a.x+a.w&&a.y<b.y+b.h&&b.y<a.y+a.h
// Löst Überschneidungen auf und schließt Lücken nach oben. Das gerade bewegte Widget behält bei Gleichstand seinen Platz.
function arrange(spots,moved){
 const done=[]
 for(const s of [...spots].sort((a,b)=>a.y-b.y||(b===moved)-(a===moved)||a.x-b.x)){
  s.y=Math.min(s.y,Math.max(0,...done.map(d=>d.y+d.h)))
  while(done.some(d=>hits(s,d)))s.y++
  while(s.y&&!done.some(d=>hits({...s,y:s.y-1},d)))s.y--
  done.push(s)
 }
 return spots
}
const least=(w,grid)=>[Math.min(WIDGETS[w.art].klein[0],GRIDS[grid]),WIDGETS[w.art].klein[1]]
// Minimierte Widgets belegen nur ihre Kopfzeile. Ihre eigentliche Höhe bleibt gespeichert.
const shownSpots=(widgets,grid)=>arrange(widgets.map(w=>({...w.platz[grid],h:w.zu?1:w.platz[grid].h,id:w.id})))
// Fehlen Widgets, weil ihre Funktion ausgeschaltet ist, wachsen die Nachbarn in die Lücke. Gespeichert wird das nicht, sonst fehlte später der alte Platz.
function fillGaps(spots,columns){
 for(const s of [...spots].sort((a,b)=>a.y-b.y||a.x-b.x)){
  const free=change=>!spots.some(o=>o!==s&&hits({...s,...change},o))
  while(s.x+s.w<columns&&free({w:s.w+1}))s.w++
  while(s.x&&free({x:s.x-1,w:s.w+1})){s.x--;s.w++}
 }
 return spots
}
const freeRow=(widgets,grid)=>Math.max(0,...widgets.map(w=>w.platz[grid].y+w.platz[grid].h))
const gridFor=width=>width>=62?'gross':width>=40?'mittel':'klein' // Breite in rem

function placeOn(el,s){el.style.gridArea=`${s.y+1} / ${s.x+1} / span ${s.h} / span ${s.w}`}
// change: {x,y,w,h}, jeweils als Schritte. Liefert die neue Anordnung oder null, wenn sich nichts ändert.
function shifted(widgets,grid,id,change){
 const spots=shownSpots(widgets,grid),me=spots.find(s=>s.id===id),widget=widgets.find(w=>w.id===id),before=JSON.stringify(spots),[lw,lh]=least(widget,grid)
 me.w=Math.max(lw,Math.min(GRIDS[grid]-(change.x?0:me.x),me.w+(change.w||0)))
 if(!widget.zu)me.h=Math.max(lh,Math.min(TALLEST,me.h+(change.h||0)))
 me.x=Math.max(0,Math.min(GRIDS[grid]-me.w,me.x+(change.x||0)))
 // Nach unten muss das Widget am nächsten vorbei, sonst rückte es sofort wieder an seinen Platz.
 if(change.y>0&&change.keys){const below=spots.filter(s=>s!==me&&s.x<me.x+me.w&&me.x<s.x+s.w&&s.y>=me.y+me.h).sort((a,b)=>a.y-b.y)[0];if(!below)return null;below.y=me.y;me.y=below.y+below.h;arrange(spots,below)}
 else if(change.y<0&&change.keys){const above=spots.filter(s=>s!==me&&s.x<me.x+me.w&&me.x<s.x+s.w&&s.y+s.h<=me.y).sort((a,b)=>b.y-a.y)[0];if(!above)return null;me.y=above.y;arrange(spots,me)}
 else{me.y=Math.max(0,me.y+(change.y||0));arrange(spots,me)}
 return JSON.stringify(spots)===before?null:spots
}
// Ausgeblendete Widgets behalten ihren Platz in der Reihenfolge: gleich vor dem Widget, das bisher auf sie folgte.
function keepSpots(widgets,grid,spots){
 const all=spots.length<widgets.length?shownSpots(widgets,grid).sort((a,b)=>a.y-b.y||a.x-b.x):[],seen=id=>spots.find(s=>s.id===id)
 for(const s of spots){const w=widgets.find(w=>w.id===s.id);w.platz[grid]={x:s.x,y:s.y,w:s.w,h:w.zu?w.platz[grid].h:s.h}}
 if(!all.length)return
 const full=arrange(all.map((s,i)=>{const own=seen(s.id),next=own||all.slice(i+1).map(n=>seen(n.id)).find(Boolean);return own?{...own,y:own.y*2+1}:{...s,y:next?next.y*2:1e6}}))
 for(const s of full){const p=widgets.find(w=>w.id===s.id).platz[grid];p.x=s.x;p.y=s.y}
}
// Ziehen am Kopf (mode „x“) oder an der Ecke (mode „w“). done bekommt die fertige Anordnung oder null nach Abbruch.
// Liefert true, wenn das Ziehen begonnen hat. Rechtsklick und zweiter Finger beginnen keines, dann kommt auch kein done.
function dragWidget(e,{board,widgets,grid,id,mode,show,done}){
 if(e.button||!e.isPrimary)return
 e.preventDefault()
 const el=e.currentTarget,style=getComputedStyle(board),gap=parseFloat(style.columnGap),cell=(board.clientWidth+gap)/GRIDS[grid],row=parseFloat(style.gridAutoRows)+gap
 const start={x:e.clientX,y:e.clientY+scrollY};let spots=null,last='',frame=0,pointer=e
 el.setPointerCapture(e.pointerId);board.classList.add('dragging')
 const move=()=>{
  const dx=Math.round((pointer.clientX-start.x)/cell),dy=Math.round((pointer.clientY+scrollY-start.y)/row),key=dx+'/'+dy
  if(key===last)return
  last=key
  spots=shifted(widgets,grid,id,mode==='w'?{w:dx,h:dy}:{x:dx,y:dy})
  show(spots||shownSpots(widgets,grid))
 }
 // Am Rand des Fensters läuft die Seite mit.
 const follow=()=>{const edge=70,up=pointer.clientY<edge+80,down=pointer.clientY>innerHeight-edge;if(up||down){scrollBy(0,up?-12:12);move()}frame=requestAnimationFrame(follow)}
 const stop=keep=>{
  cancelAnimationFrame(frame);board.classList.remove('dragging')
  el.onpointermove=el.onpointerup=el.onpointercancel=el.onlostpointercapture=null;removeEventListener('keydown',escape,true)
  done(keep?spots:null)
 }
 const escape=k=>{if(k.key==='Escape'){k.preventDefault();k.stopPropagation();stop(false)}}
 el.onpointermove=m=>{pointer=m;move()}
 el.onpointerup=()=>stop(true);el.onpointercancel=el.onlostpointercapture=()=>stop(false)
 addEventListener('keydown',escape,true);frame=requestAnimationFrame(follow)
 return true
}
