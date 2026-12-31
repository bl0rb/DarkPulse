'use strict'
translatePage()
globalThis.webkit?.messageHandlers?.lagebild?.postMessage({signedIn:false}) // Stand für die Menüleiste der macOS-App
document.querySelector('.loginIcon').src='/icons/'+currentTheme()+'.svg'
// Ohne https verwirft der Browser die Anmeldung. Das soll niemand erst nach dem Eintippen erfahren.
const unsafe=location.protocol==='http:'&&!['localhost','127.0.0.1'].includes(location.hostname)
for(const form of document.querySelectorAll('form[data-path]')){
 if(unsafe){form.querySelector('[role=alert]').words='Unter diesem Namen braucht die Anmeldung https. Bitte die Adresse mit https:// öffnen.';form.querySelector('button').disabled=true}
 form.onsubmit=async e=>{
 e.preventDefault()
 if(unsafe)return
 const data=Object.fromEntries(new FormData(form)),button=form.querySelector('button'),error=form.querySelector('[role=alert]')
 error.words=''
 if('again' in data&&data.again!==data.password){error.words='Die beiden Passwörter sind verschieden.';form.elements.again.focus();return}
 delete data.again
 button.disabled=true
 try{
  const res=await fetch(form.dataset.path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)})
  const answer=await res.json().catch(()=>({}))
  if(!res.ok)throw Error(answer.error||'HTTP '+res.status)
  // Neu laden erhält die Stelle hinter dem # in der Adresse.
  location.pathname==='/'?location.reload():location.assign('/')
 }catch(x){error.words=(x instanceof TypeError?'Lagebild ist gerade nicht erreichbar':x.message)+'.';button.disabled=false}
}
}
