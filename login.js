'use strict';
const form=document.getElementById('login'),button=document.getElementById('submit'),error=document.getElementById('error');
form.addEventListener('submit',async e=>{
 e.preventDefault();button.disabled=true;error.textContent='';
 try{
  const res=await fetch('/api/login',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.getElementById('username').value,password:document.getElementById('password').value})});
  const data=await res.json();
  if(!res.ok)throw Error(data.error||'Accesso non riuscito');
  location.replace('/');
 }catch(exc){error.textContent=exc.message;button.disabled=false;}
});
