'use strict';
window.NL_SESSION=null;
async function nlLoadSession(){
 const r=await fetch('/api/session',{credentials:'same-origin',cache:'no-store'});
 if(r.status===401){location.assign('/login');throw Error('Login necessario')}
 if(!r.ok)throw Error('Sessione non disponibile');
 window.NL_SESSION=await r.json();
 await nlRenderProjects();
}
async function nlRenderProjects(){
 const r=await fetch('/api/projects',{credentials:'same-origin',cache:'no-store'});
 if(!r.ok)throw Error('Elenco progetti non disponibile');
 const data=await r.json(),projects=data.projects||[],p=window.NL_SESSION.project;
 const box=document.getElementById('workspace');if(!box)return;
 const escapeHtml=x=>String(x??'').replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
 box.innerHTML=`<span class="nl-user" title="Utente autenticato">${escapeHtml(window.NL_SESSION.username)}</span><select id="nl-project" title="Progetto attivo">${projects.map(x=>`<option value="${x.id}" ${p&&x.id===p.id?'selected':''}>${escapeHtml(x.name)} (${escapeHtml(x.permission)})</option>`).join('')}</select><button id="nl-create" title="Nuovo progetto">+ Progetto</button><button id="nl-share" title="Condivisione" ${p?.permission==='owner'?'':'disabled'}>Condividi</button><button id="nl-audit" title="Storico modifiche">Attività</button><button id="nl-logout" title="Esci">Esci</button>`;
 document.getElementById('nl-project').onchange=async e=>{try{await api('project/switch',{id:Number(e.target.value)});location.reload()}catch(err){alert(err.message)}};
 document.getElementById('nl-create').onclick=async()=>{const name=prompt('Nome del nuovo progetto virtuale:');if(!name)return;const demo=confirm('Caricare lo scenario dimostrativo?\nAnnulla = progetto vuoto.');try{await api('project/create',{name,template:demo?'demo':'blank'});location.reload()}catch(e){alert(e.message)}};
 document.getElementById('nl-share').onclick=async()=>{const username=prompt('Username locale del tecnico da autorizzare:');if(!username)return;const permission=prompt('Permesso: viewer (sola lettura), editor (modifica), remove (revoca)','viewer');if(!permission)return;try{await api('project/share',{username,permission});alert('Permessi aggiornati.')}catch(e){alert(e.message)}};
 document.getElementById('nl-audit').onclick=async()=>{try{const r=await api('project/audit');const rows=r.events.slice(0,25).map(x=>`${new Date(x.ts*1000).toLocaleString('it-IT')} · ${x.username||'?'} · ${x.action} · ${x.project||'—'} ${x.detail||''}`).join('\n');alert(rows||'Nessuna attività registrata.')}catch(e){alert(e.message)}};
 document.getElementById('nl-logout').onclick=async()=>{try{await api('logout',{})}finally{location.assign('/login')}};
}
