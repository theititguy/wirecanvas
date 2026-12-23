'use strict';
// Virtual faceplate: purely declarative port state, diagnostics served by portpanel.py.
let faceplateNode='';
let faceplateReport=null;
let faceplateSelected=new Set();
const faceplateMedia={copper:'RJ45 · rame',fiber:'SFP / SFP+ · fibra',wifi:'Radio Wi-Fi'};
const faceplateStatus={up:['Attiva','up'],free:['Libera','free'],down:['Disattivata','down'],warning:['Anomalia VLAN','warning'],error:['Errore','error']};
function faceplate(){
 const switches=c.nodes.filter(n=>['switch','router','ap'].includes(n.kind));
 if(!switches.some(n=>n.id===faceplateNode))faceplateNode=switches[0]?.id||'';
 return frame('Pannello fisico virtuale','Visualizza tutte le porte del dispositivo come su un pannello frontale; modifica VLAN, PoE e stato senza entrare nella tabella. I LED sono esiti del modello, non misure hardware.')+
 `<div class="hint"><b>Stato virtuale:</b> verde = link configurato e compatibile; grigio = libero; spento = porta/cavo down; giallo = VLAN parzialmente o totalmente incoerenti; rosso = errore di mezzo, velocità o doppia occupazione. Non equivale a uno stato fisico reale.</div>
 <div class="panel"><div class="toolbar"><label for="fp-node">Apparato</label><select id="fp-node">${options(switches.map(n=>[n.id,n.name+' ('+n.kind+')']),faceplateNode)}</select><button class="mini" id="fp-refresh">Aggiorna LED</button><button class="mini" id="fp-make48">+ 48 RJ45 / 4 SFP</button><button class="mini" id="fp-table">Tabella 802.1Q</button><button class="mini" id="fp-map">Topologia / Collega</button></div><div id="fp-grid"><p class="subtext">Caricamento pannello...</p></div></div>
 <div class="fp-columns"><div class="panel"><h2>Porte selezionate</h2><p class="subtext">Clicca una o più prese del pannello per selezionarle. Se ne selezioni una, puoi modificare tutti i suoi parametri; con più porte puoi applicare modifiche in blocco.</p><div id="fp-editor"></div></div><div class="panel"><h2>PoE e stato</h2><div id="fp-poe"></div><div id="fp-legend" class="fp-legend">${Object.entries(faceplateStatus).map(([k,[label]])=>`<span><i class="fp-dot fp-${k}"></i>${label}</span>`).join('')}</div><div class="subtext" style="margin-top:15px">Il budget PoE è una verifica di potenze dichiarate. Nessuna alimentazione viene realmente erogata e non simula negoziazione IEEE 802.3af/at/bt.</div></div></div>`;
}
function faceplateEvents(){
 const selector=$('fp-node'); if(!selector)return;
 selector.onchange=e=>{faceplateNode=e.target.value;faceplateSelected.clear();loadFaceplatePanel()};
 $('fp-refresh').onclick=loadFaceplatePanel;
 $('fp-make48').onclick=()=>{
  const n=c.nodes.find(n=>n.id===faceplateNode);
  if(!n||n.kind!=='switch')return toast('Seleziona uno switch L2');
  try{
   const result=buildSwitchPorts(n,48,4,0,'numeric');
   if(result.conflicts.length)throw Error('Conflitti: '+result.conflicts.join(', '));
   if(!result.created.length)return toast('Tutte le porte sono già presenti');
   if(!confirm('Generare '+result.created.length+' porte aggiuntive senza cambiare quelle esistenti?'))return;
   n.ports=result.ports;persist();toast(result.created.length+' porte generate');
  }catch(e){alert(e.message)}
 };
 $('fp-table').onclick=()=>{currentNode=faceplateNode;navigate('ports')};
 $('fp-map').onclick=()=>navigate('topology');
 loadFaceplatePanel();
}
async function loadFaceplatePanel(){
 const box=$('fp-grid');if(!box)return;
 try{
  const response=await fetch('/api/port-panel?node='+encodeURIComponent(faceplateNode),{cache:'no-store'});
  const data=await response.json(); if(!response.ok)throw Error(data.error||'Errore pannello');
  if(tab!=='faceplate'||data.node_id!==faceplateNode)return;
  faceplateReport=data;
  const names=new Set(data.ports.map(x=>x.name));faceplateSelected=new Set([...faceplateSelected].filter(x=>names.has(x)));
  const grouped={copper:[],fiber:[],wifi:[]};
  data.ports.forEach(p=>(grouped[p.medium]||= []).push(p));
  const portButton=p=>{
   const st=faceplateStatus[p.status]||faceplateStatus.error;
   const description=[`Porta ${p.name}`,st[0],`PVID ${p.pvid}`,`Modo ${p.mode}`,p.peer?`${p.peer.node}:${p.peer.port}`:'Non collegata',...(p.warnings||[])].join(' · ');
   const typ=p.medium==='fiber'?'◈':p.medium==='wifi'?'◉':'▣';
   return `<button type="button" data-fp-port="${esc(p.name)}" class="fp-port fp-${st[1]} ${faceplateSelected.has(p.name)?'selected':''}" title="${esc(description)}" aria-pressed="${faceplateSelected.has(p.name)}"><span class="fp-socket">${typ}</span><span class="fp-portname">${esc(p.name)}</span></button>`;
  };
  box.innerHTML=`<div class="fp-summary"><strong>${esc(data.node_name)}</strong><span>${data.ports.length} porte definite</span>${Object.entries(data.counts).map(([k,v])=>`<span class="fp-summary-count"><i class="fp-dot fp-${k}"></i>${v}</span>`).join('')}</div>`+
   Object.entries(grouped).filter(([,arr])=>arr.length).map(([medium,arr])=>`<section class="fp-group"><div class="fp-group-title">${faceplateMedia[medium]||medium} <span>${arr.length} porte</span></div><div class="fp-portgrid">${arr.map(portButton).join('')}</div></section>`).join('')+
   (data.ports.length?'':'<p class="subtext">Non ci sono ancora porte. Generale dalla schermata Porte 802.1Q.</p>');
  box.querySelectorAll('[data-fp-port]').forEach(button=>button.onclick=()=>{
   const pn=button.dataset.fpPort;
   if(faceplateSelected.has(pn))faceplateSelected.delete(pn);else faceplateSelected.add(pn);
   box.querySelectorAll('[data-fp-port]').forEach(b=>{const selected=faceplateSelected.has(b.dataset.fpPort);b.classList.toggle('selected',selected);b.setAttribute('aria-pressed',String(selected))});
   faceplateEditor();
  });
  faceplateEditor();faceplatePoe();
 }catch(err){if($('fp-grid'))$('fp-grid').innerHTML='<p class="error">'+esc(err.message)+'</p>'}
}
function faceplatePoe(){const root=$('fp-poe');if(!root||!faceplateReport)return;
 const d=faceplateReport.poe;
 root.innerHTML=`<div class="fp-stats"><div><small>Potenza assegnata</small><strong>${d.configured_draw_w} W</strong></div><div><small>Budget definito</small><strong>${d.budget_w?d.budget_w+' W':'Non definito'}</strong></div></div>
 <div class="${d.over_budget?'error':'subtext'}">${d.over_budget?'⚠ Superamento del budget PoE configurato':'Controllo dichiarativo delle porte PoE attive.'}</div>
 <div class="toolbar" style="margin-top:12px"><label for="fp-budget">Budget PoE (W)</label><input style="max-width:110px" type="number" id="fp-budget" min="0" step="1" value="${d.budget_w}"><button class="mini" id="fp-save-budget">Salva budget</button></div>`;
 $('fp-save-budget').onclick=async()=>{
  const val=Number($('fp-budget').value);
  if(!Number.isFinite(val)||val<0||val>10000)return toast('Budget PoE non valido');
  const node=c.nodes.find(n=>n.id===faceplateNode);node.poe_budget_w=val;
  await persist();toast('Budget virtuale aggiornato');
 };
}
function faceplateEditor(){const root=$('fp-editor');if(!root)return;
 const chosen=[...faceplateSelected];const n=c.nodes.find(n=>n.id===faceplateNode);
 if(!chosen.length){root.innerHTML='<p class="subtext">Nessuna porta selezionata.</p>';return}
 const port=faceplateReport?.ports.find(p=>p.name===chosen[0]);
 const isBulk=chosen.length>1;
 const count=chosen.length;
 root.innerHTML=`<p><b>${isBulk?count+' porte selezionate':'Porta '+esc(chosen[0])}</b></p>
 ${!isBulk?`<div class="fp-details"><p>Collegamento: <b>${port?.peer?esc(port.peer.node+':'+port.peer.port):'Nessuno'}</b></p><p>Stato: <b>${esc(faceplateStatus[port?.status]?.[0]||'Sconosciuto')}</b></p>${(port?.warnings||[]).map(x=>`<p class="warn">${esc(x)}</p>`).join('')}</div>`:''}
 <div class="grid">
 <div class="field"><label>Modalità</label><select id="fp-mode">${options([['','Non cambiare'],['access','Access'],['trunk','Trunk']],isBulk?'':port?.mode||'access')}</select></div>
 <div class="field"><label>PVID / Native VLAN</label><select id="fp-pvid">${options([['','Non cambiare'],...c.vlans.map(v=>[v.id,`VLAN ${v.id}`])],isBulk?'':port?.pvid)}</select></div>
 <div class="field"><label>VLAN tagged (lista)</label><input id="fp-tagged" placeholder="${isBulk?'Vuoto = non modificare':'10,20,70'}" value="${isBulk?'':esc((port?.tagged||[]).join(','))}"></div>
 <div class="field"><label>Stato porta</label><select id="fp-enabled">${options([['','Non cambiare'],['true','Attiva'],['false','Disabilitata']],isBulk?'':String(port?.enabled??true))}</select></div>
 <div class="field"><label>DHCP Snooping</label><select id="fp-trusted">${options([['','Non cambiare'],['true','Trusted'],['false','Untrusted']],isBulk?'':String(port?.dhcp_trusted??false))}</select></div>
 <div class="field"><label>PoE simulato</label><select id="fp-poemode">${options([['','Non cambiare'],['off','Off'],['on','On']],isBulk?'':port?.poe_mode||'off')}</select></div>
 <div class="field"><label>Potenza PoE (W)</label><input type="number" min="0" max="1000" step="0.1" id="fp-poew" placeholder="${isBulk?'Vuoto = non modificare':'0'}" value="${isBulk?'':port?.poe_power_w??0}"></div>
 </div><div class="toolbar" style="margin-top:12px"><button class="primary" id="fp-apply">${isBulk?'Applica a '+count+' porte':'Salva porta'}</button><button class="mini" id="fp-clear">Deseleziona</button></div><p id="fp-error" class="error"></p>`;
 $('fp-clear').onclick=()=>{faceplateSelected.clear();loadFaceplatePanel()};
 $('fp-apply').onclick=()=>{
   try{
    const raw=$('fp-tagged').value.trim(),tagged=raw?raw.split(',').map(x=>Number(x.trim())):[];
    const vlanIds=new Set(c.vlans.map(x=>Number(x.id)));
    if(raw&&tagged.some(x=>!Number.isInteger(x)||!vlanIds.has(x))||new Set(tagged).size!==tagged.length)throw Error('Lista VLAN tagged non valida o duplicata.');
    const pvid=$('fp-pvid').value,mode=$('fp-mode').value,enabled=$('fp-enabled').value,trust=$('fp-trusted').value,poemode=$('fp-poemode').value,powerRaw=$('fp-poew').value;
    const power=powerRaw===''?null:Number(powerRaw);
    if(power!==null&&(!Number.isFinite(power)||power<0||power>1000))throw Error('Potenza PoE non valida.');
    // Stage all edits first: no partial mutations on validation failure.
    const proposed={};
    for(const name of chosen){
      const current=n.ports[name]; if(!current)throw Error('Porta mancante: '+name);
      const update={...current,tagged:[...(current.tagged||[])]};
      if(mode)update.mode=mode;
      if(pvid)update.pvid=Number(pvid);
      if(raw||!isBulk)update.tagged=tagged;
      if(enabled)update.enabled=enabled==='true';
      if(trust)update.dhcp_trusted=trust==='true';
      if(poemode)update.poe_mode=poemode;
      if(power!==null)update.poe_power_w=power;
      if(update.mode==='access')update.tagged=[];
      if(update.tagged.includes(Number(update.pvid)))throw Error(`Porta ${name}: PVID non può essere anche tagged.`);
      proposed[name]=update;
    }
    if(isBulk&&!confirm(`Applicare la configurazione a ${count} porte?`))return;
    Object.assign(n.ports,proposed);
    persist();toast(count+' porte aggiornate');
   }catch(e){$('fp-error').textContent=e.message}
 };
}
