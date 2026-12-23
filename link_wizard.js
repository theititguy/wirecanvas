'use strict';
// Connection wizard: works only on the local in-memory project and saves via /api/save.
let wireDrag=null;
function addNewNode(){tab='nodes';addItem('nodes');}
function addISP(){
 discardDraft();
 const id=uid('isp');
 c.nodes.push({id,name:'Nuovo ISP',kind:'isp',vlan:Number(c.vlans[0]?.id)||1,ip:'',enabled:true,
   wan_mode:'dhcp',public_ip:'',wan_gateway:'',bandwidth_mbps:1000,priority:1,service_up:true,ports:{}});
 tab='nodes';editing=c.nodes.length-1;draft={section:'nodes',id};render();
 document.getElementById('editor')?.scrollIntoView({behavior:'smooth',block:'start'});
}
function svgCoords(evt,svg){const r=svg.getBoundingClientRect();return{x:(evt.clientX-r.left)*1130/r.width,y:(evt.clientY-r.top)*620/r.height};}
function startWireDrag(evt,dot,svg,pos){
 const i=Number(dot.dataset.connect),n=c.nodes[i];if(!n)return;
 const from=pos[n.id];
 const p=svgCoords(evt,svg);
 const line=document.createElementNS('http://www.w3.org/2000/svg','line');
 line.setAttribute('x1',from.x+69);line.setAttribute('y1',from.y);
 line.setAttribute('x2',p.x);line.setAttribute('y2',p.y);
 line.setAttribute('stroke','#63efae');line.setAttribute('stroke-width','3');
 line.setAttribute('stroke-dasharray','6 5');line.setAttribute('pointer-events','none');
 svg.appendChild(line);wireDrag={id:n.id,line,pointerId:evt.pointerId};svg.setPointerCapture(evt.pointerId);
}
function moveWireDrag(evt,svg,pos){if(!wireDrag)return;const p=svgCoords(evt,svg);wireDrag.line.setAttribute('x2',p.x);wireDrag.line.setAttribute('y2',p.y);
 const target=Object.entries(pos).find(([id,n])=>id!==wireDrag.id&&Math.abs(p.x-n.x)<65&&Math.abs(p.y-n.y)<30);
 svg.querySelectorAll('[data-node]').forEach(el=>{const n=c.nodes[Number(el.dataset.node)];el.classList.toggle('wire-target',!!target&&n.id===target[0]);});
}
function cancelWireDrag(svg){if(!wireDrag)return;wireDrag.line.remove();wireDrag=null;svg.querySelectorAll('.wire-target').forEach(el=>el.classList.remove('wire-target'));}
function endWireDrag(evt,svg,pos){if(!wireDrag)return;
 const source=wireDrag.id,p=svgCoords(evt,svg);
 const target=Object.entries(pos).filter(([id,n])=>id!==source&&Math.abs(p.x-n.x)<72&&Math.abs(p.y-n.y)<36).sort((a,b)=>Math.hypot(p.x-a[1].x,p.y-a[1].y)-Math.hypot(p.x-b[1].x,p.y-b[1].y))[0];
 if(svg.hasPointerCapture(evt.pointerId))svg.releasePointerCapture(evt.pointerId);
 cancelWireDrag(svg);if(target)openLinkWizard(source,target[0]);else toast('Trascina il pallino sopra un secondo apparato.');
}
const wizardSpeeds=['10M','100M','300M','1G','2.5G','10G'];
function wizardSpeed(s){s=String(s);return Number.parseFloat(s)* (s.endsWith('G')?1000:1);}
function proposedPort(n,medium){let i=1,pr=medium==='fiber'?'sfp':medium==='wifi'?'radio':n.kind==='isp'?'wan':n.kind==='router'?'ether':'p';while(n.ports?.[pr+i])i++;return pr+i;}
function freePorts(n,medium){const occupied=new Set(c.links.flatMap(l=>[(l.a===n.id?l.a_port:null),(l.b===n.id?l.b_port:null)].filter(Boolean)));
 return Object.entries(n.ports||{}).filter(([pn,p])=>!occupied.has(pn)&&p.medium===medium).sort((a,b)=>a[0].localeCompare(b[0],undefined,{numeric:true}));}
function wizardDefaultTag(n,other,medium){
 const ids=c.vlans.map(v=>Number(v.id)).filter(v=>Number.isInteger(v)&&v>=1&&v<=4094);
 const valid=v=>ids.includes(Number(v));
 const fallback=ids[0];
 const vlan=valid(n.vlan)?Number(n.vlan):fallback,related=valid(other.vlan)?Number(other.vlan):fallback;
 const router=n.kind==='router'?n:other.kind==='router'?other:null;
 const common=router&&valid(router.vlan)?Number(router.vlan):[vlan,related].filter(v=>v!==undefined).sort((a,b)=>a-b)[0];
 if(n.kind==='isp'||other.kind==='isp')return{mode:'access',pvid:common,tagged:[]};
 if(medium==='wifi')return{mode:'access',pvid:n.kind==='wifi_client'?vlan:other.kind==='wifi_client'?related:vlan,tagged:[]};
 if(['client','server'].includes(other.kind)&&['switch','router'].includes(n.kind))return{mode:'access',pvid:related,tagged:[]};
 if(['router','switch','ap'].includes(n.kind)&&['router','switch','ap'].includes(other.kind))return{mode:'trunk',pvid:common,tagged:ids.filter(v=>v!==common)};
 return{mode:'access',pvid:vlan,tagged:[]};
}
function openLinkWizard(aid,bid){
 const a=c.nodes.find(n=>n.id===aid),b=c.nodes.find(n=>n.id===bid);
 if(!a||!b||aid===bid)return;
 if(!c.vlans.length){navigate('vlans');toast('Crea almeno una VLAN prima di collegare i dispositivi. Puoi usare anche Setup rapido.');return;}
 if(isViewer()){toast('Il progetto è in sola lettura.');return;}
 if(a.kind==='isp'&&b.kind!=='router'||b.kind==='isp'&&a.kind!=='router'){
   alert('Per il modello WAN, un ISP si collega direttamente a un router.');return;
 }
 const isWifi=[a.kind,b.kind].includes('wifi_client');
 const defaultMedium=isWifi?'wifi':(a.kind==='isp'||b.kind==='isp')?'fiber':'copper';
 const background=document.createElement('div');background.id='wire-wizard';background.className='wizard-backdrop';
 background.innerHTML=`<div class="wizard-dialog" role="dialog" aria-modal="true" aria-label="Nuovo collegamento">
 <div class="wizard-title"><div><h2>Nuovo collegamento</h2><div class="subtext">${esc(a.name)} ↔ ${esc(b.name)}</div></div><button id="wizard-close" aria-label="Chiudi">✕</button></div>
 <div class="grid"><div class="field"><label for="w-medium">Mezzo fisico</label><select id="w-medium">${options([['copper','Rame · RJ45'],['fiber','Fibra · SFP / SFP+'],['wifi','Wi-Fi · radio']],defaultMedium)}</select></div>
 <div class="field"><label for="w-speed">Velocità del link</label><select id="w-speed">${options(wizardSpeeds.map(s=>[s,s]),isWifi?'300M':'1G')}</select></div><div class="field"><label for="w-distance">Distanza (metri)</label><input id="w-distance" type="number" min="0" value="0"></div></div>
 <p class="subtext" id="w-media-hint"></p><div class="wizard-ends"><div id="w-a"></div><div id="w-b"></div></div>
 <label class="checkrow"><input id="w-active" type="checkbox" checked> Collegamento attivo</label>
 <div id="wizard-message" class="wizard-message" role="status"></div><div class="toolbar"><button class="primary" id="w-save">Crea collegamento</button><button id="w-cancel">Annulla</button></div>
 <p class="subtext">Le impostazioni delle porte selezionate verranno salvate su entrambi i dispositivi. Il modello consentirà anche configurazioni VLAN incoerenti, così potrai diagnosticarle.</p>
 </div>`;
 document.body.append(background);
 const $w=id=>background.querySelector('#'+id);
 const previousFocus=document.activeElement;
 const close=()=>{background.remove();document.removeEventListener('keydown',onEscape);previousFocus?.focus?.()};
 const onEscape=e=>{if(e.key==='Escape')close();if(e.key==='Tab'){const focusable=[...background.querySelectorAll('button,input,select')].filter(el=>!el.disabled&&el.offsetParent!==null),first=focusable[0],last=focusable.at(-1);if(e.shiftKey&&document.activeElement===first){e.preventDefault();last?.focus()}else if(!e.shiftKey&&document.activeElement===last){e.preventDefault();first?.focus()}}};document.addEventListener('keydown',onEscape);
 $w('wizard-close').onclick=$w('w-cancel').onclick=close;
 background.addEventListener('pointerdown',e=>{if(e.target===background)close()});
 function endpointHtml(side,n,other){const medium=$w('w-medium').value,available=freePorts(n,medium);
 const defaultV=wizardDefaultTag(n,other,medium),pval=available[0]?.[0]||'__new';
 const proposed=proposedPort(n,medium);
 const html=`<div class="wizard-end"><h3>${side==='a'?'A':'B'} · ${esc(n.name)}</h3>
 <div class="field"><label for="w-${side}-port">Porta fisica (libera)</label><select id="w-${side}-port">${options([...available.map(([key,p])=>[key,`${key} · ${p.speed}`]),['__new','+ Crea nuova porta']],pval)}</select></div>
 <div class="field" id="w-${side}-new-wrapper" style="display:none"><label for="w-${side}-new">Nome nuova porta</label><input id="w-${side}-new" value="${esc(proposed)}"></div>
 <div class="grid"><div class="field"><label for="w-${side}-mode">Modalità</label><select id="w-${side}-mode">${options([['access','Access'],['trunk','Trunk']],defaultV.mode)}</select></div>
 <div class="field"><label for="w-${side}-pvid">PVID / native VLAN</label><select id="w-${side}-pvid">${options(c.vlans.map(v=>[v.id,v.id+' · '+v.name]),defaultV.pvid)}</select></div></div>
 <div class="field"><label for="w-${side}-tagged">VLAN tagged (separate da virgola)</label><input id="w-${side}-tagged" value="${esc(defaultV.tagged.join(','))}" placeholder="10,20,70"></div>
 <div class="subtext" id="w-${side}-port-desc"></div><label class="checkrow"><input type="checkbox" id="w-${side}-trusted"> DHCP trusted</label>
 </div>`;
 $w('w-'+side).innerHTML=html;
 const select=$w(`w-${side}-port`);
 function sync(){const choice=select.value;
 $w(`w-${side}-new-wrapper`).style.display=choice==='__new'?'flex':'none';
 const config=choice==='__new'?null:n.ports[choice],d=config||defaultV;
 $w(`w-${side}-mode`).value=d.mode||'access';
 const native=$w(`w-${side}-pvid`);
 native.innerHTML=options(c.vlans.map(v=>[v.id,v.id+' · '+v.name]),d.pvid);
 if(!c.vlans.some(v=>Number(v.id)===Number(d.pvid))){const missing=document.createElement('option');missing.value=String(d.pvid);missing.textContent=String(d.pvid)+' · non definita: scegli una VLAN';native.appendChild(missing);}
 native.value=String(d.pvid);
 $w(`w-${side}-tagged`).value=(d.tagged||[]).join(',');
 $w(`w-${side}-trusted`).checked=!!d.dhcp_trusted;
 $w(`w-${side}-tagged`).disabled=(d.mode||'access')==='access';
 $w(`w-${side}-port-desc`).textContent=config?`Esistente: ${config.medium}, ${config.speed}, ${config.enabled?'abilitata':'disabilitata'}. I parametri VLAN qui sovrascrivono gli attuali.`:`La porta sarà creata come ${medium==='copper'?'RJ45':medium==='fiber'?'SFP/fibra':'radio'} alla velocità del collegamento.`;
 }
 select.onchange=sync;sync();
 $w(`w-${side}-mode`).onchange=()=>{const input=$w(`w-${side}-tagged`),access=$w(`w-${side}-mode`).value==='access';input.disabled=access;if(access)input.value='';};
 $w(`w-${side}-pvid`).onchange=()=>{const input=$w(`w-${side}-tagged`),native=Number($w(`w-${side}-pvid`).value);input.value=input.value.split(',').map(x=>x.trim()).filter(x=>x!==''&&Number(x)!==native).join(',');};
 }
 function refresh(){const medium=$w('w-medium').value;
 if(medium==='wifi'&&!(a.kind==='ap'&&b.kind==='wifi_client'||a.kind==='wifi_client'&&b.kind==='ap')){
 $w('w-media-hint').textContent='Wi-Fi richiede un AP e un client Wi-Fi (è comunque possibile cambiare tipo).';
 }else $w('w-media-hint').textContent='Sono mostrate solo le porte libere compatibili con il mezzo. Puoi crearne una nuova.';
 endpointHtml('a',a,b);endpointHtml('b',b,a);
 }
 $w('w-medium').onchange=refresh;refresh();$w('w-medium').focus();
 $w('w-save').onclick=async()=>{
 try{
 const medium=$w('w-medium').value,speed=$w('w-speed').value,distance=Number($w('w-distance').value);
 if(!Number.isFinite(distance)||distance<0)throw Error('Distanza non valida.');
 if(medium==='copper'&&distance>100)throw Error('Rame oltre 100 metri: scegli fibra o riduci la distanza.');
 if(medium==='wifi'&&!(a.kind==='ap'&&b.kind==='wifi_client'||a.kind==='wifi_client'&&b.kind==='ap'))throw Error('Un link Wi-Fi deve collegare un AP a un client Wi-Fi.');
 if((a.kind==='isp'||b.kind==='isp')&&medium==='wifi')throw Error('ISP WAN cablato: scegliere rame o fibra.');
 const proposal=[];
 for(const [side,node] of [['a',a],['b',b]]){
  const choice=$w(`w-${side}-port`).value,port=choice==='__new'?$w(`w-${side}-new`).value.trim():choice;
  if(!port||port.length>64)throw Error('Nome porta '+side+' non valido.');
  if(choice==='__new'&&node.ports?.[port])throw Error(`${node.name}: porta ${port} già esistente.`);
  if(c.links.some(l=>(l.a===node.id&&l.a_port===port)||(l.b===node.id&&l.b_port===port)))throw Error(`${node.name}:${port} è già collegata.`);
  const orig=node.ports?.[port];
  if(orig&&(orig.medium!==medium||wizardSpeed(orig.speed)<wizardSpeed(speed)))throw Error(`${node.name}:${port} non compatibile con mezzo ${medium} o velocità ${speed}.`);
  const mode=$w(`w-${side}-mode`).value,pvid=Number($w(`w-${side}-pvid`).value);
  const raw=mode==='access'?'':$w(`w-${side}-tagged`).value.trim(),tagged=raw?raw.split(',').map(x=>Number(x.trim())):[];
  if(tagged.some(v=>!Number.isInteger(v)||v<1||v>4094)||new Set(tagged).size!==tagged.length)throw Error(`${node.name}: lista tagged non valida.`);
  if(!c.vlans.some(v=>Number(v.id)===pvid))throw Error(`${node.name}: VLAN ${pvid} non definita.`);
  if(tagged.some(v=>!c.vlans.some(x=>Number(x.id)===v)))throw Error(`${node.name}: almeno una tagged VLAN non esiste.`);
  if(mode==='access'&&tagged.length)throw Error(`${node.name}: una porta Access non può avere VLAN tagged. Togli le tagged o usa Trunk.`);
  if(tagged.includes(pvid))throw Error(`${node.name}: la VLAN PVID non deve comparire anche tra le tagged.`);
  proposal.push({node,port,config:{mode,pvid,tagged,medium,speed:orig?.speed||speed,enabled:orig?.enabled??true,dhcp_trusted:$w(`w-${side}-trusted`).checked}});
 }
 // Creation intentionally allows incompatible VLAN pairings for troubleshooting.
 const [left,right]=proposal;
 const id=uid('ln');const vlanList=[...new Set([left.config.pvid,right.config.pvid,...left.config.tagged,...right.config.tagged])];
 const proposed={id,a:a.id,a_port:left.port,b:b.id,b_port:right.port,type:medium,speed,distance_m:distance,vlans:vlanList,enabled:$w('w-active').checked};
 // Atomic in-memory update; restore if API rejects the configuration.
 const backups=proposal.map(x=>({node:x.node,port:x.port,old:x.node.ports?.[x.port]?{...x.node.ports[x.port]}:undefined}));
 try{
  for(const entry of proposal){entry.node.ports||={};entry.node.ports[entry.port]=entry.config;}
  c.links.push(proposed);await api('save',c);await fetchConfig();
 }catch(err){c.links=c.links.filter(l=>l.id!==id);for(const back of backups){if(back.old)back.node.ports[back.port]=back.old;else delete back.node.ports[back.port];}throw err;}
 close();render();toast(`Link creato: ${a.name}:${left.port} ↔ ${b.name}:${right.port}`);
 }catch(error){$w('wizard-message').textContent=error.message;}
 };
}
