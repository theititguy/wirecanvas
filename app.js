'use strict';
let c=null,tab='home',editing=null,currentNode='',output='',testState={source:'',target:'internet',method:'traffic',protocol:'tcp',port:443,src_port:0,dst_ip:''},moveCount=0,draft=null;
const sections=[['home','Panoramica'],['builder','Setup rapido'],['stateful','♧  Sessioni TCP / NAT'],['topology','▦  Topologia'],['nodes','▣  Dispositivi'],['links','⟷  Collegamenti'],['faceplate','▣  Pannelli switch'],['ports','▤  Porte 802.1Q'],['vlancheck','◎  Trunk / VLAN'],['vlans','▥  VLAN / Gateway'],['pools','◈  DHCP / Relay'],['dhcpcheck','◈  Stato DHCP'],['health','✚  Check-up rete'],['scenarios','◈  Scenari guidati'],['rules','⬡  Firewall'],['forwards','Port forwarding'],['isolation','Test di isolamento'],['ssids','◉  Wi-Fi / SSID'],['tests','▷  Diagnostica'],['packet','➜  Packet Tracer'],['capture','◉  Virtual Wireshark'],['stpview','◇  STP / Loop'],['matrix','▦  Matrice test'],['snapshots','↶  Snapshot']];
let packetData=null,packetIndex=0,packetState={source:'',target:'internet',method:'traffic',protocol:'tcp',port:443,src_port:0,dst_ip:''},selectedStpVlan=10;
const fields={
 nodes:[['id','ID'],['name','Nome'],['kind','Tipo','router|switch|server|client|ap|wifi_client|isp'],['vlan','VLAN gestione / client','number'],['ip','IPv4 / dhcp'],['ssid','SSID client wireless (facoltativo)'],['dhcp_snooping','DHCP snooping (solo switch)','bool'],['stp','STP semplificato (solo switch)','bool'],['stp_priority','Priorità STP (es. 32768)','number'],['enabled','Acceso','bool'],['services_tcp','Servizi TCP virtuali in ascolto (es. 22,80,443)','tcp_ports'],['wan_mode','Connessione ISP','static|dhcp|pppoe'],['public_ip','IP WAN pubblico (esempio)'],['wan_gateway','Gateway ISP (esempio)'],['bandwidth_mbps','Banda ISP (Mbps)','number'],['priority','Priorità ISP: 1 = preferito','number'],['service_up','Servizio ISP operativo','bool']],
 links:[['id','ID'],['a','Dispositivo A','node'],['a_port','Porta A'],['b','Dispositivo B','node'],['b_port','Porta B'],['type','Mezzo','copper|fiber|wifi'],['speed','Velocità nominale','10M|100M|300M|1G|2.5G|10G'],['distance_m','Distanza in metri (0 = ignota)','number'],['vlans','VLAN iniziali: crea impostazioni porte','array'],['enabled','Collegamento attivo','bool']],
 vlans:[['id','VLAN ID','number'],['name','Nome'],['cidr','Subnet CIDR'],['gateway','Gateway virtuale'],['gateway_enabled','Interfaccia router abilitata','bool']],
 pools:[['id','ID'],['vlan','VLAN','number'],['start','IP iniziale'],['end','IP finale'],['used','Lease stimati','number'],['server','Server DHCP','node'],['relay','Relay (se server su altra VLAN)','node_empty'],['enabled','Pool attivo','bool']],
 rules:[['id','ID'],['name','Descrizione'],['chain','Chain','forward|input'],['src_vlan','VLAN sorgente (*)'],['dst_vlan','VLAN destinazione (*, internet, ID)'],['src_ip','IP / CIDR sorgente (*)'],['dst_ip','IP / CIDR destinazione (*)'],['protocol','Protocollo','any|tcp|udp|icmp'],['conn_state','Stato connessione (solo modello stateful)','any|new|established'],['src_port','Porta sorgente (*, range o elenco)'],['port','Porta destinazione (*, range o elenco)'],['action','Azione','allow|deny'],['enabled','Regola attiva','bool']],
 ssids:[['id','ID'],['name','Nome SSID'],['ap','Access Point','ap'],['vlan','VLAN','number'],['enabled','SSID abilitato','bool']]
};
const $=id=>document.getElementById(id);
const esc=v=>String(v??'').replace(/[&<>"']/g,x=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[x]));
const uid=p=>p+Date.now().toString(36)+Math.floor(Math.random()*1000).toString(36);
const options=(arr,selected)=>arr.map(([v,t])=>`<option value="${esc(v)}" ${String(v)===String(selected)?'selected':''}>${esc(t)}</option>`).join('');
const nodename=id=>c?.nodes.find(n=>n.id===id)?.name||String(id||'—');
const portText=p=>p?(p.mode==='access'?`ACCESS VLAN ${p.pvid}`:`TRUNK native ${p.pvid}, tagged ${p.tagged.join(',')||'—'}`):'Porta assente';

// Builder additivo: preserva configurazioni e collegamenti esistenti.
// Restituisce una proposta senza modificare l'oggetto originale in caso di errore.
function buildSwitchPorts(node,rj,sfp,sfpPlus,style='numeric'){
 const sizes=[rj,sfp,sfpPlus].map(Number);
 if(sizes.some(x=>!Number.isInteger(x)||x<0||x>256)||sizes.reduce((a,b)=>a+b,0)>256)
   throw Error('Indicare da 0 a 256 porte per tipo, massimo 256 in totale.');
 if(!['numeric','named'].includes(style))throw Error('Stile di numerazione non valido');
 const existing=node.ports||{},ports={...existing},conflicts=[],created=[];
 const groups=[['RJ45',sizes[0],'copper','1G'],['SFP',sizes[1],'fiber','1G'],['SFP+',sizes[2],'fiber','10G']];
 let numericIndex=0;
 for(const [kind,count,medium,speed] of groups){
  for(let i=1;i<=count;i++){
   numericIndex++;
   const name=style==='numeric'?String(numericIndex):kind==='RJ45'?'ether'+i:kind==='SFP'?'sfp'+i:'sfpplus'+i;
   if(Object.prototype.hasOwnProperty.call(ports,name)){
    if(ports[name].medium!==medium)conflicts.push(name+' ('+kind+', esistente '+ports[name].medium+')');
    continue;
   }
   ports[name]={mode:'access',pvid:Number(node.vlan)||1,tagged:[],medium,speed,enabled:true,dhcp_trusted:false};
   created.push(name);
  }
 }
 return {ports,created,conflicts};
}
function portBuilderMarkup(prefix,showIfSwitch=true){return `<div class="port-builder" ${showIfSwitch?'style="display:none"':''} id="${prefix}-builder"><h3>Generazione automatica porte</h3><label class="checkrow" ${prefix==='custom'?'style="display:none"':''}><input type="checkbox" id="${prefix}-enable"> Genera le porte al salvataggio</label><p class="subtext">Indica le porte fisiche dello switch. Vengono aggiunte senza sovrascrivere VLAN, trunk o link esistenti.</p><div class="grid">
 <div class="field"><label>Numero RJ45 (rame)</label><input type="number" min="0" max="256" step="1" id="${prefix}-rj" value="48"></div>
 <div class="field"><label>Numero SFP (fibra 1G)</label><input type="number" min="0" max="256" step="1" id="${prefix}-sfp" value="4"></div>
 <div class="field"><label>Numero SFP+ (fibra 10G)</label><input type="number" min="0" max="256" step="1" id="${prefix}-sfpplus" value="0"></div>
 <div class="field"><label>Nomi delle porte</label><select id="${prefix}-style">${options([['numeric','Numeriche: 1, 2, 3 …'],['named','Descrittive: ether1, sfp1 …']],'numeric')}</select></div></div>
 <p class="subtext">Le porte sono inizialmente Access sulla VLAN di gestione dello switch; puoi modificarle nella sezione Porte 802.1Q.</p></div>`}

let timer;
function toast(message){const t=$('toast');t.textContent=message;t.classList.add('show');clearTimeout(timer);timer=setTimeout(()=>t.classList.remove('show'),3500)}
async function api(path,obj){const headers={'Content-Type':'application/json'};if(obj!==undefined)headers['X-CSRF-Token']=window.NL_SESSION?.csrf||'';const response=await fetch('/api/'+path,{method:obj===undefined?'GET':'POST',credentials:'same-origin',headers,body:obj===undefined?undefined:JSON.stringify(obj)});const out=await response.json();if(response.status===401){location.assign('/login');throw Error('Sessione scaduta')}if(!response.ok)throw Error(out.error||`Errore ${response.status}`);return out}
async function fetchConfig(){c=await api('config');await refreshIsolation();}
async function persist(){try{await api('save',c);await fetchConfig();$('status').textContent='✓ Salvato';render();}catch(e){$('status').textContent='✕ Errore salvataggio';alert('Salvataggio non riuscito: '+e.message);}}
function discardDraft(){if(draft){const arr=c[draft.section];const idx=arr?.findIndex(x=>x.id===draft.id);if(idx>=0)arr.splice(idx,1);draft=null}}
function navigate(to){if(window.nlBuilderBusy)return;if(to==='builder'&&!builderDraft)builderDraft=builderPreset('office');document.body.classList.remove('nav-open');$('menu-toggle')?.setAttribute('aria-expanded','false');document.querySelector('.file-menu')?.removeAttribute('open');discardDraft();policyEdit=-1;tab=to;editing=null;output='';render();$('content')?.focus({preventScroll:true});window.scrollTo({top:0,behavior:'instant'})}
function frame(title,desc,actions=''){return `<div class="pagehead"><div><h1>${title}</h1><p>${desc}</p></div><div>${actions}</div></div>`}
const navGroups=[
 ['WORKSPACE','home','builder','topology','scenarios'],
 ['PROGETTA LA RETE','nodes','links','faceplate','ports','vlans','pools','ssids'],
 ['SICUREZZA','rules','forwards','isolation','stateful','capture','packet','tests'],
 ['DIAGNOSTICA','health','vlancheck','dhcpcheck','stpview','matrix','snapshots']
];
function nav(){const filter=window.navSearchTerm||'';
 $('nav').innerHTML=navGroups.map(group=>{const entries=group.slice(1).map(id=>sections.find(x=>x[0]===id)).filter(Boolean).filter(x=>!filter||x[1].toLowerCase().includes(filter));return entries.length?`<div class="nav-group"><div class="nav-group-label">${group[0]}</div>${entries.map(([id,title])=>`<button data-view="${id}" aria-current="${tab===id?'page':'false'}" class="${tab===id?'active':''}">${esc(title.replace(/^[^A-Za-zÀ-ÿ]+/,''))}</button>`).join('')}</div>`:''}).join('');
} 
function render(){if(!c)return;nav();const page=$('content');page.innerHTML=({home,builder:builderPage,forwards:forwardsPage,isolation:isolationPage,stateful:statefulPage,topology,faceplate,ports,vlancheck,dhcpcheck,health,scenarios,tests,packet,stpview,matrix,snapshots,capture:window.virtualWiresharkView})[tab]?.()||listing(tab);if(tab==='topology')drawMap();if(tab==='stateful')statefulEvents();if(tab==='nodes'&&editing!==null)nodeBuilderEvents();if(tab==='ports')portEvents();if(tab==='faceplate')faceplateEvents();if(tab==='tests')restoreTestState();if(tab==='packet')restorePacketInputs();if(tab==='stpview')loadStpReport();if(tab==='snapshots')loadSnapshots();if(tab==='health')runHealthReport();if(tab==='scenarios')loadDemos();if(tab==='capture')window.virtualWiresharkInit?.();}

function home(){
 const project=window.NL_SESSION?.project;
 const stats=[[c.nodes.length,'Dispositivi'],[c.links.length,'Collegamenti'],[c.vlans.length,'Reti VLAN'],[c.rules.length,'Regole firewall']];
 return `<div class="dashboard-heading"><div><div class="eyebrow">IL TUO WORKSPACE</div><h1>Ogni rete inizia da un’idea.</h1><p>Costruiscila, mettila alla prova, scopri come funziona.</p></div><span class="badge">${esc(project?.name||'Laboratorio')}</span></div>
 <div class="home-hero"><div><div class="eyebrow">DALL’IDEA ALLA TOPOLOGIA</div><h2>La prima rete, in pochi passaggi.</h2><p>Scegli una base, personalizza le reti e lascia al builder i collegamenti. Il laboratorio sarà pronto per le tue prove.</p><div class="hero-actions"><button class="primary" onclick="navigate('builder')">Configura la rete</button><button onclick="navigate('topology')">Apri topologia</button></div></div><ol class="hero-steps"><li><span>01</span><div><b>Scegli una base</b><small>Rete semplice, ufficio o segmentata</small></div></li><li><span>02</span><div><b>Definisci le reti</b><small>VLAN, indirizzi e dispositivi</small></div></li><li><span>03</span><div><b>Controlla e crea</b><small>Riepilogo e snapshot automatico</small></div></li></ol></div>
 <div class="kpi-grid overview-kpis">${stats.map(([n,label])=>`<div class="kpi"><span>${label}</span><strong>${n.toString().padStart(2,'0')}</strong></div>`).join('')}</div>
 <div class="home-columns"><section class="panel"><div class="section-heading"><h2>Le reti del progetto</h2><button class="ghost mini" onclick="navigate('vlans')">Gestisci VLAN</button></div>${c.vlans.length?`<div class="network-list">${c.vlans.slice(0,5).map(v=>`<button onclick="navigate('vlans')"><span class="vlan-label">${esc(v.id)}</span><span><b>${esc(v.name)}</b><small>${esc(v.cidr)}</small></span><span class="network-count">${c.nodes.filter(n=>n.vlan===v.id).length} dispositivi</span></button>`).join('')}</div>${c.vlans.length>5?`<button class="ghost mini" onclick="navigate('vlans')">Vedi tutte le ${c.vlans.length} reti</button>`:''}`:`<div class="empty-state"><b>Il foglio è bianco.</b><p>Crea la tua prima rete con il setup rapido.</p><button class="primary" onclick="navigate('builder')">Inizia il setup</button></div>`}</section>
 <section class="panel"><h2>Metti alla prova la rete</h2><div class="tool-list"><button onclick="navigate('health')"><span><b>Check-up rete</b><small>DHCP, gateway e possibili anomalie</small></span><span class="tool-tag">VERIFICA</span></button><button onclick="navigate('stateful')"><span><b>Sessioni TCP / NAT</b><small>Segui una connessione, andata e ritorno</small></span><span class="tool-tag">SIMULA</span></button><button onclick="navigate('capture')"><span><b>Virtual Wireshark</b><small>Esplora i frame della simulazione</small></span><span class="tool-tag">ESPLORA</span></button></div><div class="home-note">Vuoi imparare da un caso pratico? <button class="text-button" onclick="navigate('scenarios')">Apri gli scenari guidati</button></div></section></div>`;
}
let tcpResult=null;
function statefulPage(){
 const nodes=c.nodes.filter(x=>x.kind!=='isp').map(n=>[n.id,n.name]);
 return frame('Sessioni TCP e NAT','Simula un handshake TCP bidirezionale e osserva ogni passaggio. Conntrack solo per questa prova; nessun traffico viene trasmesso.')+
 `<div class="panel"><h2>Nuova sessione virtuale</h2><div class="grid"><div class="field"><label>Origine</label><select id="tcp-from">${options(nodes,'wifi')}</select></div><div class="field"><label>Destinazione</label><select id="tcp-to">${options([['internet','ISP / Internet virtuale'],...nodes],'internet')}</select></div><div class="field"><label>Porta TCP</label><input id="tcp-port" type="number" min="1" max="65535" value="443"></div></div><div class="toolbar" style="margin-top:14px"><button class="primary" id="tcp-run">▶ Simula handshake</button><button onclick="navigate('capture')">Apri Virtual Wireshark</button></div></div><div id="tcp-report">${tcpResult?tcpReport(tcpResult):'<div class="empty-state">Seleziona origine e destinazione, poi premi “Simula handshake”.</div>'}</div>`;
}
function statefulEvents(){const b=$('tcp-run');if(!b)return;b.onclick=async()=>{b.disabled=true;try{tcpResult=await api('stateful',{source:$('tcp-from').value,target:$('tcp-to').value,port:Number($('tcp-port').value)});$('tcp-report').innerHTML=tcpReport(tcpResult)}catch(e){toast(e.message)}finally{b.disabled=false}}}
function tcpReport(r){const stages=['NEW','SYN_SENT','SYN_RECEIVED','ESTABLISHED','CLOSED'];const st=new Set(r.states||[]);
 return `<div class="panel outcome ${r.ok?'pass':'fail'}"><div class="toolbar"><b class="${r.ok?'success':'error'}">${r.ok?'CONNESSIONE SIMULATA':'CONNESSIONE BLOCCATA'} · ${esc(r.code)}</b></div><p>${esc(r.reason)}</p><div class="stage-grid">${stages.map(s=>`<span class="${st.has(s)?'reached':''}">${s}</span>`).join('')}</div>${r.nat?`<div class="nat-card"><b>Traduzione NAT virtuale</b><div>${esc(r.nat.before)} → ${esc(r.nat.after)}</div><small>Ritorno: ${esc(r.nat.reply_after)}</small></div>`:''}</div><div class="panel"><h2>Timeline degli eventi</h2><div class="session-timeline">${r.steps.map(e=>`<div class="session-event ${e.status}"><span>${esc(e.phase)}</span><div><b>${esc(e.title)}</b><small>${esc(e.link||e.node||'Motore virtuale')}</small></div></div>`).join('')}</div></div>`;
}

function topology(){return frame('Topologia del laboratorio','Sposta i dispositivi, trascina il pallino verde per creare un collegamento oppure clicca un cavo per gestirlo.')+
`<div class="hint"><b>Collegamenti:</b> trascina il pallino verde per creare un cavo. Clicca sul cavo (anche con il tasto destro) per configurarlo, scollegarlo, ricollegarlo o eliminarlo. <b>ISP:</b> aggiungilo dalla barra e collegalo direttamente a un router. <b>Attenzione:</b> topologia interamente dimostrativa. Tutti i nodi, i link, le porte e il DHCP sono dati di prova. Nessun accesso alla rete reale.</div>
<div class="kpi-grid"><div class="kpi"><strong>${c.nodes.length}</strong><span>Dispositivi</span></div><div class="kpi"><strong>${c.links.length}</strong><span>Link</span></div><div class="kpi"><strong>${c.vlans.length}</strong><span>VLAN</span></div><div class="kpi"><strong>${c.rules.length}</strong><span>Regole firewall</span></div></div>
<div class="cols"><div class="panel"><div class="toolbar"><h2>Schema rete</h2><button class="mini push" onclick="addNewNode()">+ Apparato</button><button class="mini" onclick="addISP()">+ ISP</button><button class="mini" onclick="autoLayout()">Riorganizza</button></div><div class="map"><svg id="map-svg" viewBox="0 0 1130 620" aria-label="Mappa rete interattiva"></svg><div id="cable-menu" class="cable-menu" popover="auto" role="dialog" aria-label="Azioni del collegamento"></div></div><div class="legend" style="margin-top:10px"><span><i class="line-dot" style="background:#5ecaa0"></i> Fibra</span><span><i class="line-dot" style="background:#71b0ff"></i> Rame</span><span><i class="line-dot" style="background:#be9cff"></i> Wi-Fi</span><span><i class="line-dot" style="background:#e97b8d"></i> Link spento</span></div></div>
<div><div class="panel"><h2>Interruttori generali</h2><label class="checkrow"><input type="checkbox" id="wan-switch" ${c.wan?'checked':''}> WAN attiva</label><label class="checkrow"><input type="checkbox" id="nat-switch" ${c.nat?'checked':''}> NAT attivo</label><p class="subtext">Sono condizioni della simulazione. Non modificano router virtuale.</p><div class="stack"><button class="primary" onclick="navigate('tests')">Avvia diagnostica</button><button onclick="navigate('ports')">Configura porte VLAN</button><button onclick="navigate('rules')">Modifica firewall</button></div></div><div class="panel"><h2>Comportamento del modello</h2><p class="subtext">Una VLAN deve attraversare ogni porta del percorso con tagging coerente. Il router separa i domini L2 e applica la prima regola firewall forward corrispondente.</p><p class="subtext">I test DHCP e traffico descrivono il primo ostacolo individuato.</p></div><div class="panel"><h2>Note progetto</h2><textarea id="notes" style="width:100%">${esc(c.notes||'')}</textarea><button style="margin-top:7px" onclick="c.notes=$('notes').value;persist()">Salva note</button></div></div></div>`}
function positions(){const rows={isp:[],router:[],switch:[],ap:[],server:[],client:[],wifi_client:[]};c.nodes.forEach(n=>(rows[n.kind]||rows.client).push(n));const layout={};let layers=[rows.isp,rows.router,rows.switch,rows.ap.concat(rows.server),rows.client.concat(rows.wifi_client)];layers.forEach((arr,k)=>{arr.forEach((n,i)=>{layout[n.id]={x:arr.length===1?565:90+(950*(i+.5)/arr.length),y:55+k*124}})});return layout}
function drawMap(){const svg=$('map-svg');if(!svg)return;let auto=positions();let pos={};for(const n of c.nodes)pos[n.id]={x:Number(n.x??auto[n.id]?.x??100),y:Number(n.y??auto[n.id]?.y??100)};
const strokes={fiber:'#5ecaa0',copper:'#71b0ff',wifi:'#bd98ff'};
function lines(){return c.links.map((l,i)=>{const a=pos[l.a],b=pos[l.b];if(!a||!b)return '';const active=l.enabled!==false,color=active?strokes[l.type]||'#fff':'#e97b8d';const label=`${nodename(l.a)} · ${l.a_port} ↔ ${nodename(l.b)} · ${l.b_port}`;const coords=`x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}"`;return `<g data-cable="${i}" class="map-cable" tabindex="0" role="button" aria-haspopup="dialog" aria-label="${esc(label)} · ${active?'Attivo':'Scollegato'}"><line data-link="${i}" ${coords} stroke="transparent" stroke-width="18" vector-effect="non-scaling-stroke" class="cable-hit"/><line data-link="${i}" ${coords} stroke="${color}" stroke-width="3" stroke-dasharray="${active?'none':'5 5'}" opacity=".9" class="cable-visible"/><title>${esc(label)} · ${active?'Attivo':'Scollegato'} · clic per le azioni</title></g>`}).join('')}
function nodes(){return c.nodes.map((n,i)=>{const p=pos[n.id];const label=n.name.length>19?n.name.slice(0,18)+'…':n.name;const icon={router:'◆',switch:'▤',ap:'◉',server:'▥',client:'▣',wifi_client:'◌',isp:'◎'}[n.kind]||'▪';return `<g data-node="${i}" transform="translate(${p.x} ${p.y})" style="cursor:grab"><rect x="-64" y="-28" width="128" height="56" rx="9" fill="${n.enabled?'#24425d':'#593140'}" stroke="${n.enabled?'#5a8eb5':'#de7e8d'}" stroke-width="1.5"/><text text-anchor="middle" y="-8" fill="#d7ebfa" font-size="11" font-weight="600">${icon} ${esc(label)}</text><text text-anchor="middle" y="11" fill="#9fb8d0" font-size="10">VLAN ${esc(n.kind==='isp'?((n.service_up===false?'LINEA DOWN':(n.wan_mode||'static').toUpperCase()+' · '+(n.bandwidth_mbps||1000)+'M')):'VLAN '+n.vlan+' · '+n.kind)}</text><circle data-connect="${i}" cx="69" cy="0" r="10" fill="#39c48d" stroke="#092338" stroke-width="2" class="jack"/><circle cx="69" cy="0" r="3" fill="#eafff6" pointer-events="none"/><title>Trascina il pallino verde per collegare ${esc(n.name)}</title></g>`}).join('')}
svg.innerHTML=lines()+nodes();let drag=null;let moved=false;
function redrawLinks(){for(const elem of svg.querySelectorAll('[data-link]')){const l=c.links[+elem.dataset.link],a=pos[l.a],b=pos[l.b];if(a&&b){elem.setAttribute('x1',a.x);elem.setAttribute('y1',a.y);elem.setAttribute('x2',b.x);elem.setAttribute('y2',b.y)}}}
svg.onpointerdown=e=>{if(e.button!==0||window.nlBuilderBusy)return;const dot=e.target.closest('[data-connect]');if(dot){e.preventDefault();startWireDrag(e,dot,svg,pos);return;}const item=e.target.closest('[data-node]');if(!item)return;const index=+item.dataset.node;drag={i:index,x:e.clientX,y:e.clientY,start:{...pos[c.nodes[index].id]},item};moved=false;item.setPointerCapture(e.pointerId)};
svg.onpointermove=e=>{if(wireDrag){moveWireDrag(e,svg,pos);return;}if(!drag)return;const rect=svg.getBoundingClientRect(),dx=(e.clientX-drag.x)*1130/rect.width,dy=(e.clientY-drag.y)*620/rect.height;if(Math.abs(dx)+Math.abs(dy)>4)moved=true;const n=c.nodes[drag.i];pos[n.id]={x:Math.max(70,Math.min(1060,drag.start.x+dx)),y:Math.max(38,Math.min(570,drag.start.y+dy))};drag.item.setAttribute('transform',`translate(${pos[n.id].x} ${pos[n.id].y})`);redrawLinks()};
svg.onpointerup=e=>{if(wireDrag){endWireDrag(e,svg,pos);return;}if(!drag)return;const i=drag.i,item=drag.item,wasMoved=moved;drag=null;if(item.hasPointerCapture(e.pointerId))item.releasePointerCapture(e.pointerId);if(wasMoved){c.nodes[i].x=Math.round(pos[c.nodes[i].id].x);c.nodes[i].y=Math.round(pos[c.nodes[i].id].y);persist()}else{tab='nodes';editing=i;render()}};
svg.onpointercancel=e=>{if(wireDrag)cancelWireDrag(svg);drag=null;};
svg.onclick=e=>{const cable=e.target.closest('[data-cable]');if(cable&&!window.nlBuilderBusy)openCableMenu(+cable.dataset.cable,e.clientX,e.clientY,cable)};
svg.oncontextmenu=e=>{const cable=e.target.closest('[data-cable]');if(cable){e.preventDefault();if(!window.nlBuilderBusy)openCableMenu(+cable.dataset.cable,e.clientX,e.clientY,cable)}};
svg.onkeydown=e=>{const cable=e.target.closest('[data-cable]');if(cable&&(['Enter',' ','ContextMenu'].includes(e.key)||(e.shiftKey&&e.key==='F10'))){e.preventDefault();const line=cable.querySelector('.cable-visible').getBoundingClientRect();if(!window.nlBuilderBusy)openCableMenu(+cable.dataset.cable,line.left+line.width/2,line.top+line.height/2,cable)}};
$('wan-switch').onchange=e=>{c.wan=e.target.checked;persist()};$('nat-switch').onchange=e=>{c.nat=e.target.checked;persist()};}
// Contextual cable actions use the same authenticated, revision-checked save API.
function openCableMenu(index,x,y,anchor){
 const menu=$('cable-menu'),l=c.links[index];if(!menu||!l)return;
 const open=menu.matches(':popover-open');if(open)menu.hidePopover();
 const peers=c.links.map((link,i)=>({link,i})).filter(({link})=>(link.a===l.a&&link.b===l.b)||(link.a===l.b&&link.b===l.a));
 menu.innerHTML=`<div class="cable-menu-header"><strong>Collegamento</strong><button type="button" class="mini ghost" data-close aria-label="Chiudi menu">×</button></div>${peers.length>1?`<label for="cable-choice" class="subtext">Cavi paralleli</label><select id="cable-choice">${options(peers.map(({link,i})=>[i,`${link.a_port} ↔ ${link.b_port} (${link.id})`]),index)}</select>`:''}<div id="cable-details"></div><div id="cable-actions" class="cable-actions"></div>`;
 const close=()=>{if(menu.matches(':popover-open'))menu.hidePopover();anchor?.focus({preventScroll:true})};
 const fill=i=>{const link=c.links[i];if(!link)return;const active=link.enabled!==false;
  $('cable-details').innerHTML=`<strong>${esc(nodename(link.a))} ↔ ${esc(nodename(link.b))}</strong><div class="subtext">${esc(link.a_port)} ↔ ${esc(link.b_port)} · ${esc(link.type)} · ${esc(link.speed)}</div><div class="${active?'success':'error'} small">${active?'Collegato':'Scollegato'}</div>`;
  $('cable-actions').innerHTML=isViewer()?'<p class="subtext">Progetto in sola lettura.</p>':`<button type="button" data-action="edit">Configura collegamento</button><button type="button" data-action="toggle">${active?'Scollega':'Ricollega'}</button><button type="button" class="danger" data-action="delete">Elimina cavo</button>`;
  $('cable-actions').querySelectorAll('button').forEach(btn=>btn.onclick=()=>{const action=btn.dataset.action;close();if(action==='edit'){if(!isViewer()){navigate('links');editItem(i)}}else changeCable(i,action)});
 };
 menu.querySelector('[data-close]').onclick=close;
 if($('cable-choice'))$('cable-choice').onchange=e=>fill(Number(e.target.value));
 fill(index);menu.style.left='0px';menu.style.top='0px';menu.showPopover();
 menu.style.left=Math.max(8,Math.min(x,window.innerWidth-menu.offsetWidth-8))+'px';menu.style.top=Math.max(8,Math.min(y,window.innerHeight-menu.offsetHeight-8))+'px';
 menu.querySelector('#cable-choice, [data-action], [data-close]')?.focus({preventScroll:true});
}
async function changeCable(index,action){
 if(isViewer()||window.nlBuilderBusy||!['toggle','delete'].includes(action))return;
 const link=c.links[index];if(!link)return;
 if(action==='delete'&&!confirm(`Eliminare il cavo ${nodename(link.a)} ↔ ${nodename(link.b)} (${link.a_port} ↔ ${link.b_port})? I dispositivi e le configurazioni delle porte verranno conservati.`))return;
 const next={...c,links:action==='delete'?c.links.filter((_,i)=>i!==index):c.links.map((l,i)=>i===index?{...l,enabled:l.enabled===false}:l)};
 const projectId=window.NL_SESSION?.project?.id;
 window.nlBuilderBusy=true;
 const controls=[...document.querySelectorAll('button,input,select,textarea')].map(el=>[el,el.disabled]);controls.forEach(([el])=>el.disabled=true);
 let saved=false;
 try{
  const session=await api('session');if(session.project?.id!==projectId)throw Error('Il progetto attivo è cambiato. Ricarica la pagina.');
  const result=await api('save',next);saved=true;c={...next,_revision:result.revision};
  $('status').textContent='✓ Salvato';await fetchConfig();
  toast(action==='delete'?'Cavo eliminato':link.enabled===false?'Cavo ricollegato':'Cavo scollegato');
 }catch(e){toast(saved?'Modifica salvata, aggiornamento parziale: '+e.message:'Modifica non salvata: '+e.message);}
 finally{window.nlBuilderBusy=false;controls.forEach(([el,disabled])=>el.disabled=disabled);if(saved)render();}
}

function autoLayout(){c.nodes.forEach(n=>{delete n.x;delete n.y});persist()}
function listing(section){if(!fields[section])return '';const list=c[section];const title=sections.find(x=>x[0]===section)?.[1]?.trim();let intro={nodes:'Crea PC, switch, AP, server e router. Le porte vengono gestite nella sezione dedicata.',links:'Crea collegamenti tra porte e indica fibra, rame o Wi-Fi. Le porte configurano VLAN e tagging.',vlans:'Ogni VLAN dispone di subnet, gateway e presenza sul router virtuale.',pools:'DHCP simulato con pool, server e relay. I lease sono stimati: non viene distribuito alcun IP reale.',rules:'Prima corrispondenza: vince la regola più in alto. Il traffico non autorizzato termina in DROP implicito.',ssids:'Associa SSID agli AP e alle VLAN. Collega client Wi-Fi e configura il nome SSID sul client.'}[section];let heads=section==='nodes'?fields.nodes.filter(f=>!['wan_mode','public_ip','wan_gateway','bandwidth_mbps','priority','service_up'].includes(f[0])):fields[section];return frame(title, intro,`<button class="primary" onclick="addItem('${section}')">+ Aggiungi</button>`)+`<div class="panel"><div class="tablewrap"><table><thead><tr>${section==='rules'?'<th>Ordine</th>':''}${heads.map(f=>`<th>${esc(f[1])}</th>`).join('')}<th>Azioni</th></tr></thead><tbody>${list.map((n,i)=>`<tr>${section==='rules'?`<td><span class="rule-index">#${i+1}</span><br><button class="mini" onclick="moveRule(${i},-1)" ${i===0?'disabled':''}>↑</button><button class="mini" onclick="moveRule(${i},1)" ${i===list.length-1?'disabled':''}>↓</button></td>`:''}${heads.map(f=>`<td>${esc(Array.isArray(n[f[0]])?n[f[0]].join(', '):typeof n[f[0]]==='boolean'?(n[f[0]]?'Sì':'No'):n[f[0]])}</td>`).join('')}<td><div class="inline"><button class="mini" onclick="editItem(${i})">Modifica</button><button class="mini danger" onclick="removeItem('${section}',${i})">Elimina</button></div></td></tr>`).join('')}</tbody></table></div></div>${editing!==null?editForm(section):''}`}
function addItem(section){let defaults={nodes:{id:uid('nd'),name:'Nuovo dispositivo',kind:'client',vlan:c.vlans[0]?.id||1,ip:'dhcp',enabled:true,ports:{},wan_mode:'dhcp',public_ip:'',wan_gateway:'',bandwidth_mbps:1000,priority:1,service_up:true},links:{id:uid('ln'),a:c.nodes[0]?.id||'',b:c.nodes[1]?.id||'',a_port:'',b_port:'',type:'copper',speed:'1G',distance_m:0,vlans:[c.vlans[0]?.id||1],enabled:true},vlans:{id:30,name:'Nuova VLAN',cidr:'10.88.30.0/24',gateway:'10.88.30.1',gateway_enabled:true},pools:{id:uid('dhcp'),vlan:c.vlans[0]?.id||1,start:'10.234.56.30',end:'10.234.56.49',used:0,server:'router',relay:'router',enabled:true},rules:{id:uid('fw'),name:'Nuova regola',chain:'forward',src_vlan:'*',dst_vlan:'*',src_ip:'*',dst_ip:'*',protocol:'tcp',src_port:'*',port:'443',action:'deny',enabled:true},ssids:{id:uid('ssid'),name:'Nuovo SSID',ap:c.nodes.find(x=>x.kind==='ap')?.id||'',vlan:c.vlans[0]?.id||1,enabled:true}};discardDraft();c[section].push(defaults[section]);draft={section,id:defaults[section].id};editing=c[section].length-1;render();document.getElementById('editor')?.scrollIntoView({behavior:'smooth',block:'start'})}
function editItem(i){discardDraft();editing=i;render();document.getElementById('editor')?.scrollIntoView({behavior:'smooth',block:'start'})}
function cancelEdit(){discardDraft();editing=null;render()}
function fieldInput(section,o,[key,label,type]){let val=o[key]??'';let ctrl='';if(type==='bool')ctrl=`<select data-key="${key}">${options([['true','Sì'],['false','No']],String(!!val))}</select>`;
else if(type==='node'||type==='node_empty'||type==='ap'){let arr=c.nodes.filter(n=>type!=='ap'||n.kind==='ap').map(n=>[n.id,`${n.name} (${n.id})`]);if(type==='node_empty')arr.unshift(['','Nessuno']);ctrl=`<select data-key="${key}">${options(arr,val)}</select>`}
else if(type?.includes('|'))ctrl=`<select data-key="${key}">${options(type.split('|').map(v=>[v,v]),val)}</select>`;
else ctrl=`<input data-key="${key}" ${type==='number'?'type="number" step="1"':''} value="${esc(Array.isArray(val)?val.join(','):val)}" ${key==='id'&&o._existing?'readonly':''}>`;
const ispOnly=section==='nodes'&&['wan_mode','public_ip','wan_gateway','bandwidth_mbps','priority','service_up'].includes(key);return `<div class="field" ${ispOnly?'data-isp-only="1"':''} style="${ispOnly&&o.kind!=='isp'?'display:none':''}"><label>${esc(label)}</label>${ctrl}</div>`}
function editForm(section){const o=c[section][editing];if(!o)return '';o._existing=!!o._existing||!!o._serverSaved;let extra='';if(section==='links')extra='<p class="subtext">Porta A e B: lascia vuote le porte nuove per crearle automaticamente. I VLAN iniziali sono usati solo alla creazione della porta; dopo modifica la configurazione in “Porte 802.1Q”.</p>';if(section==='rules')extra='<p class="subtext">Per il ritorno stateful usa Stato connessione = established. Le regole precedenti senza stato si applicano al traffico NEW, mentre il conntrack accetta le risposte se non trova blocchi established espliciti.</p><p class="subtext">Le porte supportano “*”, valori, elenchi (80,443) e intervalli (1000-2000). Per ICMP la porta non si applica. Le chain INPUT sono indicate ma le verifiche input del router sono limitate in questa versione.</p>';if(section==='nodes')extra+='<p class="subtext">Se compili le porte TCP virtuali di un server, le prove stateful verificheranno se il servizio è in ascolto. Campo assente nei vecchi progetti = servizio non verificabile.</p><p class="subtext">I campi ISP valgono soltanto per dispositivi di tipo ISP. Per aggiungere un ISP, seleziona il tipo ISP e collegalo al router con il pallino verde nella topologia.</p>'+portBuilderMarkup('newnode',false);return `<div id="editor" class="panel"><h2>Configura ${esc(o.name||o.id)}</h2><div class="grid">${fields[section].map(f=>fieldInput(section,o,f)).join('')}</div>${extra}<div class="toolbar" style="margin-top:14px"><button class="primary" onclick="saveItem('${section}')">Salva</button><button onclick="cancelEdit()">Annulla</button></div></div>`}

function nodeBuilderEvents(){
 const editor=$('editor'),kind=editor?.querySelector('[data-key="kind"]'),builder=$('newnode-builder');
 if(!kind||!builder)return;
 const refresh=()=>{editor.querySelectorAll('[data-isp-only]').forEach(el=>el.style.display=kind.value==='isp'?'flex':'none');builder.style.display=kind.value==='switch'?'block':'none';if(kind.value==='switch'&&draft?.section==='nodes'&&draft.id===c.nodes[editing]?.id){const cb=$('newnode-enable');if(cb&&!cb.checked){cb.checked=true;builder.dataset.active='yes'}}};
 kind.addEventListener('change',refresh);const toggle=$('newnode-enable');if(toggle)toggle.onchange=()=>{builder.dataset.active=toggle.checked?'yes':'no'};refresh();
}
function nextPort(n){let i=1;while(n.ports?.['p'+i])i++;return 'p'+i}
function ensureLinkPorts(l){const permitted=Array.isArray(l.vlans)&&l.vlans.length?l.vlans:[10];for(const side of ['a','b']){let n=c.nodes.find(x=>x.id===l[side]);if(!n)continue;n.ports||={};const other=c.nodes.find(x=>x.id===l[side==='a'?'b':'a']);const pn=l[side+'_port']||nextPort(n);l[side+'_port']=pn;if(n.ports[pn])continue;let v=Number(n.vlan);if(!permitted.includes(v))v=permitted[0];let endpoint=['client','server','wifi_client'].includes(n.kind);if(l.type==='wifi'){v=permitted[0];endpoint=true}const tag=endpoint?[]:permitted.filter(x=>x!==v);n.ports[pn]={mode:tag.length?'trunk':'access',pvid:v,tagged:tag,medium:l.type,speed:l.speed,enabled:true,dhcp_trusted:false}}}
function saveItem(section){const o=c[section][editing],copy={...o};delete copy._existing;delete copy._serverSaved;const editor=$('editor');editor.querySelectorAll('[data-key]').forEach(control=>{let key=control.dataset.key,typ=fields[section].find(f=>f[0]===key)?.[2];copy[key]=typ==='bool'?control.value==='true':typ==='number'?Number(control.value):typ==='array'?control.value.split(',').filter(x=>x.trim()!=='').map(v=>Number(v.trim())).filter(Number.isFinite):typ==='tcp_ports'?(control.value.trim()?control.value.split(',').map(x=>Number(x.trim())).filter(x=>Number.isInteger(x)&&x>=1&&x<=65535):[]):control.value.trim()});const oldId=o.id; if(section==='links'){ensureLinkPorts(copy)}if(section==='nodes'){
 copy.ports=o.ports||{};
 if(copy.kind==='switch'){
  try{
   const r=$('newnode-rj'),f=$('newnode-sfp'),p=$('newnode-sfpplus');
   // La generazione e' opzionale sugli switch esistenti: scegliere esplicitamente i conteggi.
   if(r&&f&&p&&($('newnode-builder')?.dataset.active==='yes')){
    const res=buildSwitchPorts(copy,r.value,f.value,p.value,$('newnode-style').value);
    if(res.conflicts.length){alert('Generazione annullata: porte già presenti con mezzo incompatibile: '+res.conflicts.slice(0,10).join(', ')+'. Correggere le porte oppure scegliere nomi descrittivi.');return;}
    copy.ports=res.ports;
   }
  }catch(e){alert(e.message);return;}
 }
}if(section==='vlans'&&copy.id<1){toast('VLAN ID non valido');return}if(section==='links'&&(!copy.a||!copy.b||copy.a===copy.b)){alert('Seleziona due nodi diversi');return}if(section==='nodes'&&copy.kind==='wifi_client'&&!c.ssids.some(s=>s.vlan===copy.vlan)){toast('Avviso: nessun SSID su questa VLAN')};Object.assign(o,copy);if(oldId!==copy.id){toast('ID modificato: controlla link e riferimenti con Audit.')}draft=null;editing=null;persist()}
function removeItem(section,i){if(!confirm(`Eliminare ${c[section][i].name||c[section][i].id}? Eventuali riferimenti devono essere corretti manualmente.`))return;c[section].splice(i,1);editing=null;persist()}
function moveRule(i,offset){const j=i+offset;if(j<0||j>=c.rules.length)return;[c.rules[i],c.rules[j]]=[c.rules[j],c.rules[i]];persist()}
function portList(){const n=c.nodes.find(x=>x.id===currentNode);return Object.entries(n?.ports||{})}
function ports(){const nodeOpts=c.nodes.map(n=>[n.id,n.name+' ('+n.kind+')']);if(!c.nodes.some(n=>n.id===currentNode))currentNode=c.nodes[0]?.id;let n=c.nodes.find(n=>n.id===currentNode);const entries=portList();let connected=Object.fromEntries(c.links.flatMap(l=>[[l.a+':'+l.a_port,l],[l.b+':'+l.b_port,l]]));return frame('Porte fisiche e VLAN 802.1Q','Per ogni porta imposta access o trunk, VLAN untagged (PVID), VLAN tagged, mezzo fisico, velocità e stato.')+
`<div class="hint">Crea o seleziona una porta (es. <b>52</b>, <b>ether5</b>, <b>sfp1</b>). Una modifica PVID o tagged può interrompere DHCP e comunicazioni simulate.</div><div class="panel"><div class="toolbar"><label class="small">Dispositivo</label><select id="port-node">${options(nodeOpts,currentNode)}</select><button class="primary push" id="port-add">+ Porta</button><button id="port-gen24" class="mini">24 RJ45 + 2 SFP</button><button id="port-gen48" class="mini">48 RJ45 + 4 SFP+</button><button id="port-custom" class="primary">Genera porte personalizzate</button></div><div id="custom-generator-panel" style="display:none">${portBuilderMarkup('custom',false)}<div class="toolbar"><button id="custom-apply" class="primary">Conferma e genera</button><button id="custom-cancel">Annulla</button></div></div><p class="subtext">${entries.length} porte definite su <b>${esc(n?.name)}</b>. Modalità: Access = frame non tagged; Trunk = PVID native untagged e VLAN della lista tagged.</p><div class="port-row head"><span>Porta</span><span>Modo</span><span>PVID</span><span>Tagged</span><span>Mezzo</span><span>Velocità</span><span>Stato</span><span>DHCP trust</span></div><div id="port-rows">${entries.map(([pn,p])=>`<div class="port-row" data-port="${esc(pn)}"><div><b>${esc(pn)}</b><div class="subtext" title="${esc(connected[currentNode+':'+pn]?.id||'')}" style="font-size:10px">${esc(connected[currentNode+':'+pn]?.id||'Libera')}</div><button class="mini danger" type="button" data-remove-port="${esc(pn)}">×</button></div><select data-field="mode">${options([['access','Access'],['trunk','Trunk']],p.mode)}</select><select data-field="pvid">${options(c.vlans.map(v=>[v.id,`${v.id}`]),p.pvid)}</select><input data-field="tagged" value="${esc((p.tagged||[]).join(','))}" placeholder="10,20,70"><select data-field="medium">${options([['copper','RJ45'],['fiber','SFP / fibra'],['wifi','Radio Wi-Fi']],p.medium)}</select><select data-field="speed">${options(['10M','100M','300M','1G','2.5G','10G'].map(x=>[x,x]),p.speed)}</select><label class="checkrow"><input type="checkbox" data-field="enabled" ${p.enabled?'checked':''}></label><label class="checkrow"><input type="checkbox" data-field="dhcp_trusted" ${p.dhcp_trusted?'checked':''} title="DHCP snooping trusted"></label></div>`).join('')}</div><div class="toolbar" style="margin-top:14px"><button class="primary" id="port-save">Salva tutte le porte</button><button id="port-align">Allinea porte access dei client alla VLAN del nodo</button></div></div><div class="panel"><h2>Impatto della modifica</h2><p class="subtext">Un link passa una VLAN soltanto se entrambe le porte trasportano la stessa VLAN con lo stesso tagging. Le anomalie sono individuate dal test con tracciato e dall'Audit.</p><button onclick="navigate('tests')">Testa i percorsi</button><button onclick="navigate('health')">Check-up completo</button></div>`}
function portEvents(){if(!c.nodes.some(n=>n.id===currentNode))currentNode=c.nodes[0]?.id;document.querySelectorAll('[data-remove-port]').forEach(btn=>btn.onclick=()=>{const n=c.nodes.find(x=>x.id===currentNode),pn=btn.dataset.removePort;if(c.links.some(l=>(l.a===n.id&&l.a_port===pn)||(l.b===n.id&&l.b_port===pn)))return alert('Porta collegata: rimuovi o sposta prima il link nella sezione Collegamenti.');if(!confirm('Eliminare porta '+pn+'?'))return;delete n.ports[pn];persist()});$('port-node').onchange=e=>{currentNode=e.target.value;render()};$('port-custom').onclick=()=>{const n=c.nodes.find(x=>x.id===currentNode);if(!n||!['switch','router'].includes(n.kind))return toast('Seleziona uno switch o router');$('custom-generator-panel').style.display=$('custom-generator-panel').style.display==='none'?'block':'none';};
$('custom-cancel').onclick=()=>{$('custom-generator-panel').style.display='none'};
$('custom-apply').onclick=()=>{const n=c.nodes.find(x=>x.id===currentNode);if(!n)return;
 try{const result=buildSwitchPorts(n,$('custom-rj').value,$('custom-sfp').value,$('custom-sfpplus').value,$('custom-style').value);
 if(result.conflicts.length){alert('Nessuna modifica applicata. Collisione mezzi sulle porte: '+result.conflicts.slice(0,12).join(', ')+'. Usa la numerazione descrittiva o controlla le porte esistenti.');return}
 if(!result.created.length){toast('Nessuna nuova porta da aggiungere');return}
 if(!confirm(`Creare ${result.created.length} nuove porte su ${n.name}? Le porte esistenti rimarranno invariate.`))return;
 n.ports=result.ports;persist();toast('Aggiunte '+result.created.length+' porte');
 }catch(e){alert(e.message)}
};$('port-add').onclick=()=>{const pn=prompt('Nome porta (es. 52, ether5, sfp1):');if(!pn)return;const n=c.nodes.find(n=>n.id===currentNode);if(n.ports[pn])return alert('La porta esiste già');n.ports[pn]={mode:'access',pvid:Number(n.vlan)||1,tagged:[],medium:'copper',speed:'1G',enabled:true,dhcp_trusted:false};persist()};for(const [button,total,sfp,sfpSpeed] of [['port-gen24',24,2,'1G'],['port-gen48',48,4,'10G']])$(button).onclick=()=>{const n=c.nodes.find(x=>x.id===currentNode);if(!['switch','router'].includes(n.kind))return toast('Il preset porte è disponibile per switch e router');if(!confirm(`Aggiungere fino a ${total} porte RJ45 e ${sfp} porte SFP? Le porte esistenti resteranno invariate.`))return;for(let i=1;i<=total+sfp;i++){const pn=String(i);if(n.ports[pn])continue;n.ports[pn]={mode:'access',pvid:Number(n.vlan)||1,tagged:[],medium:i<=total?'copper':'fiber',speed:i<=total?'1G':sfpSpeed,enabled:true,dhcp_trusted:false}}persist()};$('port-save').onclick=()=>{const n=c.nodes.find(n=>n.id===currentNode);for(const row of document.querySelectorAll('[data-port]')){let p=n.ports[row.dataset.port];for(const input of row.querySelectorAll('[data-field]')){const f=input.dataset.field;p[f]=['enabled','dhcp_trusted'].includes(f)?input.checked:f==='pvid'?Number(input.value):f==='tagged'?input.value.split(',').map(v=>Number(v.trim())).filter(v=>Number.isInteger(v)&&v>0):input.value}if(p.mode==='access')p.tagged=[]}persist();toast('Porte salvate. Verifica i test.');};$('port-align').onclick=()=>{const n=c.nodes.find(n=>n.id===currentNode);if(!['client','server','wifi_client'].includes(n.kind))return toast('Funzione riservata a client, server e client Wi-Fi');Object.values(n.ports).forEach(p=>{if(p.mode==='access'){p.pvid=Number(n.vlan);p.tagged=[]}});persist()};}

function health(){return frame('Check-up della rete','Verifica DHCP, percorso verso il gateway, accesso Internet e anomalie statiche del progetto, senza collegarti ai dispositivi fisici.')+
`<div class="hint"><b>Attenzione:</b> Internet bloccato da una policy può essere una scelta corretta. DHCP e percorso verso il gateway sono controllati indipendentemente.</div><div class="panel"><div class="toolbar"><button class="primary" onclick="runHealthReport()">▶ Ripeti il check-up</button><button onclick="navigate('vlancheck')">Controlla trunk</button><button onclick="navigate('rules')">Regole firewall</button><button onclick="navigate('tests')">Test singolo</button></div></div><div id="health-result" class="panel">Analisi in corso…</div>`}
async function runHealthReport(){const target=$('health-result');if(!target)return;
try{const r=await api('health',{});
const failed=x=>'<span class="error">✕ '+esc(x)+'</span>',pass=x=>'<span class="success">✓ '+esc(x)+'</span>';
const count=r.nodes.filter(n=>n.internet_ok).length;
target.innerHTML=`<div class="kpi-grid"><div class="kpi"><strong>${r.count_nodes}</strong><span>Nodi analizzati</span></div><div class="kpi"><strong>${r.count_dhcp_failed}</strong><span>Problemi DHCP</span></div><div class="kpi"><strong>${r.count_gateway_failed}</strong><span>Percorsi gateway KO</span></div><div class="kpi"><strong>${r.count_static_errors}</strong><span>Errori statici audit</span></div></div>
<h2>Diagnostica per dispositivo</h2><div class="tablewrap"><table><thead><tr><th>Nome / VLAN</th><th>DHCP</th><th>Gateway</th><th>Internet TCP 443</th></tr></thead><tbody>
${r.nodes.map(n=>`<tr><td><b>${esc(n.name)}</b><div class="subtext">VLAN ${esc(n.vlan)} · ${esc(n.ip)}</div></td>
<td>${n.dhcp?(n.dhcp.ok?pass('OK: '+n.dhcp.details?.lease_preview):failed(n.dhcp.code)):'IP statico'}</td>
<td title="${esc(n.gateway_reason)}">${n.gateway_ok?pass('Raggiungibile'):failed('Assente')}</td>
<td title="${esc(n.internet_reason)}">${n.internet_ok?pass('Consentito'):failed(n.internet_code)}</td></tr>`).join('')}</tbody></table></div>
<h2>Audit · ${r.issues.length} segnalazioni</h2><div class="scrollbox">${r.issues.map(x=>`<div style="padding:8px 2px;border-bottom:1px solid #35485b"><b class="${x.level==='error'?'error':x.level==='warning'?'warn':'muted'}">${esc(x.level.toUpperCase())}</b> <span class="code">${esc(x.code)}</span><div>${esc(x.message)}</div>${x.fix?`<div class="subtext">Possibile verifica: ${esc(x.fix)}</div>`:''}</div>`).join('')}</div>`;
}catch(e){target.textContent='Errore diagnostica: '+e.message;}}
function scenarios(){return frame('Scenari guidati','Carica un caso didattico già configurato, osserva il guasto e individua come correggerlo nel modello.')+
`<div class="hint">Ogni scenario sostituisce il progetto corrente, creando <b>automaticamente uno snapshot</b>. Dopo aver risolto il guasto puoi ripristinare il progetto iniziale dagli snapshot.</div><div id="demo-list" class="panel">Caricamento scenari…</div>`}
async function loadDemos(){const root=$('demo-list');if(!root)return;
try{const r=await api('demos');root.innerHTML=`<div class="grid">${r.demos.map(x=>`<div class="panel" style="margin:0"><h2>${esc(x.name)}</h2><p class="subtext">${esc(x.description)}</p><p class="subtext">Esito previsto: <span class="code">${esc(x.expected_code)}</span></p><button class="primary" onclick="loadDemo('${x.id}')">Carica e prova</button></div>`).join('')}</div>`;
}catch(e){root.textContent='Errore caricamento scenari: '+e.message;}}
async function loadDemo(id){if(!confirm('Caricare questo scenario? Il progetto corrente sarà salvato automaticamente in uno snapshot.'))return;
try{const r=await api('demo',{id});await fetchConfig();const x=r.scenario;
Object.assign(testState,{source:x.test_source,target:x.test_target,method:x.test_method,protocol:x.test_protocol,port:x.test_port,src_port:0,dst_ip:''});
output='';navigate('tests');runTest();toast('Scenario caricato: '+x.name);
}catch(e){alert('Scenario non caricato: '+e.message);}}
function vlancheck(){return frame('Ispezione VLAN / Trunk','Analizza ogni collegamento e individua il lato con PVID, native VLAN, tagging o mezzo errato.')+`<div class="panel"><div class="toolbar"><label>VLAN da analizzare</label><select id="report-vlan">${options(c.vlans.map(v=>[v.id,`VLAN ${v.id} · ${v.name}`]),20)}</select><button class="primary" onclick="runVlanReport()">▶ Analizza collegamenti</button></div><p class="subtext">I collegamenti non destinati alla VLAN selezionata possono risultare non ammessi: non sono necessariamente errori.</p></div><div id="vlan-results"></div>`}
async function runVlanReport(){try{const data=await api('vlan-report',{vlan:Number($('report-vlan').value)});if(data.error)throw Error(data.error);$('vlan-results').innerHTML=`<div class="panel"><h2>VLAN ${esc(data.vlan)} · ${esc(data.cidr)}</h2><div class="tablewrap"><table><thead><tr><th>Link</th><th>Da / porta</th><th>Tag lato A</th><th>A / porta</th><th>Tag lato B</th><th>Stato</th><th>Motivo</th></tr></thead><tbody>${data.links.map(l=>`<tr><td>${esc(l.id)}<div class="subtext">${esc(l.medium)} · ${esc(l.speed)}</div></td><td>${esc(nodename(l.a))}:${esc(l.a_port)}</td><td>${esc(l.a_mode||'—')}</td><td>${esc(nodename(l.b))}:${esc(l.b_port)}</td><td>${esc(l.b_mode||'—')}</td><td class="${l.ok?'success':'warn'}">${l.ok?'OK':'NON PASSA'}</td><td>${esc(l.reason)}</td></tr>`).join('')}</tbody></table></div></div>`}catch(e){toast(e.message)}}
function dhcpcheck(){return frame('DHCP · Panoramica client','Verifica tutti i client configurati DHCP e isola problemi di pool, relay, trunk, SSID o DHCP snooping.')+`<div class="panel"><div class="toolbar"><button class="primary" onclick="runDhcpReport()">▶ Verifica tutti i client</button><button onclick="navigate('pools')">Configura pool e relay</button><button onclick="navigate('ports')">Configura porte e snooping</button></div><p class="subtext">Le risposte dei server DHCP sono simulate; non vengono richiesti o occupati lease reali.</p></div><div id="dhcp-results"></div>`}
async function runDhcpReport(){try{const r=await api('dhcp-report',{});$('dhcp-results').innerHTML=`<div class="panel"><h2>Stato DHCP · ${r.results.filter(x=>x.ok).length}/${r.results.length} raggiungibili</h2><div class="tablewrap"><table><thead><tr><th>Dispositivo</th><th>VLAN</th><th>Esito</th><th>Diagnosi</th><th>Intervento</th></tr></thead><tbody>${r.results.map(x=>`<tr><td>${esc(x.name)}</td><td>${esc(x.vlan)}</td><td class="${x.ok?'success':'error'}">${x.ok?'OK':esc(x.code)}</td><td>${esc(x.reason)}</td><td>${esc((x.fix||[]).join(' · '))}</td></tr>`).join('')}</tbody></table></div></div>`}catch(e){toast(e.message)}}

function selectNodeOpts(selected=''){return options(c.nodes.map(n=>[n.id,`${n.name} (${n.id})`]),selected)}
function tests(){return frame('Diagnostica guidata','Simula DHCP e traffico tra dispositivi. Vedi quale porta, trunk, pool o regola causa un blocco.')+`<div class="cols"><div><div class="panel"><div class="grid"><div class="field"><label>Origine</label><select id="test-source">${selectNodeOpts(testState.source)}</select></div><div class="field"><label>Destinazione</label><select id="test-target">${options([['internet','Internet'],...c.nodes.map(n=>[n.id,n.name])],testState.target)}</select></div><div class="field"><label>Tipo test</label><select id="test-method">${options([['traffic','Connettività e firewall'],['dhcp','DHCP Discover / Offer']],testState.method)}</select></div><div class="field"><label>Protocollo</label><select id="test-protocol">${options([['tcp','TCP'],['udp','UDP'],['icmp','ICMP']],testState.protocol)}</select></div><div class="field"><label>Porta destinazione</label><input id="test-port" type="number" min="0" max="65535" value="${esc(testState.port)}"></div><div class="field"><label>Porta sorgente</label><input id="test-src-port" type="number" min="0" max="65535" value="${esc(testState.src_port)}"></div><div class="field"><label>IP destinazione Internet (facoltativo)</label><input id="test-dst-ip" placeholder="1.1.1.1" value="${esc(testState.dst_ip)}"></div></div><div class="toolbar" style="margin-top:15px"><button class="primary" onclick="runTest()">▶ Simula</button><button onclick="runAudit()">Audit completo</button></div></div><div id="results">${output||'<div class="panel"><p class="muted">Seleziona la sorgente, poi esegui il test. Il risultato riporterà il primo ostacolo noto e come intervenire nel modello.</p></div>'}</div></div><div><div class="panel"><h2>Che cosa controlliamo</h2><div class="subtext">1. Dispositivo e indirizzo / DHCP<br>2. Porte, PVID e tagging VLAN<br>3. Percorso L2 e gateway<br>4. Regole firewall first-match<br>5. WAN e NAT (se Internet)</div></div></div></div>`}
function restoreTestState(){function sync(){testState.source=$('test-source').value;testState.target=$('test-target').value;testState.method=$('test-method').value;testState.protocol=$('test-protocol').value;testState.port=Number($('test-port').value);testState.src_port=Number($('test-src-port').value);testState.dst_ip=$('test-dst-ip').value;const off=testState.method==='dhcp';['test-target','test-protocol','test-port','test-src-port','test-dst-ip'].forEach(id=>$(id).disabled=off)}for(const id of ['test-source','test-target','test-method','test-protocol','test-port','test-src-port','test-dst-ip'])$(id).addEventListener('change',sync);sync()}
function resultHtml(r){return `<div class="panel outcome ${r.ok?'pass':'fail'}"><h2 class="${r.ok?'success':'error'}">${r.ok?'✓ SUPERATO':'✕ BLOCCATO'} · ${esc(r.code)}</h2><p>${esc(r.reason)}</p><div class="subtext">Tracciato diagnostico</div><pre>${esc((r.trace||[]).join('\n')||'Nessuna traccia disponibile')}</pre>${r.fix?.length?`<h2>Possibili interventi</h2><ol class="fix">${r.fix.map(x=>`<li>${esc(x)}</li>`).join('')}</ol>`:''}${r.details?.lease_preview?`<p class="subtext">IP assegnabile ipotetico: <b>${esc(r.details.lease_preview)}</b> (nessun lease reale)</p>`:''}</div>`}
async function runTest(){try{const r=await api('test',testState);output=resultHtml(r);$('results').innerHTML=output;}catch(e){toast(e.message)}}
async function runAudit(){try{const r=await api('audit',{});let counts={error:0,warning:0,info:0};for(const x of r.results)counts[x.level]=(counts[x.level]||0)+1;output=`<div class="panel"><h2>Audit rete · ${counts.error||0} errori, ${counts.warning||0} avvisi</h2><p class="subtext">Le anomalie statiche sono indipendenti dal test DHCP/traffico.</p><div class="scrollbox">${r.results.map(x=>`<div style="border-bottom:1px solid #30495c;padding:9px 0"><div class="${x.level==='error'?'error':x.level==='warning'?'warn':'success'}"><b>${esc(x.code)}</b> · ${esc(x.message)}</div>${x.fix?`<div class="subtext">Suggerimento: ${esc(x.fix)}</div>`:''}</div>`).join('')}</div></div>`;$('results').innerHTML=output}catch(e){toast(e.message)}}
function quickTest(src,dst,proto,port){Object.assign(testState,{source:src,target:dst,protocol:proto,port,method:'traffic'});render();runTest()}
function quickDhcp(src){Object.assign(testState,{source:src,method:'dhcp'});render();runTest()}
function matrix(){return frame('Matrice di raggiungibilità','Valutazione sintetica dei collegamenti TCP 443 fra i dispositivi e verso Internet.')+`<div class="panel"><div class="toolbar"><label>Sorgente</label><select id="matrix-src">${options([['','Tutte le sorgenti'],...c.nodes.filter(n=>['client','server','wifi_client'].includes(n.kind)).map(n=>[n.id,n.name])],'')}</select><button class="primary" onclick="runMatrix()">▶ Genera matrice</button></div><p class="subtext">Il test TCP 443 valuta le regole del laboratorio. Per porte specifiche utilizza Diagnostica guidata.</p></div><div id="results">${output}</div>`}
async function runMatrix(){try{const r=await api('matrix',{source:$('matrix-src').value});output=`<div class="panel"><div class="tablewrap"><table><thead><tr><th>Sorgente</th><th>Destinazione</th><th>Risultato</th><th>Causa / Dettaglio</th></tr></thead><tbody>${r.results.map(x=>`<tr><td>${esc(nodename(x.source))}</td><td>${esc(x.target==='internet'?'Internet':nodename(x.target))}</td><td class="${x.ok?'success':'error'}">${x.ok?'AMMESSO':'BLOCCATO'}</td><td>${esc(x.code)} · ${esc(x.reason)}</td></tr>`).join('')}</tbody></table></div></div>`;$('results').innerHTML=output}catch(e){toast(e.message)}}
function snapshots(){return frame('Snapshot e ripristino','Salva una copia prima di effettuare esperimenti con firewall, porte e VLAN.')+`<div class="panel"><div class="toolbar"><button class="primary" onclick="makeSnapshot()">Crea snapshot ora</button><button onclick="loadSnapshots()">Aggiorna elenco</button><button class="danger push" onclick="resetProject()">Ripristina demo iniziale</button><button class="danger" onclick="blankProject()">Nuovo progetto vuoto</button></div><div id="snapshot-items" class="subtext">Lettura snapshot...</div></div><div class="panel"><h2>Dati e sicurezza</h2><p class="subtext">Le configurazioni e gli snapshot sono separati per progetto nel database SQLite del backend (ultimi 30 snapshot per progetto). Importa/esporta JSON tramite i pulsanti in alto.</p></div>`}
async function loadSnapshots(){if(!$('snapshot-items'))return;try{const r=await api('snapshots');$('snapshot-items').innerHTML=r.snapshots.length?r.snapshots.map((name,i)=>`<div class="toolbar" style="border-bottom:1px solid #34495d;padding:6px"><span class="code">${esc(name)}</span><button class="push mini" onclick="restoreSnapshot(${i})">Ripristina</button></div>`).join(''):'Non ci sono snapshot.';window.snapshotNames=r.snapshots;}catch(e){toast(e.message)}}
async function makeSnapshot(){try{const r=await api('snapshot',{});toast('Snapshot creato: '+r.filename);loadSnapshots()}catch(e){toast(e.message)}}
async function restoreSnapshot(i){const filename=window.snapshotNames?.[i];if(!filename||!confirm('Ripristinare '+filename+'? Il programma salva automaticamente un backup della versione attuale.'))return;try{await api('restore',{filename});await fetchConfig();navigate('topology');toast('Snapshot ripristinato')}catch(e){toast(e.message)}}
async function blankProject(){if(!confirm('Creare un progetto vuoto? Il progetto attuale verrà salvato negli snapshot e potrà essere ripristinato.'))return;try{await api('blank',{});await fetchConfig();editing=null;output='';navigate('topology');toast('Nuovo progetto vuoto creato')}catch(e){toast(e.message)}}
async function resetProject(){if(!confirm('Riportare il laboratorio all’esempio iniziale? Uno snapshot verrà creato automaticamente.'))return;try{await api('reset',{});await fetchConfig();navigate('topology');toast('Demo ripristinata')}catch(e){toast(e.message)}}
function exportFile(){if(!c)return;const clean={...c};delete clean._revision;const data=new Blob([JSON.stringify(clean,null,2)],{type:'application/json'});const url=URL.createObjectURL(data);const a=document.createElement('a');a.href=url;a.download='network_lab_'+new Date().toISOString().slice(0,10)+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),2000)}
async function importFile(ev){const f=ev.target.files?.[0];if(!f)return;try{if(isViewer())throw Error('Il progetto è in sola lettura.');const {data,generated}=prepareNetworkImport(JSON.parse(await f.text()));if(!confirm(`Importare ${f.name}?\n${generated} ID dispositivo generati dal nome.\nLa configurazione corrente verrà sostituita, dopo uno snapshot automatico.`))return;await api('snapshot',{});data._revision=c._revision;await api('save',data);await fetchConfig();builderResult=null;packetData=null;tcpResult=null;navigate('topology');toast('Configurazione importata · '+generated+' ID generati dal nome')}catch(e){alert('Import fallito: '+e.message)}finally{ev.target.value=''}}
async function start(){try{await nlLoadSession();await fetchConfig();$('status').textContent=window.NL_SESSION?.project?.permission==='viewer'?'◉ Sola lettura':'✓ Progetto caricato';render();}catch(e){$('status').textContent='Errore caricamento: '+e.message}}
$('nav').addEventListener('click',e=>{const b=e.target.closest('[data-view]');if(b)navigate(b.dataset.view)});
$('export-btn').onclick=exportFile;$('import-btn').onclick=()=>$('import').click();$('import').onchange=importFile;$('snapshot-btn').onclick=makeSnapshot;
// v0.11: guided virtual security policies; reuse the existing authenticated API.
let policyReport=null,policyRevision=null,policyEdit=-1;
function isViewer(){return window.NL_SESSION?.project?.permission==='viewer'}
async function refreshIsolation(){
 const rev=c._revision;policyReport=null;policyRevision=null;const indicator=$('policy-status');
 if(!c.isolation?.some(r=>r.enabled!==false)){if(indicator)indicator.hidden=true;return;}
 if(indicator){indicator.hidden=false;indicator.textContent='Controlli isolamento…';}
 try{const report=await api('isolation',{});if(c._revision!==rev)return;policyReport=report;policyRevision=rev;
 const bad=report.reports.filter(x=>x.status==='fail').length,unknown=report.reports.filter(x=>x.status==='inconclusive').length;
 if(indicator){indicator.textContent=bad?`Isolamento: ${bad} violazioni`:unknown?`Isolamento: ${unknown} da verificare`:'Isolamento: OK';indicator.dataset.result=bad?'fail':unknown?'inconclusive':'pass';}
 if(tab==='isolation'&&$('isolation-results'))$('isolation-results').innerHTML=isolationResults();
 }catch(e){if(indicator){indicator.hidden=false;indicator.textContent='Controlli non eseguiti';indicator.dataset.result='inconclusive';}if(tab==='isolation'&&$('isolation-results'))$('isolation-results').textContent=e.message;}
}
async function savePolicy(kind,rows){
 try{await api('save',{...c,[kind]:rows});policyEdit=-1;await fetchConfig();render();toast('Configurazione salvata')}catch(e){toast(e.message)}
}
function policyRemove(kind,index){if(isViewer()||!confirm('Eliminare questa regola virtuale?'))return;savePolicy(kind,c[kind].filter((_,i)=>i!==index))}
function policySelect(kind,index){policyEdit=index;render();$('policy-form')?.scrollIntoView({block:'nearest',behavior:'smooth'});}
function policyActions(kind,i){return isViewer()?'Sola lettura':`<button class="mini" onclick="policySelect('${kind}',${i})">Modifica</button> <button class="mini" onclick="policyRemove('${kind}',${i})">Elimina</button>`}
function forwardsPage(){
 const rows=c.forwards||[],r=rows[policyEdit]||{name:'',external_port:8443,internal_port:443,target:'',enabled:true};
 const hosts=c.nodes.filter(n=>['server','client','wifi_client'].includes(n.kind)).map(n=>[n.id,`${n.name} · ${n.ip||'IP assente'} · VLAN ${n.vlan}`]);
 const available=hosts.length>0;
 return frame('Port forwarding · DNAT','Pubblica un servizio TCP virtuale dalla WAN verso un endpoint interno. Il firewall rimane indipendente.')+
 `<div class="hint"><b>Solo simulazione.</b> Nessuna porta viene aperta sul server reale. Il modello usa l’ISP attivo, il suo IPv4 WAN, un server con IP statico e una regola FORWARD che consenta il traffico verso la porta interna dopo DNAT.</div>
 <div class="panel"><h2>1 · Regole di traduzione</h2><div class="tablewrap"><table><thead><tr><th>Nome</th><th>Porta WAN</th><th>Destinazione</th><th>Porta interna</th><th>Stato</th><th>Azioni</th></tr></thead><tbody>${rows.map((x,i)=>`<tr><td>${esc(x.name)}</td><td>TCP ${x.external_port}</td><td>${esc(nodename(x.target))}</td><td>${x.internal_port}</td><td>${x.enabled!==false?'Attiva':'Disattivata'}</td><td>${policyActions('forwards',i)}</td></tr>`).join('')||'<tr><td colspan="6">Nessuna pubblicazione virtuale configurata.</td></tr>'}</tbody></table></div></div>
 ${isViewer()?'':`<div class="panel"><h2>${policyEdit>=0?'Modifica regola':'Aggiungi una regola'}</h2><form id="policy-form" onsubmit="event.preventDefault();saveForward()"><div class="grid"><div class="field"><label for="pf-name">Nome</label><input id="pf-name" required maxlength="100" placeholder="HTTPS applicazione" value="${esc(r.name)}"></div><div class="field"><label for="pf-ext">Porta TCP esterna</label><input id="pf-ext" required type="number" min="1" max="65535" value="${r.external_port}"></div><div class="field"><label for="pf-target">Server interno</label><select id="pf-target" required><option value="">Seleziona…</option>${options(hosts,r.target)}</select></div><div class="field"><label for="pf-int">Porta TCP interna</label><input id="pf-int" required type="number" min="1" max="65535" value="${r.internal_port}"></div></div><label class="checkrow"><input id="pf-enabled" type="checkbox" ${r.enabled!==false?'checked':''}> Regola attiva</label><div class="toolbar"><button type="submit" class="primary" ${available?'':'disabled'}>Salva regola</button><button type="button" onclick="policyEdit=-1;render()">Annulla</button></div></form></div>`}
 <div class="panel"><h2>2 · Verifica la pubblicazione</h2><p class="subtext">Esegui la prova dall'indirizzo dimostrativo 198.51.100.10 verso la porta WAN. Configura il servizio TCP sul dispositivo e, se necessario, una regola FORWARD con sorgente internet.</p><form onsubmit="event.preventDefault();runInbound()"><div class="toolbar"><label for="pf-test">Porta WAN TCP</label><input id="pf-test" type="number" required min="1" max="65535" value="${r.external_port}"><button class="primary" type="submit" id="pf-run">Simula ingresso</button>${isViewer()?'':'<button type="button" onclick="captureInbound()">Salva cattura PCAP</button>'}<button type="button" onclick="navigate('rules')">Apri firewall</button></div></form></div><div id="pf-report" aria-live="polite"></div>`;
}
function saveForward(){const rows=[...(c.forwards||[])],r={id:rows[policyEdit]?.id||uid('dnat'),name:$('pf-name').value.trim(),external_port:Number($('pf-ext').value),internal_port:Number($('pf-int').value),target:$('pf-target').value,enabled:$('pf-enabled').checked};if(policyEdit<0)rows.push(r);else rows[policyEdit]=r;savePolicy('forwards',rows)}
async function runInbound(){const btn=$('pf-run'),form=btn.closest('form');if(!form.reportValidity())return;btn.disabled=true;try{const r=await api('inbound',{port:Number($('pf-test').value)});if($('pf-report'))$('pf-report').innerHTML=tcpReport(r)}catch(e){toast(e.message)}finally{btn.disabled=false}}
async function captureInbound(){if(!$('pf-test').reportValidity())return;try{const port=Number($('pf-test').value),r=await api('capture/create',{source:'wan',target:'internet',method:'dnat',protocol:'tcp',port,label:`DNAT TCP ${port}`});navigate('capture');toast('Cattura DNAT salvata: '+r.count+' frame');}catch(e){toast(e.message)}}
function isolationPage(){
 const rows=c.isolation||[],r=rows[policyEdit]||{name:'',src_vlan:c.vlans[0]?.id||1,dst_vlan:c.vlans[1]?.id||1,protocol:'tcp',port:443,expect:'blocked',enabled:true};
 const vlans=c.vlans.map(v=>[v.id,`VLAN ${v.id} · ${v.name}`]);
 return frame('Test di isolamento','Definisci le comunicazioni che devono essere consentite o bloccate. I test vengono rieseguiti automaticamente dopo il caricamento o il salvataggio della configurazione.')+
 `<div class="hint"><b>Controllo mirato, non certificazione.</b> Ogni regola verifica il percorso e il firewall per tutti gli endpoint accesi delle due VLAN, sul protocollo e sulla porta indicati (porta sorgente TCP/UDP 49152). Un errore di rete non dimostra che il firewall protegga la VLAN. Limite: 64 coppie per esecuzione.</div>
 <div class="panel"><h2>1 · Requisiti del progetto</h2><div class="tablewrap"><table><thead><tr><th>Nome</th><th>VLAN sorgente → destinazione</th><th>Traffico</th><th>Atteso</th><th>Stato</th><th>Azioni</th></tr></thead><tbody>${rows.map((x,i)=>`<tr><td>${esc(x.name)}</td><td>${x.src_vlan} → ${x.dst_vlan}</td><td>${esc(x.protocol.toUpperCase())} ${x.protocol==='icmp'?'':x.port}</td><td>${x.expect==='blocked'?'Bloccato':'Consentito'}</td><td>${x.enabled!==false?'Attivo':'Disattivo'}</td><td>${policyActions('isolation',i)}</td></tr>`).join('')||'<tr><td colspan="6">Nessun requisito di isolamento definito.</td></tr>'}</tbody></table></div></div>
 ${isViewer()?'':`<div class="panel"><h2>${policyEdit>=0?'Modifica requisito':'Nuovo requisito'}</h2><form id="policy-form" onsubmit="event.preventDefault();saveIsolation()"><div class="grid"><div class="field"><label for="iso-name">Nome</label><input id="iso-name" required maxlength="100" placeholder="Guest non accede ai server" value="${esc(r.name)}"></div><div class="field"><label for="iso-src">VLAN sorgente</label><select id="iso-src" required>${options(vlans,r.src_vlan)}</select></div><div class="field"><label for="iso-dst">VLAN destinazione</label><select id="iso-dst" required>${options(vlans,r.dst_vlan)}</select></div><div class="field"><label for="iso-proto">Protocollo</label><select id="iso-proto" onchange="$('iso-port').disabled=this.value==='icmp'">${options([['tcp','TCP'],['udp','UDP'],['icmp','ICMP']],r.protocol)}</select></div><div class="field"><label for="iso-port">Porta destinazione</label><input id="iso-port" type="number" min="1" max="65535" required value="${r.port||443}" ${r.protocol==='icmp'?'disabled':''}></div><div class="field"><label for="iso-expect">Comportamento atteso</label><select id="iso-expect">${options([['blocked','Bloccato dal firewall'],['allowed','Percorso consentito']],r.expect)}</select></div></div><label class="checkrow"><input id="iso-enabled" type="checkbox" ${r.enabled!==false?'checked':''}> Test attivo</label><div class="toolbar"><button class="primary" type="submit" ${vlans.length<2?'disabled':''}>Salva requisito</button><button type="button" onclick="policyEdit=-1;render()">Annulla</button></div></form></div>`}
 <div class="panel"><div class="toolbar"><h2>2 · Risultati</h2><button class="primary push" onclick="refreshIsolation()">Esegui tutti</button></div><div id="isolation-results" aria-live="polite">${isolationResults()}</div></div>`;
}
function saveIsolation(){const rows=[...(c.isolation||[])],proto=$('iso-proto').value,r={id:rows[policyEdit]?.id||uid('iso'),name:$('iso-name').value.trim(),src_vlan:Number($('iso-src').value),dst_vlan:Number($('iso-dst').value),protocol:proto,port:proto==='icmp'?0:Number($('iso-port').value),expect:$('iso-expect').value,enabled:$('iso-enabled').checked};if(r.src_vlan===r.dst_vlan){toast('Scegli due VLAN differenti');return}if(policyEdit<0)rows.push(r);else rows[policyEdit]=r;savePolicy('isolation',rows)}
function isolationResults(){if(!policyReport)return '<p class="subtext">Nessun risultato disponibile: esegui i controlli.</p>';if(!policyReport.reports.length)return '<p class="subtext">Nessun requisito attivo.</p>';const labels={pass:'SUPERATO',fail:'VIOLATO',inconclusive:'NON VERIFICABILE'};return `<p class="subtext">${policyReport.checked} coppie controllate · limite ${policyReport.limit}</p>${policyReport.reports.map(r=>`<details class="policy-result ${r.status}" ${r.status==='fail'?'open':''}><summary><b>${labels[r.status]}</b> · ${esc(r.name)} <span class="subtext">${esc(r.reason)}</span></summary>${r.checks.length?`<div class="tablewrap"><table><thead><tr><th>Origine</th><th>Destinazione</th><th>Esito</th><th>Motivazione</th></tr></thead><tbody>${r.checks.map(x=>`<tr><td>${esc(nodename(x.source))}</td><td>${esc(nodename(x.target))}</td><td>${labels[x.status]}</td><td>${esc(x.code)} · ${esc(x.reason)}</td></tr>`).join('')}</tbody></table></div>`:''}</details>`).join('')}`}

start();

// v0.4: explorable deterministic packet/frame walkthrough. No actual packets sent.
function packet(){
 const enabled=!!packetData;
 return frame('Packet Tracer · frame per frame','Simula ARP, forwarding L2/L3, firewall e sequenza DHCP DORA. Mostra le porte e il primo errore: non genera traffico reale.')+
 `<div class="panel"><div class="grid">
 <div class="field"><label>Origine</label><select id="pkt-source">${selectNodeOpts(packetState.source)}</select></div>
 <div class="field"><label>Destinazione</label><select id="pkt-target">${options([['internet','Internet'],...c.nodes.map(n=>[n.id,n.name])],packetState.target)}</select></div>
 <div class="field"><label>Modalità</label><select id="pkt-method">${options([['traffic','Pacchetto TCP/UDP/ICMP'],['dhcp','DHCP DORA (4 messaggi)'],['dns','DNS UDP 53 · solo percorso']],packetState.method)}</select></div>
 <div class="field"><label>Protocollo</label><select id="pkt-protocol">${options([['tcp','TCP'],['udp','UDP'],['icmp','ICMP']],packetState.protocol)}</select></div>
 <div class="field"><label>Porta destinazione</label><input id="pkt-port" type="number" min="0" max="65535" value="${esc(packetState.port)}"></div>
 <div class="field"><label>Porta sorgente</label><input id="pkt-srcport" type="number" min="0" max="65535" value="${esc(packetState.src_port)}"></div></div>
 <div class="toolbar" style="margin-top:14px"><button class="primary" onclick="runPacketTrace()">▶ Traccia pacchetto</button></div>
 <p class="subtext">Il tracciamento è ricostruito dalla configurazione logica, non da una cattura Wireshark. I MAC sono inventati e le verifiche ARP/DNS non interrogano sistemi reali.</p></div>
 <div id="packet-results">${enabled?packetReportHtml():`<div class="panel"><p class="muted">Seleziona un test e premi «Traccia pacchetto» per navigare i passaggi.</p></div>`}</div>`;
}
function restorePacketInputs(){
 const sync=()=>{
  packetState.source=$('pkt-source').value;packetState.target=$('pkt-target').value;packetState.method=$('pkt-method').value;
  packetState.protocol=$('pkt-protocol').value;packetState.port=Number($('pkt-port').value);packetState.src_port=Number($('pkt-srcport').value);
  let d=packetState.method==='dhcp',dns=packetState.method==='dns';
  ['pkt-target','pkt-protocol','pkt-port','pkt-srcport'].forEach(x=>$(x).disabled=d|| (dns&&x!=='pkt-target'));
  packetState.method==='dns'&&($('pkt-port').value=53);
 };
 for(const id of ['pkt-source','pkt-target','pkt-method','pkt-protocol','pkt-port','pkt-srcport'])$(id).addEventListener('change',sync);
 sync();
}
function selectPacket(source,target,method){Object.assign(packetState,{source,target,method});packetData=null;render();runPacketTrace()}
async function runPacketTrace(){
 try{packetData=await api('trace',packetState);packetIndex=0;$('packet-results').innerHTML=packetReportHtml();}catch(e){toast(e.message)}
}
function changePacketStep(i){packetIndex=Math.max(0,Math.min(i,packetData.steps.length-1));$('packet-results').innerHTML=packetReportHtml();}
function packetReportHtml(){
 if(!packetData)return '';
 const r=packetData,steps=r.steps||[],n=steps.length;const e=steps[packetIndex]||{};
 const badgeClass=x=>x==='fail'?'error':x==='ok'?'success':'warn';
 const macTables=(r.mac_tables||[]).length?`<div class="panel"><h2>MAC table appresa nel test (artificiale)</h2><div class="tablewrap"><table><thead><tr><th>Switch</th><th>VLAN</th><th>MAC sintetico</th><th>Porta appresa</th></tr></thead><tbody>${r.mac_tables.flatMap(t=>t.entries.map(m=>`<tr><td>${esc(t.name)}</td><td>${esc(m.vlan)}</td><td class="code">${esc(m.mac)}</td><td>${esc(m.port)}</td></tr>`)).join('')}</tbody></table></div></div>`:'';
 return `<div class="panel outcome ${r.ok?'pass':'fail'}"><div class="toolbar"><b class="${r.ok?'success':'error'}">${r.ok?'PERCORSO POSSIBILE':'BLOCCATO'} · ${esc(r.code)}</b><span class="badge">${n} passaggi</span></div><p>${esc(r.reason)}</p>${r.fix?.length?`<p class="subtext"><b>Correzione proposta:</b> ${r.fix.map(esc).join(' · ')}</p>`:''}</div>
 <div class="cols tracer-cols"><div class="panel"><h2>Sequenza degli eventi</h2><div class="step-list">${steps.map((x,i)=>`<button onclick="changePacketStep(${i})" class="trace-step ${packetIndex===i?'selected':''} ${x.status}"><span class="trace-count">${i+1}</span><span><b>${esc(x.phase)}</b><small>${esc(x.title)}</small></span></button>`).join('')}</div></div>
 <div><div class="panel sticky-trace"><div class="toolbar"><button ${packetIndex===0?'disabled':''} onclick="changePacketStep(${packetIndex-1})">← Indietro</button><span class="subtext">Passo ${n?packetIndex+1:0} / ${n}</span><button ${packetIndex>=n-1?'disabled':''} onclick="changePacketStep(${packetIndex+1})">Avanti →</button></div>
 <h2 class="${badgeClass(e.status)}">${esc(e.phase||'Nessun evento')} · ${esc(e.title||'')}</h2><p>${esc(e.description||'')}</p>
 <div class="trace-details"><div>Dispositivo: <b>${esc(e.node?nodename(e.node):'—')}</b></div><div>Link: <b>${esc(e.link||'—')}</b></div><div>VLAN: <b>${esc(e.vlan??'—')}</b></div><div>Porte: <b>${esc(e.ports||'—')}</b></div></div>
 ${e.link?`<div class="trace-link"><span>${esc(e.meta?.from?nodename(e.meta.from):'')}</span><span class="trace-arrow">⟶</span><span>${esc(e.meta?.to?nodename(e.meta.to):nodename(e.node))}</span></div>`:''}
 </div><div class="hint">Il motore controlla la raggiungibilità logica. Non misura i tempi, la trasmissione dei pacchetti o la risposta del servizio remoto.</div></div></div>${macTables}`;
}
function stpview(){
 return frame('STP virtuale e loop L2','Calcolo didattico degli alberi per VLAN sui link switch-switch. Non è un emulatore BPDU, RSTP o convergenza.')+
 `<div class="panel"><div class="toolbar"><label for="stp-vlan">VLAN:</label><select id="stp-vlan" style="width:auto">${options(c.vlans.map(v=>[v.id,`VLAN ${v.id} · ${v.name}`]),selectedStpVlan)}</select><button class="primary" onclick="loadStpReport()">Analizza topologia</button></div><div id="stp-results"><p class="subtext">Analisi in corso...</p></div></div>`;
}
async function loadStpReport(){
 if(!$('stp-results'))return;
 try{
  selectedStpVlan=Number($('stp-vlan').value);const r=await api('stp',{vlan:selectedStpVlan});
  const table=r.components.map(c=>`<div class="panel"><h2>Root virtuale: ${esc(nodename(c.root))} · <span class="${c.mode==='unsafe'?'error':'success'}">${c.mode==='unsafe'?'NON PROTETTO':'MODELLO ATTIVO'}</span></h2>
 <div class="grid"><div><div class="subtext">Switch del dominio</div><p>${c.switches.map(nodename).map(esc).join(', ')}</p></div><div><div class="subtext">Link forwarding</div><p>${esc(c.forwarding.join(', ')||'—')}</p></div><div><div class="subtext">Link in DISCARDING</div><p class="warn">${esc(c.blocked.join(', ')||'—')}</p></div></div></div>`).join('');
  $('stp-results').innerHTML=`<p class="subtext">VLAN ${esc(r.vlan)} · ${r.blocked_links.length} link bloccati nella simulazione. ${r.unsafe_cycles.length?'<span class="error">ATTENZIONE: presenza di ciclo non protetto.</span>':''}</p>${table||'<p>Non ci sono collegamenti switch-switch utilizzabili in questa VLAN.</p>'}<div class="hint">${esc(r.note)}</div>`;
 }catch(e){$('stp-results').textContent=e.message}
}

// v0.12: frontend-only guided builder. Uses existing save/snapshot APIs.
let builderDraft=null,builderStep=0,builderResult=null;
function builderPreset(key){
 const net=(name,id,octet,clients,servers=0)=>({name,id,cidr:`10.232.${octet}.0/24`,clients,servers});
 const templates={simple:[net('LAN',101,11,2)],office:[net('Gestione',101,11,0),net('Client',202,22,3)],segmented:[net('Gestione',101,11,0),net('Client',202,22,3),net('Wireless',303,33,1),net('Servizi',404,44,0,1)]};
 return {preset:key,networks:templates[key]||templates.office,switches:key==='segmented'?2:1,dhcp:true,wan:true,isolated:true,wifi:key==='segmented',wifiVlan:key==='segmented'?303:202};
}
function builderV4(value){
 const parts=String(value).split('.');
 if(parts.length!==4||parts.some(x=>!/^\d{1,3}$/.test(x)||Number(x)>255))return null;
 return parts.map(Number);
}
function validateBuilder(d){
 if(!d||!Array.isArray(d.networks)||d.networks.length<1||d.networks.length>6)throw Error('Prevedi da 1 a 6 reti.');
 if(!Number.isInteger(d.switches)||d.switches<1||d.switches>4)throw Error('Scegli da 1 a 4 switch.');
 const ids=new Set(),subnets=new Set();let endpoints=0;
 for(const [i,n] of d.networks.entries()){
  const label=`Rete ${i+1}`;
  if(!n.name.trim()||n.name.length>40)throw Error(`${label}: indica un nome da 1 a 40 caratteri.`);
  if(!Number.isInteger(n.id)||n.id<1||n.id>4094)throw Error(`${label}: VLAN da 1 a 4094.`);
  if(ids.has(n.id))throw Error(`VLAN ${n.id} ripetuta: ogni rete deve avere un ID diverso.`);ids.add(n.id);
  const [address,mask,...extra]=n.cidr.trim().split('/'),ip=builderV4(address);
  if(!ip||mask!=='24'||ip[3]!==0||extra.length)throw Error(`${label}: usa una subnet /24, ad esempio 10.234.56.0/24.`);
  if(!(ip[0]===10||(ip[0]===172&&ip[1]>=16&&ip[1]<=31)||(ip[0]===192&&ip[1]===168)))throw Error(`${label}: usa una subnet privata 10.x.x.0/24, 172.16–31.x.0/24 o 192.168.x.0/24.`);
  const canonical=ip.slice(0,3).join('.');
  if(subnets.has(canonical))throw Error(`${label}: subnet sovrapposta a un’altra rete.`);subnets.add(canonical);
  for(const k of ['clients','servers'])if(!Number.isInteger(n[k])||n[k]<0||n[k]>24)throw Error(`${label}: indica da 0 a 24 ${k==='clients'?'client':'server'}.`);
  endpoints+=n.clients+n.servers;
 }
 if(endpoints>48)throw Error('Il setup rapido supporta fino a 48 dispositivi finali. Puoi aggiungerne altri manualmente.');
 if(d.wifi&&!ids.has(d.wifiVlan))throw Error('Seleziona una VLAN esistente per il Wi-Fi.');
 return d;
}
function buildNetworkConfig(input){
 const d=validateBuilder(JSON.parse(JSON.stringify(input))),nets=d.networks;
 const prefix=n=>builderV4(n.cidr.split('/')[0]).slice(0,3).join('.');
 const management=nets[0],m=management.id,base=prefix(management);
 const out={version:4,wan:d.wan,nat:d.wan,nodes:[],links:[],vlans:[],pools:[],rules:[],ssids:[],forwards:[],isolation:[],notes:'Rete virtuale generata dal setup rapido. Nessuna comunicazione con apparati reali.'};
 const add=(id,name,kind,vlan,ip,extra={})=>{const n={id,name,kind,vlan,ip,enabled:true,ports:{},stp:true,dhcp_snooping:false,stp_priority:32768,...extra};out.nodes.push(n);return n};
 const port=(native,vlans,medium='copper',speed='1G')=>({mode:vlans.length>1?'trunk':'access',pvid:native,tagged:vlans.filter(v=>v!==native),medium,speed,enabled:true,dhcp_trusted:true});
 function link(a,b,ap,bp,vlans,native,medium='copper',speed='1G'){
  a.ports[ap]=port(native,vlans,medium,speed);b.ports[bp]=port(native,vlans,medium,speed);
  out.links.push({id:'link-'+(out.links.length+1),a:a.id,b:b.id,a_port:ap,b_port:bp,type:medium,speed,distance_m:0,vlans:[...vlans],enabled:true});
 }
 for(const n of nets){const p=prefix(n);out.vlans.push({id:n.id,name:n.name.trim(),cidr:p+'.0/24',gateway:p+'.1',gateway_enabled:true});if(d.dhcp)out.pools.push({id:'dhcp-'+n.id,vlan:n.id,start:p+'.100',end:p+'.199',used:0,server:'router',relay:n.id===m?'':'router',enabled:true});}
 const router=add('router','Router principale','router',m,base+'.1');
 const switches=Array.from({length:d.switches},(_,i)=>add('switch-'+(i+1),i===0?'Switch core':'Switch '+(i+1),'switch',m,base+'.'+(i+2)));
 const all=nets.map(n=>n.id);
 link(router,switches[0],'lan1','uplink',all,m);
 for(let i=1;i<switches.length;i++)link(switches[0],switches[i],'trunk'+i,'uplink',all,m,'fiber','10G');
 let endpointIndex=0;
 for(const n of nets){let host=100;for(const [kind,count] of [['client',n.clients],['server',n.servers]])for(let i=0;i<count;i++){
  const node=add(`${kind}-${n.id}-${i+1}`,`${kind==='server'?'Server':'PC'} ${n.name.trim()} ${i+1}`,kind,n.id,kind==='client'&&d.dhcp?'dhcp':prefix(n)+'.'+host,{...(kind==='server'?{services_tcp:[22,80,443]}:{})});
  if(kind==='server')node.ip=prefix(n)+'.'+(210+i);
  host++;const sw=switches[endpointIndex++%switches.length];link(sw,node,'ether'+(Object.keys(sw.ports).length+1),'eth0',[n.id],n.id);
 }}
 if(d.wifi){const net=nets.find(n=>n.id===d.wifiVlan),ssid='LAB-'+net.name.trim();
  const ap=add('ap','Access point','ap',m,base+'.10');
  const wireless=add('wifi-client','Client Wi-Fi','wifi_client',net.id,d.dhcp?'dhcp':prefix(net)+'.190',{ssid});
  link(switches[0],ap,'wifi-uplink','eth0',m===net.id?[m]:[m,net.id],m);
  link(ap,wireless,'radio1','wlan0',[net.id],net.id,'wifi','300M');
  out.ssids.push({id:'ssid-1',name:ssid,ap:ap.id,vlan:net.id,enabled:true});
 }
 if(d.wan){const isp=add('isp','Internet virtuale','isp',m,'',{wan_mode:'static',public_ip:'203.0.113.2',wan_gateway:'203.0.113.1',bandwidth_mbps:1000,priority:1,service_up:true});link(router,isp,'wan1','uplink',[m],m,'fiber');}
 const rule=(name,src,dst)=>({id:'rule-'+(out.rules.length+1),name,chain:'forward',src_vlan:src,dst_vlan:dst,src_ip:'*',dst_ip:'*',protocol:'any',src_port:'*',port:'*',conn_state:'any',action:'allow',enabled:true});
 for(const n of nets){if(d.wan)out.rules.push(rule(n.name+' verso Internet',n.id,'internet'));if(!d.isolated)for(const other of nets)if(other.id!==n.id)out.rules.push(rule(n.name+' verso '+other.name,n.id,other.id));}
 return out;
}
function builderRead(){
 if(builderStep!==1||!$('builder-form'))return;
 builderDraft.networks=[...document.querySelectorAll('[data-builder-network]')].map(row=>({name:row.querySelector('[name="name"]').value,id:Number(row.querySelector('[name="vlan"]').value),cidr:row.querySelector('[name="cidr"]').value,clients:Number(row.querySelector('[name="clients"]').value),servers:Number(row.querySelector('[name="servers"]').value)}));
 builderDraft.switches=Number($('builder-switches').value);
 for(const key of ['dhcp','wan','isolated','wifi'])builderDraft[key]=$('builder-'+key).checked;
 builderDraft.wifiVlan=Number($('builder-wifi-vlan').value);
}
function builderError(message){const box=$('builder-error');if(box){box.textContent=message;box.focus();box.scrollIntoView({block:'nearest',behavior:'smooth'});}}
function builderGo(step){builderRead();try{if(step>builderStep)validateBuilder(builderDraft);builderStep=step;render();$('builder-title')?.focus();window.scrollTo({top:0,behavior:'instant'});}catch(e){builderError(e.message)}}
function builderChoose(key){builderDraft=builderPreset(key);builderResult=null;}
function builderAdd(){builderRead();if(builderDraft.networks.length>=6)return;let id=10;while(builderDraft.networks.some(n=>n.id===id))id+=10;builderDraft.networks.push({name:'Nuova rete',id,cidr:`10.88.${id}.0/24`,clients:1,servers:0});render();document.querySelector('[data-builder-network]:last-child input')?.focus();}
function builderRemove(index){builderRead();if(builderDraft.networks.length<=1)return;builderDraft.networks.splice(index,1);if(!builderDraft.networks.some(n=>n.id===builderDraft.wifiVlan))builderDraft.wifiVlan=builderDraft.networks[0].id;render();}
function builderSyncWifi(){
 builderRead();const select=$('builder-wifi-vlan');if(!select)return;
 select.innerHTML=options(builderDraft.networks.map(n=>[n.id,`${n.name||'Rete'} · VLAN ${n.id}`]),builderDraft.wifiVlan);
 builderDraft.wifiVlan=Number(select.value);
 select.disabled=!builderDraft.wifi;
}
function builderPage(){
 builderDraft||=builderPreset('office');
 if(builderResult)return `<div class="builder-shell"><div class="builder-success"><div class="eyebrow">SETUP COMPLETATO</div><h2>La tua rete è pronta.</h2><p>${builderResult.nodes} dispositivi, ${builderResult.links} collegamenti e ${builderResult.vlans} VLAN. Puoi già esplorare la topologia o avviare il check-up.</p><p class="small">Il progetto precedente è conservato negli snapshot.</p><div class="hero-actions"><button class="primary" onclick="navigate('topology')">Apri la topologia</button><button onclick="navigate('health')">Esegui il check-up</button><button onclick="navigate('snapshots')">Vedi snapshot</button></div></div><button class="ghost" style="margin-top:18px" onclick="builderResult=null;builderStep=0;render()">Configura un’altra rete</button></div>`;
 const d=builderDraft;
 let body='';
 if(builderStep===0)body=`<div class="builder-intro"><h2 id="builder-title" tabindex="-1">Da che rete vuoi partire?</h2><p>Una base pronta da personalizzare. Potrai modificare tutto anche dopo.</p></div><div class="preset-grid" role="radiogroup" aria-label="Modello di rete">${[
 ['simple','01','Rete semplice','Un router, uno switch e una LAN. Ideale per provare i primi collegamenti.','1 rete · 2 client'],
 ['office','02','Piccolo ufficio','Gestione e postazioni separate, con indirizzi e porte già organizzati.','2 reti · 3 client'],
 ['segmented','03','Rete segmentata','Uffici, ospiti e server su reti distinte. Include un access point Wi-Fi.','4 reti · 2 switch · Wi-Fi']
 ].map(([key,num,title,desc,detail])=>`<label class="preset-card"><input type="radio" name="builder-preset" value="${key}" ${d.preset===key?'checked':''} onchange="builderChoose('${key}')"><span class="preset-number">${num}</span><b>${title}</b><p>${desc}</p><small>${detail}</small></label>`).join('')}</div><p class="builder-hint">Il builder prepara router, switch, porte access e trunk, DHCP e regole di uscita. I dettagli avanzati restano disponibili nelle sezioni del laboratorio.</p>`;
 if(builderStep===1)body=`<div class="builder-intro"><h2 id="builder-title" tabindex="-1">Dai forma alla tua rete.</h2><p>La prima rete gestisce router, switch e access point. Ogni subnet usa una maschera /24.</p></div><form id="builder-form" onsubmit="event.preventDefault();builderGo(2)"><div class="builder-networks">${d.networks.map((n,i)=>`<section class="builder-network" data-builder-network="${i}"><div class="network-row-head"><b>RETE ${String(i+1).padStart(2,'0')}${i===0?' · GESTIONE APPARATI':''}</b><button type="button" class="ghost mini" onclick="builderRemove(${i})" ${d.networks.length===1?'disabled':''} aria-label="Rimuovi rete ${i+1}">Rimuovi</button></div><div class="grid"><div class="field"><label for="bn-name-${i}">Nome rete</label><input id="bn-name-${i}" name="name" maxlength="40" required value="${esc(n.name)}" onchange="builderSyncWifi()"></div><div class="field"><label for="bn-vlan-${i}">VLAN ID</label><input id="bn-vlan-${i}" name="vlan" type="number" min="1" max="4094" required value="${n.id}" onchange="builderSyncWifi()"></div><div class="field"><label for="bn-cidr-${i}">Subnet /24</label><input id="bn-cidr-${i}" name="cidr" required value="${esc(n.cidr)}" placeholder="10.234.56.0/24" spellcheck="false"></div><div class="field"><label for="bn-clients-${i}">Client</label><input id="bn-clients-${i}" name="clients" type="number" min="0" max="24" required value="${n.clients}"></div><div class="field"><label for="bn-servers-${i}">Server</label><input id="bn-servers-${i}" name="servers" type="number" min="0" max="24" required value="${n.servers}"></div></div></section>`).join('')}</div><button class="ghost" type="button" style="margin-top:12px" onclick="builderAdd()" ${d.networks.length>=6?'disabled':''}>Aggiungi una rete</button>
 <div class="builder-options"><div class="field"><label for="builder-switches">Switch</label><select id="builder-switches">${options([1,2,3,4].map(n=>[n,n===1?'1 switch core':n+' switch collegati']),d.switches)}</select><small>Client e server distribuiti tra gli switch.</small></div><label class="checkrow"><input id="builder-dhcp" type="checkbox" ${d.dhcp?'checked':''}><span>DHCP automatico<small>Pool .100–.199 su ogni rete. Se disattivo, i client hanno IP statici.</small></span></label><label class="checkrow"><input id="builder-wan" type="checkbox" ${d.wan?'checked':''}><span>Internet virtuale e NAT<small>Aggiunge ISP, collegamento WAN e regole di uscita.</small></span></label><label class="checkrow"><input id="builder-isolated" type="checkbox" ${d.isolated?'checked':''}><span>Separa le reti VLAN<small>Blocca il traffico tra VLAN. I dispositivi nella stessa VLAN comunicano.</small></span></label><label class="checkrow"><input id="builder-wifi" type="checkbox" ${d.wifi?'checked':''} onchange="builderSyncWifi()"><span>Aggiungi Wi-Fi<small>Un access point e un client wireless in più.</small></span></label><div class="field"><label for="builder-wifi-vlan">Rete del Wi-Fi</label><select id="builder-wifi-vlan" ${d.wifi?'':'disabled'}>${options(d.networks.map(n=>[n.id,n.name+' · VLAN '+n.id]),d.wifiVlan)}</select></div></div><p class="builder-hint">Gateway .1 · gestione switch .2–.5 · access point .10 · server .210–.233. Tutti gli indirizzi sono di simulazione.</p></form>`;
 if(builderStep===2){const config=buildNetworkConfig(d);body=`<div class="builder-intro"><h2 id="builder-title" tabindex="-1">Un ultimo sguardo, poi si parte.</h2><p>Questo è ciò che verrà creato nel progetto «${esc(window.NL_SESSION?.project?.name||'attuale')}».</p></div><div class="builder-summary-strip"><span><b>${config.nodes.length}</b> dispositivi</span><span><b>${config.links.length}</b> collegamenti</span><span><b>${config.vlans.length}</b> VLAN</span><span><b>${config.rules.length}</b> regole firewall</span></div><div class="builder-recap"><div class="panel"><h2>Indirizzi e dispositivi</h2><div class="tablewrap"><table class="review-table"><thead><tr><th>Rete</th><th>VLAN</th><th>Subnet / Gateway</th><th>Client / Server</th></tr></thead><tbody>${config.vlans.map((v,i)=>`<tr><td>${esc(v.name)}</td><td>${v.id}</td><td class="code">${v.cidr}<br><small>${v.gateway}</small></td><td>${d.networks[i].clients} / ${d.networks[i].servers}</td></tr>`).join('')}</tbody></table></div></div><div class="panel"><h2>Configurazione automatica</h2><ul class="review-list"><li><b>Router e ${d.switches} switch</b><span>Trunk sulle dorsali; porte access sui dispositivi.</span></li><li><b>${d.dhcp?'DHCP attivo':'Indirizzi statici'}</b><span>${d.dhcp?'Un pool per ogni VLAN.':'Nessun pool DHCP; indirizzi assegnati ai client.'}</span></li><li><b>${d.wan?'Internet virtuale attivo':'Solo rete locale'}</b><span>${d.isolated?'Tra VLAN: bloccato.':'Tra VLAN: consentito in entrambe le direzioni.'}</span></li><li><b>${d.wifi?'Wi-Fi sulla VLAN '+d.wifiVlan:'Wi-Fi non incluso'}</b><span>${d.wifi?'Un AP e un client wireless, oltre ai dispositivi indicati.':'Potrai aggiungere un AP in seguito.'}</span></li></ul></div></div><div class="builder-confirm"><label class="checkrow"><input id="builder-ack" type="checkbox" onchange="$('builder-apply').disabled=!this.checked||isViewer()"><span>Sostituisci la configurazione del progetto attuale con questa rete.</span></label><p>Prima di applicare, verrà creato uno snapshot automatico. Configurazione, regole e note attuali saranno sostituite e potranno essere ripristinate dalla sezione Snapshot.</p></div>${isViewer()?'<p class="builder-error">Questo progetto è in sola lettura. Serve il permesso di modifica per applicare il setup.</p>':''}`;}
 return `<div class="builder-shell"><div class="builder-top">${frame('Setup rapido','La tua prima rete, senza configurare ogni porta a mano.')}<button class="ghost" onclick="navigate('home')">Esci dal setup</button></div><ol class="builder-steps">${['Scegli una base','Personalizza','Riepilogo'].map((x,i)=>`<li class="${i===builderStep?'current':''}" ${i===builderStep?'aria-current="step"':''}><span>0${i+1}</span>${x}</li>`).join('')}</ol>${body}<div id="builder-error" class="builder-error" role="alert" tabindex="-1"></div><div class="builder-footer">${builderStep?`<button onclick="builderGo(${builderStep-1})">Indietro</button>`:''}<p>${builderStep<2?'Nessuna modifica finché non confermi il riepilogo.':'Snapshot automatico prima di applicare.'}</p>${builderStep<2?`<button class="primary" onclick="builderGo(${builderStep+1})">${builderStep===0?'Personalizza la rete':'Vedi riepilogo'}</button>`:'<button id="builder-apply" class="primary" disabled onclick="builderApply()">Crea la rete</button>'}</div></div>`;
}
async function builderApply(){
 if(window.nlBuilderBusy||isViewer()||!$('builder-ack')?.checked)return;
 let config;try{config=buildNetworkConfig(builderDraft)}catch(e){return builderError(e.message)}
 const revision=c._revision,projectId=window.NL_SESSION?.project?.id;
 window.nlBuilderBusy=true;
 const disabled=[...document.querySelectorAll('button,input,select,textarea')].map(el=>[el,el.disabled]);disabled.forEach(([el])=>el.disabled=true);
 let saved=false;
 try{
  const session=await api('session');if(session.project?.id!==projectId)throw Error('Il progetto attivo è cambiato. Ricarica la pagina prima di applicare il setup.');
  const latest=await api('config');if(latest._revision!==revision)throw Error('Il progetto è stato modificato. Ricarica la pagina e controlla il nuovo progetto prima di applicare il setup.');
  $('builder-apply').textContent='Creazione snapshot…';await api('snapshot',{});
  $('builder-apply').textContent='Creazione rete…';config._revision=revision;const result=await api('save',config);saved=true;
  // Keep the successful save visible even if subsequent refresh fails.
  c={...config,_revision:result.revision};builderResult={nodes:config.nodes.length,links:config.links.length,vlans:config.vlans.length};
  packetData=null;tcpResult=null;output='';currentNode='switch-1';
  $('status').textContent='Rete creata';await fetchConfig();
 }catch(e){if(saved){toast('Rete salvata. Aggiornamento parziale: '+e.message)}else{builderError(e.message)}}
 finally{window.nlBuilderBusy=false;disabled.forEach(([el,value])=>el.disabled=value);if(saved){render();$('content')?.focus();window.scrollTo({top:0,behavior:'instant'})}else if($('builder-apply'))$('builder-apply').textContent='Crea la rete';}
}

// Import IDs: keep supplied IDs; derive missing IDs from the device name.
function prepareNetworkImport(raw){
 if(!raw||Array.isArray(raw)||typeof raw!=='object'||!Array.isArray(raw.nodes))throw Error('Il file deve essere un progetto WireCanvas con un elenco nodes.');
 const data=JSON.parse(JSON.stringify(raw)),used=new Set(),byName=new Map();let generated=0;
 const hasId=id=>id!==undefined&&id!==null&&String(id).trim()!=='';
 for(const n of data.nodes){if(!n||typeof n!=='object'||Array.isArray(n))throw Error('Dispositivo non valido nel file.');if(hasId(n.id)){if(used.has(String(n.id)))throw Error('ID dispositivo duplicato: '+n.id);used.add(String(n.id));}}
 const suppliedIds=new Set(used);
 for(const [index,n] of data.nodes.entries()){
  if(!hasId(n.id)){
   if(typeof n.name!=='string'||!n.name.trim())throw Error(`Dispositivo ${index+1}: mancano sia ID sia nome.`);
   let stem=n.name.trim().normalize('NFKD').replace(/[\u0300-\u036f]/g,'').toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,64)||'dispositivo';
   let id=stem,suffix=2;while(used.has(id))id=stem+'-'+suffix++;
   n.id=id;used.add(id);generated++;
  }
  if(typeof n.name==='string'&&n.name.trim()){const key=n.name.trim().toLocaleLowerCase('it');const list=byName.get(key)||[];list.push(n.id);byName.set(key,list);}
 }
 const resolve=(ref,where,optional=false)=>{
  if((ref===undefined||ref===null||ref==='')&&optional)return ref;
  if(suppliedIds.has(String(ref)))return data.nodes.find(n=>String(n.id)===String(ref)).id;
  const matches=typeof ref==='string'?byName.get(ref.trim().toLocaleLowerCase('it')):null;
  if(matches?.length>1)throw Error(`${where}: nome dispositivo ambiguo «${ref}». Assegna ID espliciti ai dispositivi omonimi e usali nei riferimenti.`);
  if(used.has(String(ref)))return data.nodes.find(n=>String(n.id)===String(ref)).id;
  if(matches?.length===1)return matches[0];
  throw Error(`${where}: dispositivo «${ref??''}» non trovato per ID o nome.`);
 };
 for(const [collection,keys] of [['links',['a','b']],['pools',['server','relay']],['ssids',['ap']],['forwards',['target']]]){
  if(data[collection]===undefined)continue;
  if(!Array.isArray(data[collection]))throw Error(collection+': serve un elenco.');
  data[collection].forEach((item,i)=>{if(!item||typeof item!=='object')throw Error(collection+': elemento non valido.');for(const key of keys)item[key]=resolve(item[key],`${collection}[${i+1}].${key}`,key==='relay');});
 }
 return {data,generated};
}
