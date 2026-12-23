'use strict';
/* Virtual Wireshark: NO physical capture, no sockets and no live-network integration. */
let vcCaptures=[],vcActive=null,vcData=null,vcRows=[],vcSelected=0,vcBusy=false;
const vcEsc=x=>esc(x);
window.virtualWiresharkView=function(){
 const nodes=c.nodes.filter(n=>n.kind!=='isp').map(n=>[n.id,n.name+' · VLAN '+n.vlan]);
 return frame('Virtual Wireshark · cattura sintetica','Genera e ispeziona frame VIRTUALI derivati dal percorso del Packet Tracer. Nessuna lettura della scheda di rete, nessun traffico inviato.')+
 `<div class="hint" style="margin-bottom:12px"><b>SIMULAZIONE, NON SNIFFING.</b> I frame esportati in PCAP sono sintetici, costruiti dal modello. Non rappresentano traffico realmente catturato o una negoziazione TCP completa.</div>
 <div class="panel"><h2>Nuova acquisizione simulata</h2><div class="grid">
 <div class="field"><label>Dispositivo sorgente</label><select id="vc-source">${options(nodes,'pc')}</select></div>
 <div class="field"><label>Destinazione</label><select id="vc-target">${options([['internet','ISP virtuale / Internet'],...c.nodes.map(n=>[n.id,n.name])],'internet')}</select></div>
 <div class="field"><label>Tipo sequenza</label><select id="vc-method">${options([['traffic','Traffico L2/L3'],['dhcp','DHCP DORA'],['dns','Query DNS A sintetica']],'traffic')}</select></div>
 <div class="field"><label>Protocollo</label><select id="vc-proto">${options([['tcp','TCP (handshake virtuale)'],['udp','UDP'],['icmp','ICMP Echo']],'tcp')}</select></div>
 <div class="field"><label>Porta destinazione</label><input id="vc-port" type="number" min="0" max="65535" value="443"></div>
 <div class="field"><label>Etichetta cattura</label><input id="vc-label" maxlength="90" placeholder="es. VLAN320 verso server HTTPS"></div></div>
 <div class="toolbar" style="margin-top:12px"><button class="primary" id="vc-create" onclick="vcCreate()">▶ Genera cattura</button><span class="subtext">Massimo 25 catture per progetto · fino a 400 frame per cattura</span></div></div>
 <div class="panel"><h2>Catture del progetto</h2><div id="vc-list"><span class="muted">Caricamento...</span></div></div>
 <div id="vc-inspector"></div>`;
};
window.virtualWiresharkInit=async function(){
 const el=document.getElementById('vc-create');if(!el)return;
 if(window.NL_SESSION?.project?.permission==='viewer'){el.disabled=true;el.title='Il lettore può ispezionare catture esistenti ma non generarne';}
 document.getElementById('vc-method').addEventListener('change',e=>{const disabled=e.target.value!=='traffic';document.getElementById('vc-proto').disabled=disabled;document.getElementById('vc-port').disabled=disabled;});
 await vcReload();
};
async function vcReload(){
 const list=document.getElementById('vc-list');if(!list)return;
 try{
  const x=await api('captures');vcCaptures=x.captures;
  list.innerHTML=x.captures.length?`<div class="tablewrap"><table><thead><tr><th>Creata</th><th>Nome</th><th>Tecnico</th><th>Azioni</th></tr></thead><tbody>${x.captures.map(i=>`<tr><td>${vcEsc(new Date(i.created_at*1000).toLocaleString('it-IT'))}</td><td>${vcEsc(i.label)}</td><td>${vcEsc(i.username)}</td><td><button onclick="vcOpen(${i.id})">Apri</button> <button onclick="vcPcap(${i.id})">PCAP ↓</button> ${window.NL_SESSION?.project?.permission==='viewer'?'':`<button onclick="vcDelete(${i.id})">Elimina</button>`}</td></tr>`).join('')}</tbody></table></div>`:'<p class="muted">Nessuna cattura salvata in questo progetto.</p>';
  if(vcActive && x.captures.some(i=>i.id===vcActive))await vcOpen(vcActive);
  else document.getElementById('vc-inspector').innerHTML='';
 }catch(e){list.textContent='Errore: '+e.message;}
}
async function vcCreate(){
 if(vcBusy)return;
 vcBusy=true;const button=document.getElementById('vc-create');button.disabled=true;
 try{
  const request={source:document.getElementById('vc-source').value,target:document.getElementById('vc-target').value,
   method:document.getElementById('vc-method').value,protocol:document.getElementById('vc-proto').value,
   port:Number(document.getElementById('vc-port').value),src_port:0,label:document.getElementById('vc-label').value};
  const res=await api('capture/create',request);vcActive=res.id;await vcReload();toast('Cattura sintetica: '+res.count+' frame generati');
 }catch(e){toast(e.message);}finally{vcBusy=false;const b=document.getElementById('vc-create');if(b)b.disabled=window.NL_SESSION?.project?.permission==='viewer';}
}
async function vcOpen(id){
 try{vcActive=id;vcData=await api('capture?id='+id);vcRows=vcData.packets;vcSelected=0;vcInspector();}catch(e){toast(e.message);}
}
function vcPcap(id){
 if(!Number.isInteger(id)||id<1)return;
 const a=document.createElement('a');a.href='/api/capture/pcap?id='+id;a.download='network-lab-synthetic-'+id+'.pcap';document.body.append(a);a.click();a.remove();
}
async function vcDelete(id){
 if(!confirm('Eliminare questa cattura sintetica dal progetto?'))return;
 try{await api('capture/delete',{id});if(vcActive===id){vcActive=null;vcData=null;vcRows=[];}await vcReload()}catch(e){toast(e.message)}
}
function vcInspector(){
 const el=document.getElementById('vc-inspector');if(!el||!vcData)return;
 el.innerHTML=`<div class="panel"><h2>Cattura #${vcActive} · ${vcData.packets.length} frame sintetici</h2>
 <p class="subtext">Diagnosi: <b>${vcEsc(vcData.result.code)}</b> · ${vcEsc(vcData.result.reason)}</p>
 <div class="grid"><div class="field"><label>Protocollo</label><select id="vc-filter-proto"><option value="">Tutti</option>${options([['TCP','TCP'],['UDP','UDP'],['ICMP','ICMP'],['DHCP','DHCP'],['DNS','DNS']],'')}</select></div>
 <div class="field"><label>VLAN ID</label><select id="vc-filter-vlan"><option value="">Tutte</option>${[...new Set(vcData.packets.map(p=>p.vlan).filter(Boolean))].sort((a,b)=>a-b).map(v=>`<option value="${v}">${v}</option>`).join('')}</select></div>
 <div class="field"><label>Dispositivo del percorso</label><select id="vc-filter-node"><option value="">Tutti</option>${options(c.nodes.map(n=>[n.id,n.name]),'')}</select></div>
 <div class="field"><label>Collegamento fisico virtuale</label><select id="vc-filter-link"><option value="">Tutti i link</option>${options(c.links.map(l=>[l.id,l.id+' · '+l.a+' ↔ '+l.b]),'')}</select></div>
 <div class="field"><label>Porta dello switch (es. sfp1)</label><input id="vc-filter-physical" maxlength="60" placeholder="es. 49 o sfp1"></div>
 <div class="field"><label>Porta TCP/UDP</label><input id="vc-filter-port" type="number" min="0" max="65535" placeholder="53, 443..."></div>
 <div class="field"><label>Ricerca: IP, nodo, link</label><input id="vc-filter-text" maxlength="100" placeholder="es. 10.234.56"></div></div>
 <div class="toolbar" style="margin-top:12px"><button class="primary" onclick="vcApplyFilters()">Applica filtri</button><button onclick="vcClearFilters()">Azzera</button><button onclick="vcPcap(${vcActive})">↓ Esporta PCAP intera</button><span id="vc-counter" class="subtext"></span></div></div>
 <div class="panel"><div class="tablewrap vc-table"><table><thead><tr><th>#</th><th>Tempo (+ms)</th><th>MAC origine</th><th>IP origine</th><th>IP destinazione</th><th>Protocollo</th><th>VLAN</th><th>Link / porte</th><th>Byte</th></tr></thead><tbody id="vc-packet-rows"></tbody></table></div></div>
 <div id="vc-detail" class="panel"></div>`;
 vcRenderPackets();
}
async function vcApplyFilters(){
 const payload={id:vcActive,protocol:document.getElementById('vc-filter-proto').value,
 vlan:document.getElementById('vc-filter-vlan').value,node:document.getElementById('vc-filter-node').value,
 port:document.getElementById('vc-filter-port').value,search:document.getElementById('vc-filter-text').value,link:document.getElementById('vc-filter-link').value,physical_port:document.getElementById('vc-filter-physical').value};
 try{const r=await api('capture/filter',payload);vcRows=r.packets;vcSelected=0;vcRenderPackets();}catch(e){toast(e.message)}
}
function vcClearFilters(){for(const id of ['vc-filter-proto','vc-filter-vlan','vc-filter-node','vc-filter-port','vc-filter-text','vc-filter-link','vc-filter-physical'])document.getElementById(id).value='';vcRows=vcData.packets;vcSelected=0;vcRenderPackets();}
function vcRenderPackets(){
 const table=document.getElementById('vc-packet-rows');if(!table)return;
 document.getElementById('vc-counter').textContent=vcRows.length+' / '+vcData.packets.length+' frame';
 const begin=vcData.packets[0]?.time||0;
 table.innerHTML=vcRows.map((p,i)=>`<tr class="vc-row ${i===vcSelected?'vc-selected':''}" onclick="vcChoose(${i})" tabindex="0"><td>${p.number}</td><td>${((p.time-begin)*1000).toFixed(1)}</td><td class="code">${vcEsc(p.source_mac)}</td><td class="code">${vcEsc(p.src_ip)}</td><td class="code">${vcEsc(p.dst_ip)}</td><td>${vcEsc(p.protocol)}</td><td>${vcEsc(p.vlan)}${p.tagged?' tagged':''}</td><td>${vcEsc(p.link)} · ${vcEsc(p.ports)}</td><td>${p.length}</td></tr>`).join('');
 if(!vcRows.length){table.innerHTML='<tr><td colspan="9">Nessun pacchetto corrisponde ai filtri.</td></tr>';document.getElementById('vc-detail').innerHTML='';}
 else vcChoose(vcSelected);
}
function vcChoose(i){
 vcSelected=Math.max(0,Math.min(i,vcRows.length-1));
 document.querySelectorAll('.vc-row').forEach((r,n)=>r.classList.toggle('vc-selected',n===vcSelected));
 const p=vcRows[vcSelected];if(!p)return;
 const raw=p.hex.match(/.{1,2}/g)||[];
 const hex=raw.reduce((rows,b,n)=>{if(n%16===0)rows.push([]);rows[rows.length-1].push(b);return rows;},[]).map((line,n)=>`${(n*16).toString(16).padStart(4,'0')}  ${line.join(' ').padEnd(47,' ')}  ${line.map(x=>{const c=parseInt(x,16);return c>=32&&c<=126?String.fromCharCode(c):'.'}).join('')}`).join('\n');
 document.getElementById('vc-detail').innerHTML=`<h2>Frame #${p.number}: livelli e byte</h2><div class="vc-layers"><div><b>Livello 2 · Ethernet II</b><div class="subtext">${vcEsc(p.source_mac)} → ${vcEsc(p.target_mac)} · ${p.tagged?'802.1Q VLAN '+p.vlan:'untagged'}</div></div><div><b>Livello 3 · IPv4</b><div class="subtext">${vcEsc(p.src_ip)} → ${vcEsc(p.dst_ip)}</div></div><div><b>Livello 4 · ${vcEsc(p.protocol)}</b><div class="subtext">${p.src_port||'—'} → ${p.dst_port||'—'} · ${vcEsc(p.phase)}${p.tcp_flags?' · flag '+vcEsc(p.tcp_flags):''}</div></div><div><b>Percorso simulato</b><div class="subtext">${vcEsc(p.source_node)} → ${vcEsc(p.target_node)} · ${vcEsc(p.link)} · ${vcEsc(p.summary)}</div></div></div>${p.nat?`<div class="nat-card"><b>NAT simulato</b><div>${vcEsc(p.nat.before)} → ${vcEsc(p.nat.after)}</div></div>`:''}<h3>Dump esadecimale (${p.length} byte)</h3><pre class="vc-hex">${hex}</pre><p class="subtext">Frame sintetico generato dal modello. Per una dissezione protocollare ulteriore apri il PCAP esportato con Wireshark.</p>`;
}
