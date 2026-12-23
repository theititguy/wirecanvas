"""WireCanvas 0.4. Deterministic, offline logical model (no live packets)."""
from __future__ import annotations
import ipaddress
from collections import deque, defaultdict
from copy import deepcopy

KINDS = ('router','switch','server','client','ap','wifi_client')
MEDIA = ('copper','fiber','wifi')


def net(cidr):
    try: return ipaddress.ip_network(cidr, strict=False)
    except (ValueError,TypeError): return None

def ip(addr):
    try: return ipaddress.ip_address(str(addr))
    except ValueError: return None

def numeric(v, default=0):
    try:return int(v)
    except (ValueError,TypeError):return default

def values(v):
    if isinstance(v,list):return sorted(set(numeric(x,-1) for x in v if numeric(x,-1)>=0))
    if isinstance(v,str):return values([x.strip() for x in v.split(',') if x.strip()])
    return []

def port_config(mode='access',pvid=1,tagged=None,medium='copper',speed='1G'):
    return {'mode':mode,'pvid':int(pvid),'tagged':values(tagged or []),'medium':medium,'speed':speed,'enabled':True,'dhcp_trusted':False}

def kind_of(n):return n.get('kind','client')

def normalize(raw):
    """Migrate 0.1 projects, preserving original content & IDs; never change the physical network."""
    c=deepcopy(raw)
    for key in ('nodes','links','vlans','pools','rules','ssids'):c.setdefault(key,[])
    c.setdefault('wan',True);c.setdefault('nat',True);c.setdefault('forwards',[]);c.setdefault('isolation',[])
    c.setdefault('notes','');c['version']=4
    by_id={n.get('id'):n for n in c['nodes'] if isinstance(n,dict)}
    for v in c['vlans']:
        v.setdefault('gateway_enabled',True)
        nn=net(v.get('cidr'))
        if 'gateway' not in v:v['gateway']=str(nn.network_address+1) if nn and nn.num_addresses>2 else ''
    for n in c['nodes']:
        if n.get('kind')=='isp':
            n.setdefault('wan_mode','static');n.setdefault('public_ip','');n.setdefault('wan_gateway','');n.setdefault('bandwidth_mbps',1000);n.setdefault('priority',1);n.setdefault('service_up',True)
        n.setdefault('enabled',True);n.setdefault('ports',{});n.setdefault('dhcp_snooping',False);n.setdefault('stp',True);n.setdefault('stp_priority',32768)
        if n.get('kind')=='wifi_client':n.setdefault('ssid','')
    for i,l in enumerate(c['links']):
        l.setdefault('type','copper');l.setdefault('speed','1G');l.setdefault('distance_m',0);l.setdefault('enabled',True)
        media=l['type']; permitted=values(l.get('vlans',[1]))
        if not permitted:permitted=[1]
        for end in ('a','b'):
            n=by_id.get(l.get(end))
            if not n:continue
            other=by_id.get(l.get('b' if end=='a' else 'a'),{})
            default_port='wlan0' if kind_of(n)=='wifi_client' else ('radio1' if media=='wifi' and kind_of(n)=='ap' else f'port{i+1}')
            pn=l.setdefault(end+'_port',default_port)
            if pn not in n['ports']:
                endpoint=kind_of(n) in ('client','server','wifi_client')
                if endpoint:
                    native=numeric(n.get('vlan',permitted[0]),permitted[0]);tag=[]; mode='access'
                elif kind_of(n)=='ap' and media=='wifi':
                    native=permitted[0];tag=[];mode='access'
                else:
                    native=(numeric(n.get('vlan'),permitted[0]) if numeric(n.get('vlan'),-1) in permitted else permitted[0])
                    tag=[x for x in permitted if x!=native];mode='trunk' if tag else 'access'
                pm='wifi' if media=='wifi' else ('fiber' if media=='fiber' else 'copper')
                n['ports'][pn]=port_config(mode,native,tag,pm,l['speed'])
        # Rete cablata demo link VLANS are provenance only. Port membership is authoritative in v2.
    for n in c['nodes']:
        for port in n['ports'].values():port.setdefault('dhcp_trusted',False)
    for p in c['pools']:
        p.setdefault('used',0);p.setdefault('relay','');p.setdefault('enabled',True)
    for r in c['rules']:
        r.setdefault('enabled',True);r.setdefault('src_ip','*');r.setdefault('dst_ip','*')
        r.setdefault('src_port','*');r.setdefault('chain','forward');r.setdefault('protocol','any');r.setdefault('port','*')
    for ss in c['ssids']:ss.setdefault('enabled',True)
    return c

def validate(c):
    err=[]
    if not isinstance(c,dict):return ['Progetto JSON: oggetto richiesto']
    for collection in ('nodes','links','vlans','pools','rules','ssids'):
        arr=c.get(collection)
        if not isinstance(arr,list):err.append(f'{collection}: serve un elenco');continue
        if len(arr)>3000:err.append(f'{collection}: troppi elementi (max 3000)')
        ids=[]
        for x in arr:
            if not isinstance(x,dict):err.append(f'{collection}: elementi non validi');continue
            idv=x.get('id');ids.append(str(idv))
            if idv is None or str(idv)=='':err.append(f'{collection}: ID vuoto')
        if len(ids)!=len(set(ids)):err.append(f'{collection}: ID duplicati')
    from policies import validate_policies
    return err + validate_policies(c)

def result(ok,code,reason,trace=None,fix=None,details=None):
    return {'ok':ok,'code':code,'reason':reason,'trace':trace or [],'fix':fix or [],'details':details or {}}

def speed_mbps(s):
    s=str(s).upper().strip()
    try:
        if s.endswith('G'):return float(s[:-1])*1000
        if s.endswith('M'):return float(s[:-1])
        return float(s)
    except ValueError:return 0

def port_mode(p,vid):
    if not p.get('enabled',True):return None
    if p.get('mode','access')=='access':
        return 'untagged' if numeric(p.get('pvid'))==vid else None
    if numeric(p.get('pvid'))==vid:return 'untagged'
    if vid in values(p.get('tagged',[])):return 'tagged'
    return None

class Simulation:
    def __init__(self,cfg):
        self.c=normalize(cfg)
        self.nodes={str(x['id']):x for x in self.c['nodes']}
        self.vlans={numeric(v['id']):v for v in self.c['vlans']}
        self.links=self.c['links']
        self._stp_cache={}

    def stp_topology(self,vid):
        """Illustrative per-VLAN spanning tree on switch-to-switch links only.

        Deterministic weighted shortest-path selection. NOT 802.1D/RSTP BPDU
        election, timers, or port-role negotiation. A component with any switch
        having STP disabled is left unblocked, and reported as unsafe if cyclic.
        """
        if vid in self._stp_cache:return self._stp_cache[vid]
        switches={nid:n for nid,n in self.nodes.items() if n.get('kind')=='switch' and n.get('enabled',True)}
        graph={nid:[] for nid in switches}
        for link in self.links:
            a=str(link.get('a'));b=str(link.get('b'))
            if a in switches and b in switches and self.check_edge(link,vid,consider_stp=False) is None:
                cost=max(1,round(20000/max(speed_mbps(link.get('speed','1G')),1)))
                graph[a].append((b,link['id'],cost));graph[b].append((a,link['id'],cost))
        seen=set();components=[];blocked=set();unsafe=[]
        for start in sorted(switches):
            if start in seen:continue
            stack=[start];component=set()
            while stack:
                here=stack.pop()
                if here in component:continue
                component.add(here);stack.extend(nb for nb,_,_ in graph[here])
            seen.update(component)
            edges={lid for x in component for _,lid,_ in graph[x]}
            if len(component)<2:continue
            root=min(component,key=lambda i:(numeric(switches[i].get('stp_priority'),32768),i))
            if len(edges)>=len(component) and not all(switches[x].get('stp',True) for x in component):
                unsafe.append({'root':root,'switches':sorted(component),'links':sorted(edges),'reason':'STP disattivato su almeno uno switch del ciclo'})
                components.append({'root':root,'switches':sorted(component),'forwarding':sorted(edges),'blocked':[],'mode':'unsafe'})
                continue
            # Dijkstra: cost + deterministic tie-breaking for parallel/redundant links.
            import heapq
            queue=[(0,root,())];dist={};parents={}
            while queue:
                cost,here,route=heapq.heappop(queue)
                if here in dist:continue
                dist[here]=cost
                if route:parents[here]=route[-1]
                for nxt,lid,weight in graph[here]:
                    if nxt not in dist:heapq.heappush(queue,(cost+weight,nxt,route+(lid,)))
            active=set(parents.values());drop=edges-active;blocked.update(drop)
            components.append({'root':root,'switches':sorted(component),'forwarding':sorted(active),'blocked':sorted(drop),'mode':'model-stp'})
        out={'vlan':vid,'components':components,'blocked_links':sorted(blocked),'unsafe_cycles':unsafe,
             'note':'STP didattico: topologia per VLAN su link switch-switch; non emula RSTP/BPDU, convergenza, edge-port o LACP.'}
        self._stp_cache[vid]=out
        return out

    def check_edge(self,l,vid,consider_stp=True):
        if not l.get('enabled',True):return f"Link {l.get('id')} spento"
        a=self.nodes.get(str(l.get('a')));b=self.nodes.get(str(l.get('b')))
        if not a or not b:return f"Link {l.get('id')}: endpoint inesistente"
        if not a.get('enabled',True) or not b.get('enabled',True):return f"Link {l.get('id')}: dispositivo spento"
        typ=l.get('type','copper')
        if typ not in MEDIA:return f"Link {l.get('id')}: mezzo {typ} non valido"
        if typ=='copper' and numeric(l.get('distance_m'))>100:
            return f"Link {l.get('id')}: rame {l.get('distance_m')} m oltre limite modello 100 m"
        pa=a.get('ports',{}).get(str(l.get('a_port')))
        pb=b.get('ports',{}).get(str(l.get('b_port')))
        if not pa or not pb:return f"Link {l.get('id')}: porta assente"
        if not pa.get('enabled',True) or not pb.get('enabled',True):return f"Link {l.get('id')}: porta disabilitata"
        for node,p,endpoint in ((a,pa,'A'),(b,pb,'B')):
            if p.get('medium','copper')!=typ:
                return f"Link {l.get('id')}: mezzo {typ} non compatibile con porta {endpoint} ({p.get('medium')})"
            if speed_mbps(l.get('speed','1G'))>speed_mbps(p.get('speed','1G')):
                return f"Link {l.get('id')}: velocità {l.get('speed')} oltre capacità porta {endpoint} ({p.get('speed')})"
        if consider_stp and a.get('kind')=='switch' and b.get('kind')=='switch' and str(l.get('id')) in self.stp_topology(vid)['blocked_links']:
            return f"STP virtuale: link {l.get('id')} in DISCARDING sulla VLAN {vid} (ridondanza)"
        if typ=='wifi':
            ap=a if a.get('kind')=='ap' else b if b.get('kind')=='ap' else None
            client=a if a.get('kind')=='wifi_client' else b if b.get('kind')=='wifi_client' else None
            if not ap or not client:return f"Link {l.get('id')}: link Wi-Fi richiede AP e client Wi-Fi"
            enabled=[x for x in self.c['ssids'] if x.get('enabled',True) and x.get('ap')==ap['id'] and numeric(x.get('vlan'))==vid]
            configured=client.get('ssid','')
            if configured:enabled=[x for x in enabled if x.get('name')==configured or x.get('id')==configured]
            if not enabled:return f"Link {l.get('id')}: AP {ap['name']} senza SSID attivo per VLAN {vid}" + (f' / SSID {configured}' if configured else '')
            return None
        ta=port_mode(pa,vid);tb=port_mode(pb,vid)
        if not ta or not tb:
            ends=[]
            if not ta:ends.append(f"{a['name']}:{l['a_port']} non trasporta VLAN {vid}")
            if not tb:ends.append(f"{b['name']}:{l['b_port']} non trasporta VLAN {vid}")
            return '; '.join(ends)
        if ta!=tb:return f"Link {l.get('id')}: VLAN {vid} tagged su un lato e untagged sull'altro (native/PVID errata)"
        return None

    def path(self,source,target,vid):
        if source==target:return [source],[]
        q=deque([(source,[source])]);seen={source}; faults=[]
        while q:
            here,path=q.popleft()
            if here==target:return path,faults
            # Router is a Layer 3 boundary: no traversal as a bridge.
            if here!=source and self.nodes.get(here,{}).get('kind') in ('router','client','server','wifi_client','isp'):continue
            for l in self.links:
                if l.get('a')!=here and l.get('b')!=here:continue
                nxt=l.get('b') if l.get('a')==here else l.get('a')
                if nxt in seen:continue
                problem=self.check_edge(l,vid)
                if problem:
                    if problem not in faults:faults.append(problem)
                    continue
                seen.add(nxt);q.append((nxt,path+[nxt]))
        return None,faults

    def showpath(self,trace,source,target,vid):
        path,faults=self.path(source,target,vid)
        if path:trace.append(f"L2 / VLAN {vid}: {' → '.join(self.nodes.get(x,{'name':x})['name'] for x in path)}")
        else:trace.extend(faults[:6] or [f'Non esiste un percorso fisico VLAN {vid} tra {source} e {target}'])
        return bool(path)

    def gateway(self,vlan,trace):
        v=self.vlans.get(vlan)
        if not v:return None,'VLAN_MISSING',f'VLAN {vlan} inesistente'
        if not v.get('gateway_enabled',True):return None,'GATEWAY_DISABLED',f'Gateway per VLAN {vlan} disabilitato'
        gw=ip(v.get('gateway'))
        sub=net(v.get('cidr'))
        if not gw or not sub or gw not in sub:return None,'GATEWAY_INVALID',f'Gateway VLAN {vlan} assente o fuori subnet'
        router=next((n for n in self.nodes.values() if n.get('kind')=='router' and n.get('enabled',True)),None)
        if not router:return None,'ROUTER_MISSING','Router non disponibile'
        return router,None,None

    def filter(self,source,destination,sv,dv,protocol,port,srcport=0,dstip=None,chain='forward',trace=None):
        trace=trace if trace is not None else []
        def vlanmatch(rval,actual):return str(rval).lower() in ('*','any','') or (actual is not None and str(rval)==str(actual))
        def ipmatch(pattern,address):
            if not pattern or str(pattern).lower() in ('*','any'):return True
            try:return bool(address and ip(address) in ipaddress.ip_network(str(pattern),strict=False))
            except (ValueError,TypeError):return False
        def pmatch(pattern,actual):
            text=str(pattern or '*').replace(' ','')
            if text.lower() in ('*','any'):return True
            for part in text.split(','):
                try:
                    if '-' in part:
                        lo,hi=map(int,part.split('-',1))
                        if lo<=numeric(actual,-1)<=hi:return True
                    elif int(part)==numeric(actual,-1):return True
                except ValueError:pass
            return False
        for idx,r in enumerate(self.c['rules'],1):
            if str(r.get('conn_state','any')).lower() in ('established','related'):continue  # NEW-only legacy path
            if not r.get('enabled',True) or r.get('chain','forward')!=chain:continue
            if not vlanmatch(r.get('src_vlan','*'),sv):continue
            if str(r.get('dst_vlan','*')).lower()=='internet':
                if destination!='internet':continue
            elif not vlanmatch(r.get('dst_vlan','*'),dv):continue
            if not ipmatch(r.get('src_ip','*'),source):continue
            if not ipmatch(r.get('dst_ip','*'),dstip):continue
            if r.get('protocol','any') not in ('any','*',protocol):continue
            if protocol in ('tcp','udp') and (not pmatch(r.get('port','*'),port) or not pmatch(r.get('src_port','*'),srcport)):continue
            if protocol=='icmp' and (str(r.get('port','*')) not in ('*','any','', '0')):continue
            action=r.get('action','deny')
            trace.append(f"Firewall {chain}: regola #{idx} «{r.get('name',r.get('id'))}» → {action.upper()}")
            return action=='allow'
        trace.append(f'Firewall {chain}: nessuna corrispondenza → DROP implicito')
        return False

    def snooping(self,server,client,vid,trace):
        """Check DHCP OFFER reverse-path ingress switch ports (simplified DHCP snooping)."""
        path,_=self.path(server,client,vid)
        if not path:return None
        for here,nxt in zip(path,path[1:]):
            sw=self.nodes.get(nxt)
            if not sw or sw.get('kind')!='switch' or not sw.get('dhcp_snooping',False):continue
            edge=next((l for l in self.links if set((l.get('a'),l.get('b')))=={here,nxt} and self.check_edge(l,vid) is None),None)
            if not edge:continue
            pn=str(edge.get('a_port') if edge.get('a')==nxt else edge.get('b_port'))
            if not sw.get('ports',{}).get(pn,{}).get('dhcp_trusted',False):
                trace.append(f'DHCP snooping: OFFER entra in {sw.get("name")} sulla porta {pn}, NON trusted → DROP')
                return (sw.get('name'),pn)
            trace.append(f'DHCP snooping: porta {sw.get("name")}:{pn} trusted → OFFER consentito')
        return None

    def pool(self,vid):return next((p for p in self.c['pools'] if numeric(p.get('vlan'),-1)==vid and p.get('enabled',True)),None)

    def lease_plan(self, vid, pool):
        """Deterministic preview: skip statically used addresses and give each DHCP client its own theoretical IP."""
        start = ip(pool.get('start')); end = ip(pool.get('end'))
        if not start or not end or start.version != 4 or end.version != 4 or int(start)>int(end):
            return {}, 0
        used = max(0,numeric(pool.get('used'),0))
        reserved = set()
        v = self.vlans.get(vid,{})
        gw = ip(v.get('gateway'))
        if gw and gw.version==4:reserved.add(int(gw))
        for node in self.nodes.values():
            addr=ip(node.get('ip'))
            if addr and addr.version==4:reserved.add(int(addr))
        clients=sorted((n['id'] for n in self.nodes.values() if numeric(n.get('vlan'),-1)==vid and n.get('ip')=='dhcp'),key=str)
        lo=int(start); hi=int(end)
        cursor=lo+used
        available=max(0,hi-lo+1-used - sum(1 for addr in reserved if cursor<=addr<=hi))
        plan={}
        for cid in clients:
            while cursor<=hi and cursor in reserved:cursor+=1
            plan[cid]=str(ipaddress.IPv4Address(cursor)) if cursor<=hi else None
            cursor+=1
        return plan,available

    def dhcp(self,source):
        trace=[]
        if source not in self.nodes:return result(False,'SOURCE_MISSING','Client inesistente',trace)
        n=self.nodes[source]
        if not n.get('enabled',True):return result(False,'SOURCE_OFF','Client spento',trace)
        if n.get('kind') not in ('client','wifi_client','server','ap','switch'):
            return result(False,'DHCP_WRONG_CLIENT','Il nodo non supporta DHCP come client nel modello',trace)
        vid=numeric(n.get('vlan',1));v=self.vlans.get(vid)
        if not v:return result(False,'VLAN_MISSING',f'VLAN {vid} non definita',trace,['Crea la VLAN oppure correggi la VLAN del client.'])
        pool=self.pool(vid)
        if not pool:return result(False,'DHCP_NO_POOL',f'Nessun pool DHCP attivo per VLAN {vid}',trace,['Crea o abilita un pool DHCP per questa VLAN.'])
        nnet=net(v.get('cidr'));start=ip(pool.get('start'));end=ip(pool.get('end'))
        if not nnet or not start or not end or start.version!=4 or end.version!=4 or start not in nnet or end not in nnet or int(start)>int(end) or start==nnet.network_address or end==nnet.broadcast_address:
            return result(False,'DHCP_RANGE_INVALID','Pool DHCP non valido o fuori subnet',trace,['Imposta un intervallo di IP host valido nella subnet della VLAN.'])
        size=int(end)-int(start)+1;used=max(0,numeric(pool.get('used'),0))
        plan,available=self.lease_plan(vid,pool)
        preview=plan.get(source)
        if used>=size or preview is None:return result(False,'DHCP_POOL_EXHAUSTED',f'Pool esaurito o senza indirizzo disponibile per il client ({used}/{size} lease occupati dichiarati)',trace,['Estendi il pool, libera lease o riduci il numero di lease occupati.'])
        srv=self.nodes.get(str(pool.get('server','')))
        if not srv:return result(False,'DHCP_SERVER_MISSING','Server DHCP inesistente nel progetto',trace,['Seleziona un server DHCP presente nella topologia.'])
        if not srv.get('enabled',True):return result(False,'DHCP_SERVER_OFF','Server DHCP spento',trace,['Riattiva il server DHCP virtuale.'])
        sv=numeric(srv.get('vlan',1))
        if sv==vid:
            if not self.showpath(trace,source,srv['id'],vid):return result(False,'DHCP_VLAN_PATH','Il DHCP Discover non raggiunge il server in L2',trace,['Controlla link, PVID e tagging della VLAN lungo il percorso.'])
        else:
            relay=self.nodes.get(str(pool.get('relay','')))
            if not relay:return result(False,'DHCP_RELAY_MISSING',f'Server DHCP in VLAN {sv}: relay non configurato',trace,['Indica un relay DHCP collegato alla VLAN client.'])
            if not self.showpath(trace,source,relay['id'],vid):return result(False,'DHCP_RELAY_PATH','Client non raggiunge il relay sulla VLAN locale',trace,['Verifica trunk e PVID tra client e relay.'])
            gw,code,why=self.gateway(vid,trace)
            if code:return result(False,code,why,trace,['Abilita un gateway coerente sulla VLAN del client.'])
            if not self.showpath(trace,gw['id'],srv['id'],sv):return result(False,'DHCP_SERVER_ROUTE','Relay non può raggiungere il server DHCP remoto nella VLAN destinazione',trace,['Verifica la VLAN server e il relativo percorso dal router.'])
            # Source for relay-generated UDP 67 differs from client. Router-originated relay traffic not checked by forward policy.
            trace.append('Relay: scambio UDP 67/68 assunto possibile dal router; firewall input/output e server non emulati')
        sender=srv['id'] if sv==vid else relay['id']
        blocked=self.snooping(sender,source,vid,trace)
        if blocked:return result(False,'DHCP_SNOOPING_DROP',f'DHCP OFFER bloccato da DHCP snooping su {blocked[0]}:{blocked[1]}',trace,['Imposta come trusted la porta verso server/relay DHCP sullo switch, mantenendo untrusted le porte client.'])
        trace.append(f"Pool {start}–{end} · occupati dichiarati: {used}/{size} · gateway: {v.get('gateway','non configurato')}")
        trace.append(f'IP proposto al client (solo stima): {preview}')
        return result(True,'DHCP_OK','DHCP Discover/Offer logicamente possibile. Il lease non viene assegnato realmente.',trace,details={'available':available,'pool':pool['id'],'lease_preview':preview})

    def upstream(self,router,trace):
        """Optional ISP devices: when present, require a working direct WAN port/link.

        This is a physical/service-state check, not an emulation of BGP,
        PPPoE negotiation, DHCP-WAN, optical signal levels or ISP routing.
        """
        providers=[n for n in self.nodes.values() if n.get('kind')=='isp']
        if not providers:
            trace.append('WAN legacy: nessun ISP esplicito; disponibile solo switch WAN globale')
            return None,None,None
        def rank(n):return (numeric(n.get('priority',100),100),str(n.get('id')))
        failures=[]
        for provider in sorted(providers,key=rank):
            if not provider.get('enabled',True) or not provider.get('service_up',True):
                failures.append(f"{provider.get('name')}: servizio offline")
                continue
            connections=[l for l in self.links if {str(l.get('a')),str(l.get('b'))}=={str(router['id']),str(provider['id'])}]
            if not connections:
                failures.append(f"{provider.get('name')}: nessun collegamento diretto al router")
                continue
            for l in connections:
                if not l.get('enabled',True):
                    failures.append(f"{provider.get('name')} / {l.get('id')}: collegamento spento")
                    continue
                pa=self.nodes[router['id']].get('ports',{}).get(str(l.get('a_port') if l.get('a')==router['id'] else l.get('b_port')))
                pb=provider.get('ports',{}).get(str(l.get('a_port') if l.get('a')==provider['id'] else l.get('b_port')))
                typ=l.get('type')
                if typ not in ('copper','fiber') or not pa or not pb:
                    failures.append(f"{provider.get('name')}: porte WAN non presenti o mezzo non supportato")
                    continue
                if any(not p.get('enabled',True) or p.get('medium')!=typ or speed_mbps(p.get('speed','1G'))<speed_mbps(l.get('speed','1G')) for p in (pa,pb)):
                    failures.append(f"{provider.get('name')}: porta WAN spenta, velocita o mezzo incompatibili")
                    continue
                if typ=='copper' and numeric(l.get('distance_m'))>100:
                    failures.append(f"{provider.get('name')}: tratta rame oltre 100 metri (modello)")
                    continue
                trace.append(f"WAN: {router.get('name')} → {l.get('id')} ({typ}, {l.get('speed')}) → ISP {provider.get('name')}")
                trace.append(f"ISP: {provider.get('wan_mode','static').upper()} · banda nominale {provider.get('bandwidth_mbps',1000)} Mbps · priorita {provider.get('priority',1)}")
                if provider.get('public_ip'):trace.append(f"Indirizzo WAN dichiarato (non verificato): {provider['public_ip']}")
                self.wan_link=l
                return provider,None,None
        trace.extend(failures[:8])
        if all(not p.get('enabled',True) or not p.get('service_up',True) for p in providers):
            return None,'ISP_SERVICE_DOWN','Tutti i servizi ISP configurati sono offline'
        return None,'ISP_NO_UPLINK','Nessun collegamento WAN valido verso un ISP attivo'

    def traffic(self,source,target='internet',protocol='icmp',port=0,src_port=0,dst_ip=''):
        trace=[]
        if source not in self.nodes:return result(False,'SOURCE_MISSING','Sorgente non presente',trace)
        n=self.nodes[source]
        if not n.get('enabled',True):return result(False,'SOURCE_OFF','Sorgente spenta',trace)
        sv=numeric(n.get('vlan',1));v=self.vlans.get(sv)
        if not v:return result(False,'VLAN_MISSING',f'VLAN {sv} inesistente',trace,['Crea VLAN o correggi il client.'])
        source_ip=n.get('ip','')
        if source_ip=='dhcp' and n.get('kind') in ('client','wifi_client','server','ap','switch'):
            d=self.dhcp(source);trace.extend(['Controllo IP dinamico:']+d['trace'])
            if not d['ok']:return result(False,'DHCP_BLOCKS_TRAFFIC',f"Client senza indirizzo DHCP: {d['reason']}",trace,d['fix'],{'root_code':d['code']})
            source_ip=d['details'].get('lease_preview','')
        elif source_ip and source_ip!='dhcp':
            snet=net(v.get('cidr'))
            if not ip(source_ip) or not snet or ip(source_ip) not in snet:
                return result(False,'SOURCE_IP_INVALID','IP sorgente non appartenente alla subnet della VLAN',trace,['Correggi IP o VLAN della sorgente.'])
        if target=='internet':
            gw,code,why=self.gateway(sv,trace)
            if code:return result(False,code,why,trace,['Controlla impostazioni gateway sulla VLAN.'])
            if not self.showpath(trace,source,gw['id'],sv):return result(False,'GATEWAY_PATH','La sorgente non raggiunge il gateway L2',trace,['Controlla access VLAN, PVID, tagged/untagged e porte sugli uplink.'])
            if not self.filter(source_ip,'internet',sv,None,protocol,port,src_port,dst_ip,trace=trace):return result(False,'FIREWALL_DENY','Firewall virtuale blocca l’uscita Internet',trace,['Controlla ordine, chain, VLAN e porte delle regole forward.'])
            if not self.c.get('wan',True):return result(False,'WAN_DOWN','WAN disabilitata',trace,['Abilita WAN.'])
            if not self.c.get('nat',True):return result(False,'NAT_MISSING','NAT Internet disabilitato',trace,['Abilita NAT nel laboratorio oppure configura routing pubblico reale fuori dal modello.'])
            provider,isp_code,isp_why=self.upstream(gw,trace)
            if isp_code:return result(False,isp_code,isp_why,trace,['Collega ISP e router con due porte WAN abilitate e fisicamente compatibili; verifica servizio ISP, link e mezzo.'])
            trace.append('NAT virtuale → WAN (servizio remoto e DNS reali non emulati)')
            return result(True,'TRAFFIC_OK','Percorso verso Internet logicamente consentito (non un ping reale).',trace)
        if target not in self.nodes:return result(False,'TARGET_MISSING','Destinazione non presente',trace)
        dst=self.nodes[target]
        if dst.get('kind')=='router':
            gw,code,why=self.gateway(sv,trace)
            if code:return result(False,code,why,trace,['Configura il gateway della VLAN sorgente.'])
            if not self.showpath(trace,source,gw['id'],sv):
                return result(False,'GATEWAY_PATH','La sorgente non raggiunge il gateway della VLAN',trace,['Verifica le porte 802.1Q e il percorso L2.'])
            gateway_ip=self.vlans[sv].get('gateway','')
            if not self.filter(source_ip,target,sv,sv,protocol,port,src_port,gateway_ip,chain='input',trace=trace):
                return result(False,'FIREWALL_INPUT_DENY','La chain INPUT del firewall virtuale blocca il servizio richiesto sul router',trace,['Aggiungi una regola INPUT mirata per protocollo, VLAN e porta, prima del blocco generale.'])
            return result(True,'ROUTER_INPUT_OK','Servizio del router logicamente raggiungibile secondo chain INPUT; servizio effettivamente in ascolto non emulato.',trace)

        if not dst.get('enabled',True):return result(False,'TARGET_OFF','Destinazione spenta',trace)
        dv=numeric(dst.get('vlan',1));destination_ip=dst.get('ip','')
        if destination_ip=='dhcp':
            lease=self.dhcp(target)
            if not lease['ok']:
                trace.extend(['Destinazione con IP dinamico:']+lease['trace'])
                return result(False,'TARGET_DHCP',f'La destinazione non ha un IP DHCP valido: {lease["reason"]}',trace,lease['fix'],{'root_code':lease['code']})
            destination_ip=lease['details']['lease_preview']
        if dv==sv:
            if not self.showpath(trace,source,target,sv):return result(False,'L2_NO_PATH','Percorso L2 assente sulla stessa VLAN',trace,['Controlla VLAN tagged/untagged, stato link e SSID.'])
            return result(True,'SAME_VLAN_OK','Connessione L2 compatibile; ACL, isolamento porte e firewall host non emulati.',trace)
        gw,code,why=self.gateway(sv,trace)
        if code:return result(False,code,why,trace,['Abilita il gateway sulla VLAN sorgente.'])
        destgw,code2,why2=self.gateway(dv,trace)
        if code2:return result(False,code2,why2,trace,['Abilita il gateway sulla VLAN destinazione.'])
        if not self.showpath(trace,source,gw['id'],sv):return result(False,'SOURCE_GATEWAY_PATH','La sorgente non raggiunge il router',trace,['Controlla la VLAN fino al router.'])
        if not self.showpath(trace,gw['id'],target,dv):return result(False,'TARGET_GATEWAY_PATH','Il router non raggiunge la VLAN destinazione',trace,['Controlla tagged VLAN sul trunk, PVID e porta di destinazione.'])
        if not self.filter(source_ip,target,sv,dv,protocol,port,src_port,destination_ip,trace=trace):return result(False,'FIREWALL_DENY','Firewall inter-VLAN: traffico negato',trace,['Esamina la prima regola corrispondente; verifica indirizzi, VLAN e porte.'])
        trace.append('Routing L3 inter-VLAN virtuale completato; risposte e connection tracking non emulati')
        return result(True,'TRAFFIC_OK','Percorso inter-VLAN logicamente consentito.',trace)

    def audit(self):
        items=[]
        def add(level,code,msg,fix=''):items.append({'level':level,'code':code,'message':msg,'fix':fix})
        for v in self.c['vlans']:
            vid=numeric(v.get('id'));n=net(v.get('cidr'))
            if not n:add('error','SUBNET_INVALID',f'VLAN {vid}: subnet CIDR non valida')
            elif v.get('gateway_enabled',True) and (not ip(v.get('gateway')) or ip(v['gateway']) not in n):add('error','GATEWAY_INVALID',f'VLAN {vid}: gateway fuori subnet o assente')
        ips={};subnets=[]
        for vid,v in self.vlans.items():
            network=net(v.get('cidr'))
            if network:
                for prev_id,prev in subnets:
                    if network.overlaps(prev):add('warning','SUBNET_OVERLAP',f'VLAN {vid} e {prev_id}: subnet sovrapposte')
                subnets.append((vid,network))
        for n in self.nodes.values():
            vid=numeric(n.get('vlan',1))
            if vid not in self.vlans:add('error','VLAN_MISSING',f"{n.get('name')}: VLAN {vid} non definita")
            addr=n.get('ip','')
            if addr and addr!='dhcp':
                parsed=ip(addr)
                if not parsed:add('error','IP_INVALID',f"{n.get('name')}: IP {addr} non valido")
                else:
                    if str(parsed) in ips:add('error','IP_DUPLICATE',f"IP {addr}: {ips[str(parsed)]} e {n.get('name')}")
                    ips[str(parsed)]=n.get('name')
                    nnet=net(self.vlans.get(vid,{}).get('cidr'))
                    if nnet and parsed not in nnet:add('warning','IP_OUTSIDE_SUBNET',f"{n.get('name')}: {addr} fuori da VLAN {vid}")
            if n.get('kind')=='switch' and n.get('dhcp_snooping',False) and not any(p.get('dhcp_trusted',False) for p in n.get('ports',{}).values()):
                add('warning','DHCP_SNOOPING_NO_TRUST',f"{n.get('name')}: snooping attivo senza porte trusted")
            for pn,p in n.get('ports',{}).items():
                if numeric(p.get('pvid'),-1) not in self.vlans:add('warning','PVID_MISSING',f"{n.get('name')} porta {pn}: PVID non definita")
                if p.get('mode')=='trunk' and numeric(p.get('pvid')) in values(p.get('tagged',[])):
                    add('warning','NATIVE_TAG_DUPLICATE',f"{n.get('name')} porta {pn}: PVID anche nella lista tagged")
                for t in values(p.get('tagged',[])):
                    if t not in self.vlans:add('warning','PORT_UNKNOWN_VLAN',f"{n.get('name')} porta {pn}: VLAN tagged {t} non definita")
        occupied=defaultdict(list)
        graph=defaultdict(set)
        for l in self.links:
            if l.get('a') not in self.nodes or l.get('b') not in self.nodes:
                add('error','LINK_NODE_MISSING',f"Link {l.get('id')}: endpoint non presente");continue
            for end in ('a','b'):
                n=self.nodes[l[end]];pn=str(l.get(end+'_port'))
                occupied[(l[end],pn)].append(l.get('id'))
                if pn not in n.get('ports',{}):add('error','PORT_MISSING',f"Link {l.get('id')}: porta {n.get('name')}:{pn} inesistente")
            if l.get('enabled',True):
                a,b=self.nodes[l['a']],self.nodes[l['b']]
                if a.get('kind')=='switch' and b.get('kind')=='switch':graph[a['id']].add(b['id']);graph[b['id']].add(a['id'])
                common=[]
                for vid in self.vlans:
                    if self.check_edge(l,vid) is None:common.append(vid)
                if not common:add('error','LINK_NO_COMMON_VLAN',f"Link {l.get('id')} ({a['name']} ↔ {b['name']}): nessuna VLAN valida",'Controlla mezzo, velocità, PVID e tagged su entrambe le estremità.')
                elif l.get('type')!='wifi':
                    pa=a['ports'].get(str(l.get('a_port')),{});pb=b['ports'].get(str(l.get('b_port')),{});
                    if pa.get('mode')=='trunk' and pb.get('mode')=='trunk' and numeric(pa.get('pvid'))!=numeric(pb.get('pvid')):
                        add('warning','NATIVE_MISMATCH',f"Link {l['id']}: VLAN native diverse ({pa.get('pvid')} vs {pb.get('pvid')})")
        for (nid,pn),ll in occupied.items():
            if len(ll)>1:add('error','PORT_IN_USE',f"{self.nodes[nid]['name']} porta {pn}: collegata a più link {', '.join(map(str,ll))}")
        visited=set()
        def cycle(v,parent):
            visited.add(v)
            for nb in graph[v]:
                if nb==parent:continue
                if nb in visited or cycle(nb,v):return True
            return False
        if any(cycle(x,None) for x in graph if x not in visited):
            reports=[self.stp_topology(vid) for vid in self.vlans]
            if any(r['unsafe_cycles'] for r in reports):
                add('error','L2_LOOP_UNPROTECTED','Loop fisico tra switch con almeno un dominio VLAN senza protezione STP nel modello','Abilita STP su tutti gli switch del dominio e verifica la topologia.')
            elif any(r['blocked_links'] for r in reports):
                add('info','STP_REDUNDANCY','Link ridondanti gestiti con albero STP virtuale per VLAN; non simula la convergenza reale')
        ranges=[]
        for p in self.c['pools']:
            v=numeric(p.get('vlan'),-1);n=net(self.vlans.get(v,{}).get('cidr'))
            lo=ip(p.get('start'));hi=ip(p.get('end'))
            if not n or not lo or not hi or lo not in n or hi not in n or int(lo)>int(hi):add('error','DHCP_RANGE',f"Pool {p['id']}: intervallo invalido/fuori subnet")
            else:
                if lo==n.network_address or hi==n.broadcast_address:add('error','DHCP_RESERVED',f"Pool {p['id']}: include indirizzi rete/broadcast")
                if numeric(p.get('used',0))>int(hi)-int(lo)+1:add('error','DHCP_EXHAUSTED',f"Pool {p['id']}: lease occupati > capacità")
                if p.get('enabled',True):
                    for ov,ol,oh,oid in ranges:
                        if ov==v and lo<=oh and hi>=ol:add('error','DHCP_OVERLAP',f"Pool {p['id']} e {oid}: intervalli sovrapposti")
                    ranges.append((v,lo,hi,p['id']))
            if p.get('server') not in self.nodes:add('error','DHCP_SERVER_MISSING',f"Pool {p['id']}: server non presente")
            elif p.get('enabled',True) and numeric(self.nodes[p['server']].get('vlan'))!=v and p.get('relay') not in self.nodes:
                add('warning','DHCP_RELAY_MISSING',f"Pool {p['id']}: server remoto senza relay")
        for ss in self.c['ssids']:
            ap=self.nodes.get(ss.get('ap'))
            if not ap or ap.get('kind')!='ap':add('error','SSID_AP_MISSING',f"SSID {ss.get('name')}: access point inesistente o non valido")
            if numeric(ss.get('vlan'),-1) not in self.vlans:add('error','SSID_VLAN_MISSING',f"SSID {ss.get('name')}: VLAN non definita")
        for i,r in enumerate(self.c['rules']):
            if not r.get('enabled',True):continue
            if (str(r.get('src_vlan','*')) in ('*','any') and str(r.get('dst_vlan','*')) in ('*','any') and r.get('protocol','any') in ('any','*') and str(r.get('port','*')) in ('*','any') and str(r.get('src_ip','*')) in ('*','any') and str(r.get('dst_ip','*')) in ('*','any') and str(r.get('src_port','*')) in ('*','any')):
                if any(rr.get('enabled',True) and rr.get('chain','forward')==r.get('chain','forward') for rr in self.c['rules'][i+1:]):
                    add('warning','FIREWALL_SHADOW',f"Regola #{i+1} «{r.get('name')}» copre tutte le successive nella chain {r.get('chain','forward')}")
        if not items:add('info','NO_STATIC_ISSUES','Nessuna anomalia statica evidente. Esegui anche test DHCP e traffico.')
        return items

def diag(cfg,source,target='internet',protocol='icmp',port=0,method='traffic',src_port=0,dst_ip=''):
    s=Simulation(cfg)
    if method=='dhcp':return s.dhcp(source)
    return s.traffic(source,target,protocol.lower(),numeric(port),numeric(src_port),dst_ip)

def audit(cfg):return Simulation(cfg).audit()

def matrix(cfg,source=''):
    sim=Simulation(cfg); out=[]
    sources=[source] if source else [n['id'] for n in sim.c['nodes'] if n.get('kind') in ('client','server','wifi_client')]
    for src in sources:
        if src not in sim.nodes:continue
        for dst in ['internet']+[n['id'] for n in sim.c['nodes'] if n['id']!=src and n.get('kind') in ('client','server','wifi_client','ap')]:
            r=sim.traffic(src,dst,'tcp',443)
            out.append({'source':src,'target':dst,'ok':r['ok'],'code':r['code'],'reason':r['reason']})
    return out[:1200]


def vlan_report(cfg, vlan):
    sim=Simulation(cfg);vid=numeric(vlan)
    if vid not in sim.vlans:return {'error':f'VLAN {vid} non esistente'}
    links=[]
    for l in sim.links:
        issue=sim.check_edge(l,vid)
        pa=sim.nodes.get(l.get('a'),{}).get('ports',{}).get(str(l.get('a_port')), {})
        pb=sim.nodes.get(l.get('b'),{}).get('ports',{}).get(str(l.get('b_port')), {})
        links.append({'id':l.get('id'),'a':l.get('a'),'a_port':l.get('a_port'),'b':l.get('b'),'b_port':l.get('b_port'),
                      'a_mode':port_mode(pa,vid),'b_mode':port_mode(pb,vid),'ok':issue is None,'reason':issue or f'VLAN {vid} attraversa il collegamento',
                      'medium':l.get('type'),'speed':l.get('speed')})
    return {'vlan':vid,'cidr':sim.vlans[vid].get('cidr'),'links':links}

def dhcp_report(cfg):
    sim=Simulation(cfg);rows=[]
    for n in sim.c['nodes']:
        if n.get('ip')!='dhcp' or n.get('kind') not in ('client','wifi_client','switch','ap','server'):continue
        r=sim.dhcp(n['id'])
        rows.append({'id':n['id'],'name':n.get('name'),'vlan':n.get('vlan'),'ok':r['ok'],'code':r['code'],'reason':r['reason'],'fix':r['fix']})
    return rows


def health_report(cfg):
    """Combined read-only operational overview; firewall policy blocks are labelled as expected unless required."""
    sim=Simulation(cfg)
    rows=[]
    for node in sim.c['nodes']:
        if node.get('kind') not in ('client','wifi_client','server','ap','switch'):continue
        ident=node['id'];vid=numeric(node.get('vlan',1))
        dhcp_test=sim.dhcp(ident) if node.get('ip')=='dhcp' else None
        trace=[]
        gw,err,why=sim.gateway(vid,trace)
        if not node.get('enabled',True):
            gw_ok=False;gw_text='Dispositivo spento'
        elif err:gw_ok=False;gw_text=why
        else:
            path,faults=sim.path(ident,gw['id'],vid)
            gw_ok=bool(path);gw_text='Percorso L2 verso gateway OK' if gw_ok else '; '.join(faults[:2]) or 'Nessun percorso L2 verso gateway'
        web=sim.traffic(ident,'internet','tcp',443)
        rows.append({'id':ident,'name':node.get('name'), 'kind':node.get('kind'),'vlan':vid,
                     'ip':node.get('ip'),'dhcp':dhcp_test,'gateway_ok':gw_ok,'gateway_reason':gw_text,
                     'internet_ok':web['ok'],'internet_code':web['code'],'internet_reason':web['reason']})
    checks=sim.audit()
    return {'nodes':rows,'issues':checks,'count_nodes':len(rows),'count_dhcp_failed':sum(bool(r['dhcp'] and not r['dhcp']['ok']) for r in rows),
            'count_gateway_failed':sum(not r['gateway_ok'] for r in rows),
            'count_static_errors':sum(r['level']=='error' for r in checks)}
