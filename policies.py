"""Pure virtual IPv4 TCP port forwarding and bounded isolation regression checks."""
from ipaddress import IPv4Address
from engine import Simulation, numeric, net, port_mode
from stateful import _allowed_return

# ponytail: single active ISP and TCP only; add interface-specific rules/UDP when needed.
MAX_CHECKS=64

def validate_policies(c):
    errors=[]
    for key,limit in [('forwards',50),('isolation',32)]:
        rows=c.get(key,[])
        if not isinstance(rows,list) or len(rows)>limit:
            errors.append(f'{key}: massimo {limit} elementi');continue
        ids=set();ports=set()
        for r in rows:
            if not isinstance(r,dict):errors.append(f'{key}: elemento non valido');continue
            ident=r.get('id');name=r.get('name')
            if not isinstance(ident,str) or not ident or len(ident)>80 or ident in ids or not isinstance(name,str) or not 1<=len(name.strip())<=100 or type(r.get('enabled',True)) is not bool:
                errors.append(f'{key}: ID, nome o stato non valido');continue
            ids.add(ident)
            if key=='forwards':
                if any(type(r.get(k)) is not int or not 1<=r[k]<=65535 for k in ('external_port','internal_port')) or not isinstance(r.get('target'),str) or not r['target']:
                    errors.append(f'{name}: porte o server non validi');continue
                if r.get('enabled',True):
                    if r['external_port'] in ports:errors.append(f'{name}: porta WAN duplicata')
                    ports.add(r['external_port'])
            else:
                if any(type(r.get(k)) is not int or not 1<=r[k]<=4094 for k in ('src_vlan','dst_vlan')) or r.get('src_vlan')==r.get('dst_vlan') or r.get('protocol') not in ('tcp','udp','icmp') or type(r.get('port')) is not int or not 0<=r['port']<=65535 or (r['protocol']!='icmp' and r['port']==0) or r.get('expect') not in ('blocked','allowed'):
                    errors.append(f'{name}: VLAN, protocollo, porta o aspettativa non validi')
    return errors


def inbound(config,port,src_port=49152):
    port=int(port);src_port=int(src_port or 49152)
    if not 1<=port<=65535 or not 1<=src_port<=65535:raise ValueError('Porte TCP non valide')
    sim=Simulation(config);events=[];nat=None;remote='198.51.100.10';states=['NEW']
    def emit(phase,title,status='info',node='',link='',vlan=None,ports='',meta=None):
        events.append(dict(index=len(events)+1,phase=phase,title=title,description=title,status=status,node=node,link=link,vlan=vlan,ports=ports,meta=meta or {}))
    def finish(code,reason,ok=False):
        if not ok:emit('DROP',reason,'fail')
        return dict(ok=ok,code=code,reason=reason,states=states+(['ESTABLISHED'] if ok else ['DROPPED']),nat=nat,steps=events)
    router=next((n for n in sim.nodes.values() if n.get('kind')=='router' and n.get('enabled',True)),None)
    if not router or not sim.c.get('wan',True):return finish('WAN_DOWN','Router o WAN non disponibile')
    provider,code,why=sim.upstream(router,[])
    if code or not provider:return finish(code or 'ISP_REQUIRED',why or 'Collega un ISP virtuale esplicito')
    try:public=str(IPv4Address(provider.get('public_ip','')))
    except ValueError:return finish('WAN_IP_INVALID','Imposta un IPv4 WAN sul provider attivo')
    wan=sim.wan_link;rid=router['id'];pid=provider['id']
    def wire(edge,a,b,vid,flags,source,destination,sport,dport):
        ap=edge['a_port'] if edge['a']==a else edge['b_port'];bp=edge['b_port'] if edge['a']==a else edge['a_port']
        tagged=port_mode(sim.nodes[a]['ports'][ap],vid) if vid is not None else 'untagged'
        emit(flags,f'{flags} · {a}:{ap} → {b}:{bp}','ok',b,edge['id'],vid,f'{ap} → {bp}',{'from':a,'to':b,'egress':tagged,'tcp_flags':flags,'direction':'return' if flags=='SYN-ACK' else 'outbound','wire_tuple':[source,destination,sport,dport],'nat':nat})
    wire(wan,pid,rid,None,'SYN',remote,public,src_port,port)
    if not sim.c.get('nat',True):return finish('NAT_MISSING','NAT disabilitato')
    rule=next((r for r in sim.c.get('forwards',[]) if r.get('enabled',True) and r['external_port']==port),None)
    if not rule:return finish('DNAT_NO_MATCH','Nessuna regola port forwarding attiva per questa porta WAN')
    target=sim.nodes.get(rule['target']);internal=rule['internal_port']
    if not target or target.get('kind') not in ('server','client','wifi_client') or not target.get('enabled',True):return finish('TARGET_OFF','Destinazione virtuale assente, non valida o spenta')
    tid=target['id'];vid=numeric(target.get('vlan'));gw,code,why=sim.gateway(vid,[])
    if code:return finish(code,why)
    try:
        address=IPv4Address(target.get('ip',''));subnet=net(sim.vlans[vid].get('cidr'));
        if not subnet or address not in subnet or address in (subnet.network_address,subnet.broadcast_address) or str(address)==sim.vlans[vid]['gateway']:raise ValueError('IP non utilizzabile')
    except (ValueError,KeyError):return finish('TARGET_IP_INVALID','Il server deve avere un IPv4 statico valido nella sua VLAN')
    dest=str(address)
    nat={'type':'dnat','before':f'{public}:{port}','after':f'{dest}:{internal}','reply_before':f'{dest}:{internal} → {remote}:{src_port}','reply_after':f'{public}:{port} → {remote}:{src_port}'}
    emit('DNAT',f'{rule["name"]}: {nat["before"]} → {nat["after"]}','ok',rid,meta={'nat':nat})
    trace=[]
    if not sim.filter(remote,tid,'internet',vid,'tcp',internal,src_port,dest,trace=trace):
        emit('FIREWALL',trace[-1],'fail',rid);return finish('FIREWALL_DENY','FORWARD nega il traffico dopo DNAT')
    emit('FIREWALL',trace[-1],'ok',rid)
    path,_=sim.path(rid,tid,vid)
    if not path:return finish('L2_NO_PATH','Nessun percorso VLAN dal router al server')
    edges=[(next(l for l in sim.links if {l['a'],l['b']}=={a,b} and sim.check_edge(l,vid) is None),a,b) for a,b in zip(path,path[1:])]
    for edge,a,b in edges:wire(edge,a,b,vid,'SYN',remote,dest,src_port,internal)
    states.append('SYN_SENT')
    services=target.get('services_tcp')
    if not isinstance(services,list):return finish('SERVICE_UNVERIFIED','Configura le porte TCP del server: servizio non verificabile')
    if internal not in [numeric(x,-1) for x in services]:return finish('SERVICE_CLOSED','La porta interna non è in ascolto')
    for edge,a,b in reversed(edges):wire(edge,b,a,vid,'SYN-ACK',dest,remote,internal,src_port)
    states.append('SYN_RECEIVED')
    allowed,why=_allowed_return(sim,tid,'internet',vid,'internet',dest,remote,internal,src_port)
    emit('FIREWALL',why,'ok' if allowed else 'fail',rid)
    if not allowed:return finish('RETURN_FIREWALL_DENY','Risposta ESTABLISHED bloccata sul router')
    emit('REVERSE NAT',nat['reply_after'],'ok',rid,meta={'nat':nat})
    wire(wan,rid,pid,None,'SYN-ACK',public,remote,port,src_port)
    wire(wan,pid,rid,None,'ACK',remote,public,src_port,port)
    for edge,a,b in edges:wire(edge,a,b,vid,'ACK',remote,dest,src_port,internal)
    return finish('TCP_ESTABLISHED','Handshake virtuale completato tramite DNAT',True)


def isolation_report(config):
    sim=Simulation(config);reports=[];remaining=MAX_CHECKS
    # ponytail: explicit endpoint pairs, bounded total work; not exhaustive over all ports.
    for r in sim.c.get('isolation',[]):
        if not r.get('enabled',True):continue
        def hosts(v):return [n for n in sim.nodes.values() if n.get('kind') in ('client','server','wifi_client') and numeric(n.get('vlan'))==v and n.get('enabled',True)]
        sources=hosts(r['src_vlan']);targets=hosts(r['dst_vlan']);count=len(sources)*len(targets);rows=[]
        if not count or count>remaining:
            reports.append(dict(id=r['id'],name=r['name'],status='inconclusive',reason='Nessun endpoint acceso' if not count else 'Limite di 64 coppie per esecuzione superato',checks=[]));continue
        remaining-=count
        for a in sources:
            for b in targets:
                out=sim.traffic(a['id'],b['id'],r['protocol'],r['port'],49152)
                # Static endpoints without a valid IP cannot prove an IP policy.
                for endpoint in (a,b):
                    if endpoint.get('ip')=='dhcp':continue
                    try:
                        addr=IPv4Address(endpoint.get('ip',''));sub=net(sim.vlans.get(numeric(endpoint.get('vlan')),{}).get('cidr'))
                        if not sub or addr not in sub or addr in (sub.network_address,sub.broadcast_address):raise ValueError('IP non valido')
                    except ValueError:out={'ok':False,'code':'ENDPOINT_IP_INVALID','reason':'Indirizzo IPv4 endpoint non valido'};break
                # A broken topology is not proof of a firewall isolation policy.
                status='pass' if out['ok']==(r['expect']=='allowed') else 'fail'
                if not out['ok'] and out['code']!='FIREWALL_DENY' and (r['expect']=='blocked' or out['code']=='ENDPOINT_IP_INVALID'):status='inconclusive'
                rows.append(dict(source=a['id'],target=b['id'],status=status,code=out['code'],reason=out['reason']))
        status='fail' if any(x['status']=='fail' for x in rows) else 'inconclusive' if any(x['status']=='inconclusive' for x in rows) else 'pass'
        reports.append(dict(id=r['id'],name=r['name'],status=status,reason=f'{count} coppie verificate',checks=rows))
    return {'reports':reports,'checked':MAX_CHECKS-remaining,'limit':MAX_CHECKS}
