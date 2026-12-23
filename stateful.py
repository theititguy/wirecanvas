"""Bounded, deterministic *virtual* TCP handshake and NAT model.

No sockets, traffic transmission, OS networking, pcap capture, or hardware access.
Connection state exists for a single inspected flow, not across saved projects.
"""
from __future__ import annotations
import hashlib
import ipaddress
from engine import Simulation, diag, numeric
from tracer import packet_trace, Walkthrough


def _ip_for(sim, node_id):
    node=sim.nodes.get(node_id)
    if not node:return None
    ip=node.get('ip')
    if ip=='dhcp':
        lease=sim.dhcp(node_id)
        if not lease['ok']:return None
        return lease['details'].get('lease_preview')
    return ip


def _allowed_return(sim,source,target,src_vlan,dst_vlan,source_ip,destination_ip,sport,dport):
    """Established state permits return unless an explicit established rule blocks it.

    Existing (legacy) stateless forward rules are for NEW flow evaluation only.
    """
    import ipaddress as ipa
    for i,rule in enumerate(sim.c.get('rules',[]),1):
        if not rule.get('enabled',True) or rule.get('chain','forward')!='forward':continue
        state=str(rule.get('conn_state','')).lower().strip()
        if state not in ('established','related','established,related'):continue
        def vlan(r,actual):return str(r).lower() in ('*','any','') or str(r)==str(actual)
        if not vlan(rule.get('src_vlan','*'),src_vlan) or not vlan(rule.get('dst_vlan','*'),dst_vlan):continue
        if rule.get('protocol','any') not in ('any','*','tcp'):continue
        def cidr(rule_value,address):
            if str(rule_value or '*').lower() in ('*','any'):return True
            try:return ipaddress.ip_address(address) in ipa.ip_network(str(rule_value),strict=False)
            except (ValueError,TypeError):return False
        if not cidr(rule.get('src_ip','*'),source_ip) or not cidr(rule.get('dst_ip','*'),destination_ip):continue
        def port_match(pattern,value):
            x=str(pattern or '*').replace(' ','')
            if x in ('*','any',''):return True
            try:
                return any((int(a)<=value<=int(b) if '-' in k else int(k)==value) for k in x.split(',') for a,b in [k.split('-',1) if '-' in k else (k,k)])
            except ValueError:return False
        if not port_match(rule.get('port','*'),dport) or not port_match(rule.get('src_port','*'),sport):continue
        return rule.get('action','deny')=='allow',f'FIRST MATCH #{i}: {rule.get("name",rule.get("id"))}'
    return True,'Conntrack ESTABLISHED: risposta consentita (nessuna regola established esplicita)'


def flow(config,source,target='internet',port=443,src_port=0):
    """Generate a per-request TCP connection timeline with real topology rules.

    Traffic to a non-router host validates a declared virtual service only when
    its services_tcp field is present (missing field means UNVERIFIED).
    """
    port=int(port);src_port=int(src_port)
    if not 1<=port<=65535 or not 0<=src_port<=65535:raise ValueError('Porte TCP non valide')
    sim=Simulation(config)
    baseline=packet_trace(config,source,target,'traffic','tcp',port,src_port)
    events=[]
    def step(phase,title,status='info',node='',link='',vlan=None,ports='',meta=None):
        events.append({'index':len(events)+1,'phase':phase,'title':title,'description':title,'status':status,
                       'node':node,'link':link,'vlan':vlan,'ports':ports,'meta':meta or {}})
    for item in baseline.get('steps',[]):
        copy=dict(item);copy['index']=len(events)+1
        if copy.get('link') and copy.get('status')=='ok' and copy.get('meta',{}).get('from'):
            copy['phase']='SYN';copy['meta']={**copy['meta'],'tcp_flags':'SYN','direction':'outbound'}
        events.append(copy)
    result={'ok':False,'code':baseline['code'],'reason':baseline['reason']}
    if not baseline['ok']:
        step('DROP','SYN bloccato prima della destinazione','fail',source)
        return {'ok':False,'code':baseline['code'],'reason':baseline['reason'],'states':['NEW','DROPPED'], 'nat':None,'steps':events}
    node=sim.nodes.get(source)
    dst=sim.nodes.get(target) if target!='internet' else None
    sv=numeric(node.get('vlan',1))
    dv=numeric(dst.get('vlan',1)) if dst else None
    src_ip=_ip_for(sim,source) or '198.51.100.10'
    dst_ip=_ip_for(sim,target) if dst else '203.0.113.10'
    sport=src_port or (49152+(int(hashlib.sha256(source.encode()).hexdigest()[:4],16)%16384))
    nat=None
    if target=='internet':
        if not sim.c.get('nat',True):
            step('NAT','NAT disabilitato','fail');return {'ok':False,'code':'NAT_MISSING','reason':'NAT WAN virtuale disabilitato','states':['NEW','DROPPED'],'nat':None,'steps':events}
        providers=sorted((n for n in sim.nodes.values() if n.get('kind')=='isp' and n.get('enabled',True) and n.get('service_up',True)),key=lambda n:numeric(n.get('priority',100)))
        public_ip=next((n.get('public_ip') for n in providers if n.get('public_ip')), '203.0.113.2')
        try:ipaddress.IPv4Address(public_ip)
        except (ValueError,TypeError):public_ip='203.0.113.2'
        nat_port=40000+(int(hashlib.sha256((source+str(port)).encode()).hexdigest()[:4],16)%20000)
        nat={'type':'masquerade','before':f'{src_ip}:{sport}','after':f'{public_ip}:{nat_port}',
             'reply_before':f'203.0.113.10:{port} -> {public_ip}:{nat_port}',
             'reply_after':f'203.0.113.10:{port} -> {src_ip}:{sport}'}
        step('SNAT',f'Masquerade virtuale {nat["before"]} → {nat["after"]}','ok',node='router',meta={'nat':nat})
    if dst is not None and dst.get('kind') not in ('router','isp'):
        declared=dst.get('services_tcp',None)
        if declared is not None:
            open_ports={int(x) for x in declared if str(x).isdigit()}
            if port not in open_ports:
                step('RST','Servizio TCP virtuale non in ascolto sulla porta '+str(port),'fail',target)
                return {'ok':False,'code':'SERVICE_CLOSED','reason':'Servizio virtuale non in ascolto','states':['NEW','CLOSED'],'nat':nat,'steps':events}
    step('CONNTRACK','NEW: SYN in uscita osservato','ok',source)
    # Use the same virtual L2 routes as the baseline; reverse on its path.
    traversals=[e for e in baseline.get('steps',[]) if e.get('link') and e.get('status')=='ok' and e.get('meta',{}).get('from')]
    return_checks=(sv!=dv if dv is not None else True)
    if return_checks:
        if target=='internet':
            allowed,explanation=_allowed_return(sim,target,source,'internet',sv,'203.0.113.10',src_ip,port,sport)
        else:
            allowed,explanation=_allowed_return(sim,target,source,dv,sv,dst_ip,src_ip,port,sport)
    else:allowed,explanation=True,'Stessa VLAN: nessun firewall router attraversato'
    if not allowed:
        step('FIREWALL',f'SYN-ACK bloccato sul ritorno · {explanation}','fail','router')
        return {'ok':False,'code':'RETURN_FIREWALL_DENY','reason':'Il firewall nega la risposta ESTABLISHED','states':['NEW','SYN_SENT','DROPPED'],'nat':nat,'steps':events}
    # No fabricated successful path when a reverse edge vanished.
    for e in reversed(traversals):
        meta=e['meta'];events.append({'index':len(events)+1,'phase':'SYN-ACK',
            'title':'Risposta SYN-ACK su '+str(e['link']),'description':explanation,'status':'ok',
            'node':meta.get('from'),'link':e['link'],'vlan':e.get('vlan'),
            'ports':' ↔ '.join(reversed(str(e.get('ports','')).split(' → '))) if ' → ' in str(e.get('ports','')) else e.get('ports',''),
            'meta':{'from':meta.get('to'),'to':meta.get('from'),'egress':meta.get('egress'),
                    'tcp_flags':'SYN-ACK','direction':'return','nat':nat}})
    step('CONNTRACK','ESTABLISHED: SYN-ACK consentito; traduzione inversa NAT' if nat else 'ESTABLISHED: SYN-ACK consentito','ok','router',meta={'nat':nat})
    for e in traversals:
        meta=e['meta'];events.append({'index':len(events)+1,'phase':'ACK',
            'title':'ACK su '+str(e['link']),'description':'Conferma apertura connessione virtuale','status':'ok',
            'node':meta.get('to'),'link':e['link'],'vlan':e.get('vlan'),'ports':e.get('ports',''),
            'meta':{**meta,'tcp_flags':'ACK','direction':'outbound','nat':nat}})
    step('FIN','Chiusura sessione virtuale (semplificata)','ok',target)
    return {'ok':True,'code':'TCP_ESTABLISHED','reason':'Handshake TCP virtuale completato; nessuna socket reale verificata',
            'states':['NEW','SYN_SENT','SYN_RECEIVED','ESTABLISHED','CLOSED'],'nat':nat,'steps':events}
