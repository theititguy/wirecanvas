"""Explainable synthetic frame walkthrough for WireCanvas.

This module NEVER sends real packets, resolves DNS, assigns leases or inspects
interfaces. Only reconstructs steps from the logical configuration model.
"""
from __future__ import annotations
import hashlib
from collections import deque
from engine import Simulation, diag, numeric, port_mode


def mock_mac(identifier):
    b=bytearray(hashlib.sha256(str(identifier).encode('utf8')).digest()[:6])
    b[0]=(b[0]|2)&254   # locally administered unicast, synthetic
    return ':'.join(f'{x:02x}' for x in b)


class Walkthrough:
    def __init__(self,config):
        self.sim=Simulation(config)
        self.events=[]
        self.macs={}
        self.summary={}

    def emit(self,phase,title,description,status='ok',node='',link='',vlan=None,ports='',meta=None):
        if len(self.events)>=180:return
        self.events.append({'index':len(self.events)+1,'phase':phase,'title':title,'description':description,
                            'status':status,'node':node,'link':link,'vlan':vlan,'ports':ports,'meta':meta or {}})

    def node_label(self,nid):return self.sim.nodes.get(nid,{}).get('name',nid)

    def connection(self,left,right):
        for edge in self.sim.links:
            if (edge.get('a')==left and edge.get('b')==right) or (edge.get('b')==left and edge.get('a')==right):
                return edge
        return None

    def inspect_failure(self,src,dst,vid,phase):
        """Find the earliest broken edge of a physical candidate path, not any random fault.
        This does not require frames to pass the edge, and avoids router/end-host transit.
        """
        queue=deque([(src,[src])]);visited={src};physical=None
        while queue:
            here,route=queue.popleft()
            if here==dst:physical=route;break
            if here!=src and self.sim.nodes.get(here,{}).get('kind') in ('router','client','server','wifi_client'):continue
            for edge in self.sim.links:
                if edge.get('a')!=here and edge.get('b')!=here:continue
                nxt=edge['b'] if edge['a']==here else edge['a']
                if nxt not in visited:
                    visited.add(nxt);queue.append((nxt,route+[nxt]))
        if physical:
            for a,b in zip(physical,physical[1:]):
                edge=self.connection(a,b)
                if edge:
                    defect=self.sim.check_edge(edge,vid)
                    if defect:
                        self.emit(phase,'BLOCCO sul collegamento '+str(edge.get('id')),defect,'fail',a,str(edge.get('id')),vid,f"{edge.get('a_port')} ↔ {edge.get('b_port')}",{'from':a,'to':b})
                        return
            self.emit(phase,'Percorso alternativo non disponibile','Nessun percorso utilizzabile sulla VLAN richiesta, pur essendoci collegamenti fisici.','fail',src,vlan=vid)
        else:
            self.emit(phase,'Topologia fisica incompleta',f'Nessun concatenamento di link da {self.node_label(src)} a {self.node_label(dst)}.','fail',src,vlan=vid)

    def walk(self,src,dst,vid,phase,label,origin=None):
        path,_=self.sim.path(src,dst,vid)
        if path is None:
            self.inspect_failure(src,dst,vid,phase)
            return False
        self.emit(phase,label,f'VLAN {vid}: {self.node_label(src)} → {self.node_label(dst)}. MAC di prova (non reali).','ok',src,vlan=vid)
        if len(path)==1:return True
        sourcemac=mock_mac(origin or src)
        for a,b in zip(path,path[1:]):
            edge=self.connection(a,b)
            if edge is None:
                self.emit(phase,'Incoerenza collegamenti','Non è stato trovato un link per il percorso.','fail',a,vlan=vid)
                return False
            a_port=edge['a_port'] if edge['a']==a else edge['b_port']
            b_port=edge['b_port'] if edge['b']==b else edge['a_port']
            pa=self.sim.nodes[a]['ports'].get(str(a_port),{})
            pb=self.sim.nodes[b]['ports'].get(str(b_port),{})
            tag=port_mode(pa,vid)
            physical='Wi-Fi (astratto)' if edge.get('type')=='wifi' else ('fibra' if edge.get('type')=='fiber' else 'rame')
            desc=f"{self.node_label(a)}:{a_port} → {self.node_label(b)}:{b_port}, {physical} {edge.get('speed','')}; uscita {tag or 'SSID/VLAN'} VLAN {vid}."
            self.emit(phase,'Frame su '+str(edge['id']),desc,'ok',b,str(edge['id']),vid,f'{a_port} → {b_port}',{'from':a,'to':b,'egress':tag})
            if self.sim.nodes[b].get('kind')=='switch':
                self.macs.setdefault(b,{})[(vid,sourcemac)]=str(b_port)
                self.emit('MAC','MAC learning (modello)',f'{self.node_label(b)} impara {sourcemac} → porta {b_port} nella VLAN {vid}.','info',b,vlan=vid,ports=b_port)
        return True

    def stop(self,response,phase='ESITO'):
        if not any(e['status']=='fail' for e in self.events):
            self.emit(phase,'BLOCCATO · '+response['code'],response['reason'],'fail')
        return self.finish(response)

    def finish(self,response):
        self.summary=response
        tables=[{'switch':sid,'name':self.node_label(sid),'entries':[{'vlan':v,'mac':mac,'port':port} for (v,mac),port in sorted(entries.items())]}
                for sid,entries in sorted(self.macs.items())]
        return {'ok':response['ok'],'code':response['code'],'reason':response['reason'],
                'fix':response.get('fix',[]),'steps':self.events,'mac_tables':tables,
                'limitations':['Non vengono trasmessi pacchetti o assegnati lease reali.',
                               'MAC generati artificialmente; tabelle ricostruite dal solo percorso del test.',
                               'ARP, DHCP e DNS sono rappresentazioni logiche; nessun traffico broadcast reale.',
                               'Firewall e STP sono modelli semplificati, non RouterOS/RSTP fedeli.']}

    def dhcp(self,source):
        result=self.sim.dhcp(source)
        n=self.sim.nodes.get(source)
        if not n:return self.stop(result)
        vid=numeric(n.get('vlan',1))
        self.emit('CLIENT','Interfaccia DHCP',f'{self.node_label(source)} in VLAN {vid} richiede un IPv4 dinamico.','info',source,vlan=vid)
        pool=self.sim.pool(vid)
        if not pool:
            self.emit('SERVER','Nessun pool disponibile',f'Nessuno scope attivo sulla VLAN {vid}.','fail',source,vlan=vid)
            return self.finish(result)
        server=self.sim.nodes.get(str(pool.get('server','')))
        if not server or not server.get('enabled',True):
            self.emit('SERVER','Server non disponibile','DHCP server inesistente o spento.','fail',source,vlan=vid)
            return self.finish(result)
        sv=numeric(server.get('vlan',1))
        relay=self.sim.nodes.get(str(pool.get('relay',''))) if sv!=vid else None
        if sv!=vid and not relay:
            self.emit('RELAY','Relay mancante',f'Server DHCP nella VLAN {sv}, non raggiungibile con broadcast L2.','fail',source,vlan=vid)
            return self.finish(result)
        target=relay['id'] if relay else server['id']
        if not self.walk(source,target,vid,'DISCOVER','DHCP DISCOVER · UDP 68 → 67 · broadcast simulato'):
            return self.stop(result)
        if relay:
            if not self.walk(relay['id'],server['id'],sv,'RELAY','Relay inoltra richiesta al server · astratto'):
                return self.stop(result)
        if result['code'] in ('DHCP_POOL_EXHAUSTED','DHCP_RANGE_INVALID'):
            self.emit('POOL','IP non assegnabile',result['reason'],'fail',server['id'],vlan=vid)
            return self.finish(result)
        if not result['ok'] and result['code'] not in ('DHCP_SNOOPING_DROP',):
            return self.stop(result)
        if relay:
            self.emit('RELAY','Risposta del server al relay','Ritorno astratto del messaggio DHCP dal server al relay, non verifica firewall UDP 67.','info',relay['id'],vlan=sv)
        reply=self.sim.path(target,source,vid)[0]
        if reply is None:
            self.inspect_failure(target,source,vid,'OFFER')
            return self.stop(result)
        # Evaluate ingress DHCP snooping on the OFFER traversal as it passes each switch.
        self.emit('OFFER','DHCP OFFER · UDP 67 → 68',f'IP candidato: {result.get("details",{}).get("lease_preview","da pool")}.','info',target,vlan=vid)
        for a,b in zip(reply,reply[1:]):
            if not self.walk(a,b,vid,'OFFER','DHCP OFFER in transito',origin=target):
                return self.stop(result)
            switch=self.sim.nodes.get(b,{})
            if switch.get('kind')=='switch' and switch.get('dhcp_snooping',False):
                edge=self.connection(a,b)
                port=str(edge['a_port'] if edge['a']==b else edge['b_port'])
                trusted=switch.get('ports',{}).get(port,{}).get('dhcp_trusted',False)
                self.emit('SNOOPING','Ingresso OFFER su '+self.node_label(b)+':'+port,
                          'Trusted: OFFER ammesso.' if trusted else 'Untrusted: DHCP snooping scarta OFFER.',
                          'ok' if trusted else 'fail',b,str(edge['id']),vid,port)
                if not trusted:return self.finish(result)
        if result['ok']:
            if not self.walk(source,target,vid,'REQUEST','DHCP REQUEST · accetta IP offerto'):
                return self.stop(result)
            if not self.walk(target,source,vid,'ACK','DHCP ACK · conferma lease virtuale'):
                return self.stop(result)
            self.emit('FINE','DHCP simulato completato',f"IP teorico {result['details'].get('lease_preview')}. Nessun lease effettivo memorizzato.",'ok',source,vlan=vid)
        return self.finish(result)

    def traffic(self,source,target,protocol='tcp',port=443,src_port=0,dst_ip='',method='traffic'):
        if method=='dns':
            protocol='udp';port=53
        original=diag(self.sim.c,source,target,protocol,port,'traffic',src_port,dst_ip)
        node=self.sim.nodes.get(source)
        if not node:return self.stop(original)
        sv=numeric(node.get('vlan',1))
        if node.get('ip')=='dhcp':
            lease=self.sim.dhcp(source)
            self.emit('IP','Controllo preliminare IP via DHCP',f"{lease['code']}: {lease['reason']}",'ok' if lease['ok'] else 'fail',source,vlan=sv)
            if not lease['ok']:return self.finish(original)
        dst=self.sim.nodes.get(target) if target!='internet' else None
        if dst is not None and dst.get('ip')=='dhcp':
            other=self.sim.dhcp(target)
            self.emit('IP','Controllo DHCP del destinatario',f'{other["code"]}: {other["reason"]}','ok' if other['ok'] else 'fail',target,vlan=numeric(dst.get('vlan',1)))
            if not other['ok']:return self.finish(original)
        if not original['ok'] and original['code'] in ('SOURCE_OFF','VLAN_MISSING','SOURCE_IP_INVALID','TARGET_OFF','TARGET_MISSING','GATEWAY_DISABLED','GATEWAY_INVALID','ROUTER_MISSING'):
            return self.stop(original,'CONFIG')
        same=bool(dst and dst.get('kind')!='router' and numeric(dst.get('vlan',1))==sv)
        destination=target if same else next((n['id'] for n in self.sim.nodes.values() if n.get('kind')=='router' and n.get('enabled',True)),None)
        if not destination:return self.stop(original,'GATEWAY')
        self.emit('ARP','Risoluzione MAC teorica',f"ARP per {'destinazione sulla stessa VLAN' if same else 'gateway della VLAN '+str(sv)}. Nessuna richiesta ARP reale.",'info',source,vlan=sv)
        if not self.walk(source,destination,sv,'L2','Invio frame Ethernet alla destinazione L2'):
            return self.stop(original)
        if same:
            self.emit('DELIVERY','Consegna su stessa VLAN','Il percorso L2 è valido; non si controllano servizi e firewall host.','ok',target,vlan=sv)
            return self.finish(original)
        self.emit('ROUTING','Ingresso nel router virtuale',f'IPv4 {protocol.upper()} · porta destinazione {port}.','info',destination,vlan=sv)
        chain='input' if dst and dst.get('kind')=='router' else 'forward'
        # Firewall decision is from the existing engine to avoid contradictory logic.
        matched=[line for line in original.get('trace',[]) if line.startswith('Firewall ')]
        statement=matched[-1] if matched else 'Firewall non raggiunto nel modello'
        blocked=original['code'] in ('FIREWALL_DENY','FIREWALL_INPUT_DENY')
        # For an inter-VLAN forwarding decision, first prove the destination-side
        # VLAN path is possible, but do NOT display a forwarded frame before ACL.
        dv=numeric(dst.get('vlan',1)) if dst and dst.get('kind')!='router' else None
        if dv is not None and not self.sim.path(destination,target,dv)[0]:
            self.inspect_failure(destination,target,dv,'ROUTING')
            return self.stop(original)
        self.emit('FIREWALL',f'Chain {chain.upper()} · prima corrispondenza',statement,'fail' if blocked else 'ok',destination,vlan=sv)
        if blocked:return self.finish(original)
        if dv is not None and not self.walk(destination,target,dv,'L3','ARP e inoltro router → destinazione'):
            return self.stop(original)
        if target=='internet':
            if not self.sim.c.get('wan',True):
                self.emit('WAN','Uplink WAN spento','La configurazione virtuale della WAN è disabilitata.','fail',destination)
            elif not self.sim.c.get('nat',True):
                self.emit('NAT','NAT non disponibile','Il laboratorio prevede NAT per uscita Internet.','fail',destination)
            else:
                self.emit('NAT/WAN','Uscita verso Internet (teorica)','NAT logico e WAN consentiti; endpoint remoto, DNS e pacchetti reali non controllati.','ok',destination)
        elif original['ok']:
            self.emit('CONSEGNA','Pacchetto ammissibile nel modello',f'{self.node_label(target)} raggiungibile per {protocol.upper()} {port}; risposta e servizio applicativo non verificati.','ok',target)
        if not original['ok'] and not any(x['status']=='fail' for x in self.events):return self.stop(original)
        return self.finish(original)


def packet_trace(cfg,source,target='internet',method='traffic',protocol='tcp',port=443,src_port=0,dst_ip=''):
    s=Walkthrough(cfg)
    if method=='dhcp':return s.dhcp(source)
    if method not in ('traffic','dns'):return {'ok':False,'code':'INVALID_METHOD','reason':'Metodo non valido','steps':[],'fix':[],'mac_tables':[],'limitations':[]}
    return s.traffic(source,target,protocol,numeric(port),numeric(src_port),dst_ip,method)
