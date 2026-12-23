"""Synthetic Ethernet capture generator. Pure computation; NO sockets or live capture.

Generated PCAP bytes are structurally valid, but frames do not reflect physical
interfaces, timings, true device software, or an executed TCP state machine.
"""
from __future__ import annotations
import hashlib
import ipaddress
import json
import struct
from datetime import datetime, timezone
from tracer import packet_trace, mock_mac
from stateful import flow as stateful_flow
from policies import inbound

MAX_PACKETS = 400
MAX_BYTES = 850_000


def _checksum(raw):
    if len(raw) & 1: raw += b'\0'
    words=struct.unpack('!%dH' % (len(raw)//2),raw)
    s=sum(words)
    while s>>16:s=(s&0xffff)+(s>>16)
    return (~s)&0xffff


def _mac_bytes(text):
    return bytes.fromhex(text.replace(':',''))


def _v4(ip):
    try:
        address=ipaddress.ip_address(ip)
        return address.packed if address.version==4 else None
    except ValueError:return None


def _ip(node,idx=0):
    raw=str(node.get('ip',''))
    if raw=='dhcp' or not _v4(raw):
        # Reserved RFC 5737 documentation range for synthetic nonconfigured addresses.
        return '198.51.100.'+str(10+(idx%200))
    return raw


def _ipv4(src,dst,proto,payload,ident):
    sh=_v4(src) or _v4('198.51.100.10')
    dh=_v4(dst) or _v4('203.0.113.10')
    hdr=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(payload),ident&65535,0,64,proto,0,sh,dh)
    checksum=_checksum(hdr)
    hdr=hdr[:10]+struct.pack('!H',checksum)+hdr[12:]
    return hdr+payload


def _udp(src,dst,sport,dport,payload):
    header=struct.pack('!HHHH',sport,dport,8+len(payload),0)
    pseudo=(_v4(src) or _v4('198.51.100.10'))+(_v4(dst) or _v4('203.0.113.10'))+struct.pack('!BBH',0,17,len(header)+len(payload))
    c=_checksum(pseudo+header+payload)
    return struct.pack('!HHHH',sport,dport,8+len(payload),c or 65535)+payload


def _tcp(src,dst,sport,dport,ident,flags=0x02,seq_ack=None):
    # Illustrative TCP handshake flags from the virtual state machine.
    sequence,ack=seq_ack or ((1000+ident)&0xffffffff,0)
    header=struct.pack('!HHIIHHHH',sport,dport,sequence,ack,(5<<12)|flags,65535,0,0)
    pseudo=(_v4(src) or _v4('198.51.100.10'))+(_v4(dst) or _v4('203.0.113.10'))+struct.pack('!BBH',0,6,len(header))
    checksum=_checksum(pseudo+header)
    return header[:16]+struct.pack('!H',checksum)+header[18:]


def _icmp(ident):
    payload=struct.pack('!HH',ident&65535,1)+b'NETWORK-LAB-SYNTHETIC'
    header=struct.pack('!BBH',8,0,0)+payload
    return header[:2]+struct.pack('!H',_checksum(header))+header[4:]


def _dns_query():
    # Wire-format DNS A query for synthetic example.invalid (RFC 2606).
    name=b''.join(bytes([len(v)])+v.encode('ascii') for v in 'example.invalid'.split('.'))+b'\0'
    return struct.pack('!HHHHHH',0x45a3,0x0100,1,0,0,0)+name+struct.pack('!HH',1,1)


def _dhcp_payload(client_mac,kind,ident):
    op=2 if kind in ('OFFER','ACK') else 1
    xid=0x4e4c0000+(ident&65535)
    # Fixed BOOTP 236 bytes + magic cookie + DHCP message type + END.
    fixed=struct.pack('!BBBBIHH4s4s4s4s',op,1,6,0,xid,0,0,b'\0'*4,b'\0'*4,b'\0'*4,b'\0'*4)
    fixed+=client_mac+b'\0'*10+b'\0'*64+b'\0'*128
    mt={'DISCOVER':1,'OFFER':2,'REQUEST':3,'ACK':5}.get(kind,1)
    return fixed+b'\x63\x82\x53\x63'+bytes([53,1,mt,255])


def _ether(srcmac,dstmac,etype,payload,vlan=None):
    hdr=dstmac+srcmac
    if vlan is not None and 1<=vlan<=4094:
        return hdr+struct.pack('!HHH',0x8100,vlan&4095,etype)+payload
    return hdr+struct.pack('!H',etype)+payload


def _arp(mac,src_ip,target_ip):
    smac=_mac_bytes(mac)
    data=struct.pack('!HHBBH',1,0x0800,6,4,1)+smac+(_v4(src_ip) or b'\0'*4)+b'\0'*6+(_v4(target_ip) or b'\0'*4)
    return _ether(smac,b'\xff'*6,0x0806,data)


def _packet_record(step,conf,request,seq,ts):
    nodes={str(n['id']):n for n in conf.get('nodes',[])}
    frm=str(step.get('meta',{}).get('from',''))
    to=str(step.get('meta',{}).get('to',''))
    if frm not in nodes or to not in nodes:return None
    vid=step.get('vlan')
    vlan=int(vid) if isinstance(vid,int) or (isinstance(vid,str) and vid.isdigit()) else None
    outbound=step.get('meta',{}).get('egress','')
    tagged=vlan if outbound=='tagged' else None
    source=request['source'];target=request.get('target','internet')
    method=request.get('method','traffic');proto=request.get('protocol','tcp').lower()
    if method=='dnat':proto='tcp'
    if method=='dhcp':proto='dhcp'
    if method=='dns':proto='dns'
    if proto not in ('tcp','udp','icmp','dns','dhcp'):proto='tcp'
    client=nodes.get(source,{})
    source_ip=_ip(client,seq)
    dest_node=nodes.get(target,{})
    dest_ip=_ip(dest_node,seq+40) if dest_node else '203.0.113.10'
    srcmac=mock_mac(source)
    dstmac=mock_mac(target) if target in nodes else mock_mac('virtual-isp')
    phase=str(step.get('phase','')).upper()
    reply=step.get('meta',{}).get('direction')=='return'
    flags_name=str(step.get('meta',{}).get('tcp_flags','SYN'))
    tcp_flags={'SYN':0x02,'SYN-ACK':0x12,'ACK':0x10,'PSH-ACK':0x18,'FIN':0x01}.get(flags_name,0x02)
    dhcp_kind=phase if phase in ('DISCOVER','OFFER','REQUEST','ACK') else 'DISCOVER'
    if proto=='dhcp':
        src_ip='0.0.0.0' if dhcp_kind in ('DISCOVER','REQUEST') else '192.0.2.1'
        dst_ip='255.255.255.255'
        sport,dport=(68,67) if dhcp_kind in ('DISCOVER','REQUEST') else (67,68)
        smac=mock_mac(source) if dhcp_kind in ('DISCOVER','REQUEST') else mock_mac('dhcp-server')
        dstmac='ff:ff:ff:ff:ff:ff'
        payload=_udp(src_ip,dst_ip,sport,dport,_dhcp_payload(_mac_bytes(mock_mac(source)),dhcp_kind,seq))
        proto_id=17
        sport_out,dport_out=sport,dport
    elif proto=='dns':
        src_ip=source_ip;dst_ip=dest_ip
        sport_out,dport_out=int(request.get('src_port') or 53530),53
        payload=_udp(src_ip,dst_ip,sport_out,53,_dns_query());proto_id=17
    elif proto=='udp':
        src_ip=source_ip;dst_ip=dest_ip
        sport_out,dport_out=int(request.get('src_port') or 45000),int(request.get('port') or 443)
        payload=_udp(src_ip,dst_ip,sport_out,dport_out,b'NETWORK-LAB-VIRTUAL-UDP');proto_id=17
    elif proto=='icmp':
        src_ip=source_ip;dst_ip=dest_ip
        payload=_icmp(seq);proto_id=1;sport_out=dport_out=0
    else:
        src_ip=source_ip;dst_ip=dest_ip
        sport_out,dport_out=int(request.get('src_port') or 49152),int(request.get('port') or 443)
        if reply:
            src_ip,dst_ip=dst_ip,src_ip
            sport_out,dport_out=dport_out,sport_out
            srcmac,dstmac=dstmac,srcmac
        if step.get("meta",{}).get("wire_tuple"):
            src_ip,dst_ip,sport_out,dport_out=step["meta"]["wire_tuple"]
            srcmac,dstmac=mock_mac(frm),mock_mac(to)
        seq_ack={'SYN':(1000,0),'SYN-ACK':(5000,1001),'ACK':(1001,5001)}.get(flags_name) if method=='dnat' else None
        payload=_tcp(src_ip,dst_ip,sport_out,dport_out,seq,tcp_flags,seq_ack);proto_id=6
    wire=_ether(_mac_bytes(srcmac),_mac_bytes(dstmac),0x0800,_ipv4(src_ip,dst_ip,proto_id,payload,seq),tagged)
    # Store explicit semantic metadata; WireShark only sees the frame, not simulation logic.
    return {'number':seq,'time':round(ts,6),'source_node':frm,'target_node':to,'link':str(step['link']),
            'ports':step.get('ports',''),'vlan':vlan,'tagged':tagged is not None,
            'source_mac':srcmac,'target_mac':dstmac,'src_ip':src_ip,'dst_ip':dst_ip,
            'protocol':proto.upper(),'src_port':sport_out,'dst_port':dport_out,
            'length':len(wire),'phase':phase,'tcp_flags':flags_name if proto=='tcp' else '',
            'nat':step.get('meta',{}).get('nat'), 'summary':str(step.get('title',''))[:180],
            'hex':wire.hex()}


def create_capture(config,request,now=None):
    if not isinstance(request,dict):raise ValueError('Richiesta cattura non valida')
    source=request.get('source','')
    if not isinstance(source,str) or (source not in {str(x.get('id')) for x in config.get('nodes',[])} and not (source=='wan' and request.get('method')=='dnat')):raise ValueError('Sorgente non valida')
    method=request.get('method','traffic')
    if method not in ('traffic','dhcp','dns','dnat'):raise ValueError('Metodo non valido')
    if method=='dnat' and (source!='wan' or request.get('protocol','tcp')!='tcp' or request.get('target','internet')!='internet'):raise ValueError('La cattura DNAT richiede WAN e TCP')
    target=request.get('target','internet')
    if not isinstance(target,str) or (target!='internet' and target not in {str(x.get('id')) for x in config.get('nodes',[]) }):raise ValueError('Destinazione non valida')
    proto=request.get('protocol','tcp')
    if proto not in ('tcp','udp','icmp'):raise ValueError('Protocollo non valido')
    try:port=int(request.get('port',443));sport=int(request.get('src_port',0))
    except (ValueError,TypeError):raise ValueError('Porta non valida')
    if not 0<=port<=65535 or not 0<=sport<=65535:raise ValueError('Porta fuori intervallo')
    payload={'source':source,'target':target,'method':method,'protocol':proto,'port':port,'src_port':sport,'dst_ip':''}
    trace=inbound(config,port,sport) if method=='dnat' else stateful_flow(config,source,target,port,sport) if method=='traffic' and proto=='tcp' else packet_trace(config,source,target,method,proto,port,sport)
    now=now if now is not None else datetime.now(timezone.utc).timestamp()
    frames=[]
    for step in trace['steps']:
        if step.get('status')!='ok' or not step.get('link') or not step.get('meta',{}).get('from'):continue
        # Each permitted link traversal is a wire observation; status=fail is NEVER emitted.
        frame=_packet_record(step,config,payload,len(frames)+1,now+len(frames)*0.003)
        if frame:frames.append(frame)
        if len(frames)>=MAX_PACKETS:break
    if sum(len(f['hex'])//2 for f in frames)>MAX_BYTES:raise ValueError('Limite dimensione cattura superato')
    return {'format':'network-lab-synthetic-capture-v1','created_at':int(now),'request':payload,
            'result':{'ok':trace['ok'],'code':trace['code'],'reason':trace['reason'],'steps':len(trace['steps'])},
            'packets':frames,'notice':'DATI SINTETICI: non catturati, trasmessi o ricevuti da interfacce reali. PCAP con frame illustrativi, non emulazione completa.'}


def pcap_bytes(capture):
    out=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for item in capture['packets']:
        frame=bytes.fromhex(item['hex']);t=float(item['time']);sec=int(t);micros=round((t-sec)*1_000_000)
        if micros>=1_000_000:sec+=1;micros-=1_000_000
        out+=struct.pack('<IIII',sec,micros,len(frame),len(frame))+frame
    return bytes(out)


def packet_filter(packets,protocol='',vlan=None,node='',port=None,search='',link='',physical_port='',limit=400):
    results=[]
    for p in packets:
        if protocol and p['protocol'].lower()!=protocol.lower():continue
        if vlan not in (None,'') and p['vlan']!=int(vlan):continue
        if node and node not in (p['source_node'],p['target_node']):continue
        if link and p['link']!=link:continue
        if physical_port and physical_port not in p['ports'].replace('↔','→').split(' → '):continue
        if port not in (None,'') and int(port) not in (p['src_port'],p['dst_port']):continue
        if search and search.lower() not in (' '.join(str(p.get(k,'')) for k in ('src_ip','dst_ip','source_node','target_node','link','summary','phase'))).lower():continue
        results.append(p)
        if len(results)>=limit:break
    return results
