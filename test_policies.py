"""v0.11: pure virtual DNAT, PCAP address translation and isolation regressions."""
import copy
import struct
import unittest
from engine import normalize,validate
from test_fixture import lab
DEFAULT=lab()
from policies import inbound,isolation_report
from virtual_capture import create_capture,_checksum

class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.c=normalize(copy.deepcopy(DEFAULT))
        self.c['forwards']=[dict(id='dn1',name='HTTPS',external_port=8443,internal_port=443,target='web',enabled=True)]
        next(n for n in self.c['nodes'] if n['id']=='web')['services_tcp']=[443]
        self.allow=dict(id='allowwan',name='WAN to web',src_vlan='internet',dst_vlan=395,protocol='tcp',port='443',action='allow')
        self.c['isolation']=[dict(id='iso1',name='Guest vs servers',src_vlan=406,dst_vlan=395,protocol='tcp',port=443,expect='blocked',enabled=True)]

    def test_missing_and_disabled_dnat(self):
        self.assertEqual(inbound(self.c,1234)['code'],'DNAT_NO_MATCH')
        self.c['forwards'][0]['enabled']=False
        self.assertEqual(inbound(self.c,8443)['code'],'DNAT_NO_MATCH')

    def test_forward_dnat_requires_firewall(self):
        result=inbound(self.c,8443)
        self.assertEqual(result['code'],'FIREWALL_DENY')
        self.assertEqual([s['link'] for s in result['steps'] if s['link']],['wan-link'])
        self.c['rules'].insert(0,{**self.allow,'port':'8443'})
        self.assertEqual(inbound(self.c,8443)['code'],'FIREWALL_DENY')
        self.c['rules'][0]=self.allow
        self.assertTrue(inbound(self.c,8443)['ok'])

    def test_return_block_preserves_lan_frames(self):
        self.c['rules'][:0]=[self.allow,dict(id='return-drop',src_vlan=395,dst_vlan='internet',protocol='tcp',action='deny',conn_state='established')]
        r=inbound(self.c,8443)
        self.assertEqual(r['code'],'RETURN_FIREWALL_DENY')
        self.assertTrue(any(s['phase']=='SYN-ACK' and s['link'] and s['link']!='wan-link' for s in r['steps']))
        self.assertFalse(any(s['phase']=='SYN-ACK' and s['link']=='wan-link' for s in r['steps']))

    def test_service_and_wan_conditions(self):
        self.c['rules'].insert(0,self.allow)
        host=next(n for n in self.c['nodes'] if n['id']=='web')
        host['services_tcp']=[];self.assertEqual(inbound(self.c,8443)['code'],'SERVICE_CLOSED')
        del host['services_tcp'];self.assertEqual(inbound(self.c,8443)['code'],'SERVICE_UNVERIFIED')
        host['ip']='dhcp';self.assertEqual(inbound(self.c,8443)['code'],'TARGET_IP_INVALID')
        self.c['wan']=False;self.assertEqual(inbound(self.c,8443)['code'],'WAN_DOWN')

    def test_capture_translates_wire_bytes(self):
        self.c['rules'].insert(0,self.allow)
        cap=create_capture(self.c,dict(source='wan',target='internet',method='dnat',protocol='tcp',port=8443),now=1760000000)
        self.assertTrue(cap['result']['ok'])
        wan=next(p for p in cap['packets'] if p['link']=='wan-link' and p['phase']=='SYN')
        lan=next(p for p in cap['packets'] if p['link']!='wan-link' and p['phase']=='SYN')
        back=next(p for p in cap['packets'] if p['link']=='wan-link' and p['phase']=='SYN-ACK')
        self.assertEqual((wan['dst_ip'],wan['dst_port']),('203.0.113.2',8443))
        self.assertEqual((lan['dst_ip'],lan['dst_port']),('10.231.33.9',443))
        self.assertEqual((back['src_ip'],back['src_port']),('203.0.113.2',8443))
        for p in cap['packets']:
            raw=bytes.fromhex(p['hex']);offset=18 if p['tagged'] else 14;tcp=raw[offset+20:]
            self.assertEqual(_checksum(raw[offset:offset+20]),0)
            self.assertEqual(struct.unpack('!HH',tcp[:4]),(p['src_port'],p['dst_port']))
            self.assertEqual(_checksum(raw[offset+12:offset+20]+struct.pack('!BBH',0,6,len(tcp))+tcp),0)
        self.assertEqual(struct.unpack('!II',bytes.fromhex(back['hex'])[38:46]),(5000,1001))

    def test_isolation_detects_regression(self):
        a=isolation_report(self.c)['reports'][0]
        self.assertEqual(a['status'],'pass',a)
        self.c['rules'].insert(0,dict(id='oops',src_vlan=406,dst_vlan=395,protocol='tcp',port='443',action='allow'))
        self.assertEqual(isolation_report(self.c)['reports'][0]['status'],'fail')

    def test_isolation_missing_endpoint_and_link_failure(self):
        self.c['links']=[l for l in self.c['links'] if 'web' not in (l['a'],l['b'])]
        self.assertEqual(isolation_report(self.c)['reports'][0]['status'],'inconclusive')
        self.c['isolation'][0]['src_vlan']=4094
        self.assertEqual(isolation_report(self.c)['reports'][0]['status'],'inconclusive')

    def test_validation_and_legacy(self):
        self.assertEqual(validate(self.c),[])
        self.c['forwards'].append({**self.c['forwards'][0],'id':'dn2'})
        self.assertTrue(validate(self.c))
        self.c['forwards']=[];self.c['isolation'][0]['dst_vlan']=406;self.assertTrue(validate(self.c))
        self.assertEqual(validate(DEFAULT),[])

    def test_no_mutation(self):
        old=copy.deepcopy(self.c);inbound(self.c,8443);isolation_report(self.c);self.assertEqual(old,self.c)
