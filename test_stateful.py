"""Synthetic TCP session tests. The virtual model never makes network calls."""
import copy
import struct
import unittest

from engine import normalize
from test_fixture import lab
DEFAULT=lab()
from stateful import flow
from virtual_capture import create_capture,pcap_bytes,_checksum

class StatefulTests(unittest.TestCase):
    def setUp(self):self.conf=normalize(copy.deepcopy(DEFAULT))

    def test_guest_wan_tcp_established_and_masquerade(self):
        r=flow(self.conf,'wifi','internet',443)
        self.assertTrue(r['ok'],r)
        self.assertEqual(r['code'],'TCP_ESTABLISHED')
        self.assertIn('ESTABLISHED',r['states'])
        self.assertEqual(r['nat']['type'],'masquerade')
        self.assertIn('10.231.44.',r['nat']['before'])
        self.assertEqual(r['nat']['after'].split(':')[0],'203.0.113.2')
        self.assertTrue(any(e['phase']=='SYN-ACK' and e['link'] for e in r['steps']))

    def test_firewall_denies_new_no_reply(self):
        r=flow(self.conf,'pc','internet',443)
        self.assertEqual(r['code'],'FIREWALL_DENY')
        self.assertFalse(r['ok'])
        self.assertFalse(any(e['phase']=='SYN-ACK' for e in r['steps']))
        self.assertNotIn('ESTABLISHED',r['states'])

    def test_explicit_established_return_deny(self):
        self.conf['rules'].insert(0,{'id':'deny-return','name':'Blocca return','chain':'forward',
            'src_vlan':'internet','dst_vlan':406,'action':'deny','protocol':'tcp',
            'port':'*','src_port':'*','conn_state':'established','enabled':True})
        r=flow(self.conf,'wifi','internet',443)
        self.assertEqual(r['code'],'RETURN_FIREWALL_DENY')
        self.assertFalse(any(e['phase']=='SYN-ACK' for e in r['steps']))

    def test_closed_virtual_service(self):
        self.conf['rules'].insert(0,{'id':'allow-20-70','src_vlan':284,'dst_vlan':395,'protocol':'tcp',
            'action':'allow','port':'443','enabled':True})
        dest=next(n for n in self.conf['nodes'] if n['id']=='web')
        dest['services_tcp']=[22,80]
        r=flow(self.conf,'pc','web',443)
        self.assertEqual(r['code'],'SERVICE_CLOSED')
        self.assertFalse(r['ok'])

    def test_open_virtual_service(self):
        self.conf['rules'].insert(0,{'id':'allow-20-70','src_vlan':284,'dst_vlan':395,'protocol':'tcp',
            'action':'allow','port':'443','enabled':True})
        next(n for n in self.conf['nodes'] if n['id']=='web')['services_tcp']=[443]
        r=flow(self.conf,'pc','web',443)
        self.assertEqual(r['code'],'TCP_ESTABLISHED')
        self.assertIsNone(r['nat'])

    def test_pcap_bidirectional_flags_and_checksums(self):
        capture=create_capture(self.conf,{'source':'wifi','target':'internet','method':'traffic','protocol':'tcp','port':443},now=1760000000)
        flags={x['tcp_flags'] for x in capture['packets']}
        self.assertIn('SYN',flags)
        self.assertIn('SYN-ACK',flags)
        self.assertIn('ACK',flags)
        reverse=next(x for x in capture['packets'] if x['tcp_flags']=='SYN-ACK')
        self.assertEqual(reverse['dst_port'],49152)
        self.assertEqual(reverse['src_port'],443)
        self.assertIn('nat',reverse)
        data=bytes.fromhex(reverse['hex'])
        offset=18 if data[12:14]==b'\x81\x00' else 14
        self.assertEqual(_checksum(data[offset:offset+20]),0)
        self.assertEqual(pcap_bytes(capture)[:4],b'\xd4\xc3\xb2\xa1')

    def test_no_mutation_of_source(self):
        before=copy.deepcopy(self.conf)
        flow(self.conf,'wifi','internet',443)
        self.assertEqual(before,self.conf)

    def test_invalid_ports_rejected(self):
        for bad in (0,65536,-1):
            with self.assertRaises(ValueError):flow(self.conf,'wifi','internet',bad)

if __name__=='__main__':unittest.main()
