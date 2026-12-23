"""Run with: py -3 -m unittest test_simulator.py -v (standard library only)."""
import copy
import unittest
import json
from pathlib import Path
from server import BLANK
from test_fixture import lab
DEFAULT=lab()
from engine import diag, audit, normalize, vlan_report, dhcp_report, health_report, Simulation, port_config

class NetworkLabTests(unittest.TestCase):
    def setUp(self):self.c=normalize(copy.deepcopy(DEFAULT))
    def evaluate(self,source='pc',target='internet',method='traffic',protocol='tcp',port=443):
        return diag(self.c,source,target,protocol,port,method)
    def test_dhcp_client(self):self.assertEqual(self.evaluate(method='dhcp')['code'],'DHCP_OK')
    def test_wifi_dhcp(self):self.assertEqual(self.evaluate(source='wifi',method='dhcp')['code'],'DHCP_OK')
    def test_guest_internet(self):self.assertTrue(self.evaluate(source='wifi')['ok'])
    def test_default_deny(self):self.assertEqual(self.evaluate(target='web')['code'],'FIREWALL_DENY')
    def test_new_fw_rule(self):
        self.c['rules'].insert(0,{'id':'allow-pc','name':'Allow PC web','src_vlan':284,'dst_vlan':395,'protocol':'tcp','src_ip':'*','dst_ip':'*','src_port':'*','port':'443','action':'allow','chain':'forward'})
        self.assertTrue(self.evaluate(target='web')['ok'])
        self.assertFalse(self.evaluate(target='web',port=80)['ok'])
    def test_firewall_order(self):
        self.c['rules'].insert(0,{'id':'denyall','name':'Deny all','src_vlan':'*','dst_vlan':'*','protocol':'any','src_ip':'*','dst_ip':'*','src_port':'*','port':'*','action':'deny','chain':'forward'})
        self.assertFalse(self.evaluate(source='wifi')['ok'])
    def test_wan_disabled(self):self.c['wan']=False;self.assertEqual(self.evaluate(source='wifi')['code'],'WAN_DOWN')
    def test_nat_disabled(self):self.c['nat']=False;self.assertEqual(self.evaluate(source='wifi')['code'],'NAT_MISSING')
    def test_client_access_pvid(self):
        port=next(n for n in self.c['nodes'] if n['id']=='pc')['ports']['eth0']
        port['pvid']=173
        r=self.evaluate(method='dhcp')
        self.assertEqual(r['code'],'DHCP_RELAY_PATH')
    def test_vlan_removed_trunk(self):
        core=next(x for x in self.c['nodes'] if x['id']=='core')
        port=core['ports']['uplink']
        port['tagged'].remove(284)
        self.assertEqual(self.evaluate(method='dhcp')['code'],'DHCP_RELAY_PATH')
    def test_tagged_native_mismatch(self):
        core=next(x for x in self.c['nodes'] if x['id']=='core')
        core['ports']['uplink']['pvid']=284
        r=self.evaluate(method='dhcp')
        self.assertFalse(r['ok']);self.assertTrue(any('tagged' in v for v in r['trace']))
    def test_copper_length_limit(self):
        next(l for l in self.c['links'] if l['id']=='client-link')['distance_m']=150
        self.assertEqual(self.evaluate(method='dhcp')['code'],'DHCP_RELAY_PATH')
    def test_dhcp_pool_exhausted(self):next(p for p in self.c['pools'] if p['vlan']==284)['used']=100;self.assertEqual(self.evaluate(method='dhcp')['code'],'DHCP_POOL_EXHAUSTED')
    def test_dhcp_relay_missing(self):next(p for p in self.c['pools'] if p['vlan']==284)['relay']='';self.assertEqual(self.evaluate(method='dhcp')['code'],'DHCP_RELAY_MISSING')
    def test_dhcp_snooping(self):
        core=next(x for x in self.c['nodes'] if x['id']=='core')
        core['dhcp_snooping']=True
        self.assertEqual(self.evaluate(method='dhcp')['code'],'DHCP_SNOOPING_DROP')
        core['ports']['uplink']['dhcp_trusted']=True
        self.assertEqual(self.evaluate(method='dhcp')['code'],'DHCP_OK')
    def test_wifi_ssid_wrong(self):
        wifi=next(x for x in self.c['nodes'] if x['id']=='wifi');wifi['ssid']='SSID-INESISTENTE'
        self.assertEqual(self.evaluate(source='wifi',method='dhcp')['code'],'DHCP_RELAY_PATH')
    def test_link_medium_mismatch(self):
        next(l for l in self.c['links'] if l['id']=='client-link')['type']='fiber'
        self.assertEqual(self.evaluate(method='dhcp')['code'],'DHCP_RELAY_PATH')
        self.assertTrue(any(x['code']=='LINK_NO_COMMON_VLAN' for x in audit(self.c)))
    def test_duplicate_ip(self):
        self.c['nodes'].append(dict(id='duplicate',name='Duplicate',kind='server',vlan=395,ip='10.231.33.9'))
        self.assertTrue(any(x['code']=='IP_DUPLICATE' for x in audit(self.c)))
    def test_vlan_report(self):
        r=vlan_report(self.c,284)
        self.assertEqual(r['vlan'],284)
        self.assertTrue(next(l for l in r['links'] if l['id']=='uplink')['ok'])
    def test_dhcp_report(self):
        r=dhcp_report(self.c)
        self.assertTrue(any(x['id']=='pc' and x['ok'] for x in r))
    def test_blank_project(self):
        blank=normalize(copy.deepcopy(BLANK))
        self.assertEqual(len(blank['nodes']),0)
        self.assertEqual(len(blank['vlans']),0)
        self.assertEqual(audit(blank)[0]['code'],'NO_STATIC_ISSUES')
    def test_legacy_upgrade(self):
        old=copy.deepcopy(DEFAULT)
        new=normalize(old)
        self.assertIn('a_port',new['links'][0]);self.assertEqual(new['version'],4)
        self.assertEqual(diag(new,'pc',method='dhcp')['code'],'DHCP_OK')

    def test_router_input_default_denies(self):
        self.assertEqual(self.evaluate(target='router',port=8291)['code'],'FIREWALL_INPUT_DENY')

    def test_router_input_allow_exact_tcp_port(self):
        self.c['rules'].insert(0,{'id':'rinput','name':'Router service','chain':'input','src_vlan':284,'dst_vlan':284,
            'src_ip':'*','dst_ip':'*','protocol':'tcp','src_port':'*','port':'8291','action':'allow','enabled':True})
        self.assertEqual(self.evaluate(target='router',port=8291)['code'],'ROUTER_INPUT_OK')
        self.assertEqual(self.evaluate(target='router',port=22)['code'],'FIREWALL_INPUT_DENY')

    def test_dhcp_distinct_address_previews(self):
        self.c['nodes'].append({'id':'pc2','name':'PC 2','kind':'client','vlan':284,'ip':'dhcp','enabled':True})
        sim=Simulation(self.c)
        plan,available=sim.lease_plan(284,sim.pool(284))
        self.assertNotEqual(plan['pc'],plan['pc2'])
        self.assertGreaterEqual(available,2)

    def test_dhcp_preview_does_not_take_static_ip(self):
        self.c['nodes'].append({'id':'static20','name':'IP statico','kind':'server','vlan':284,'ip':'10.231.22.100'})
        sim=Simulation(self.c)
        plan,available=sim.lease_plan(284,sim.pool(284))
        self.assertNotEqual(plan['pc'],'10.231.22.100')
        self.assertEqual(plan['pc'],'10.231.22.101')

    def test_managed_switch_gets_dhcp_then_fw_policy(self):
        result=self.evaluate(source='core',target='internet')
        self.assertEqual(result['code'],'FIREWALL_DENY')

    def test_health_report(self):
        report=health_report(self.c)
        self.assertTrue(report['count_nodes'] >= 5)
        row=next(n for n in report['nodes'] if n['id']=='pc')
        self.assertTrue(row['dhcp']['ok']);self.assertTrue(row['gateway_ok'])
        self.assertFalse(row['internet_ok']) # deny is an intentional policy

    def test_non_switch_cannot_forward_frames(self):
        self.c['nodes'].extend([
            {'id':'middle','name':'Middle PC','kind':'client','vlan':284,'ip':'10.231.22.60',
             'enabled':True,'ports':{'a':port_config('access',284),'b':port_config('access',284)}},
            {'id':'end','name':'End PC','kind':'client','vlan':284,'ip':'10.231.22.61',
             'enabled':True,'ports':{'a':port_config('access',284)}}])
        self.c['links'].extend([
            {'id':'link_a','a':'pc','a_port':'extra','b':'middle','b_port':'a','type':'copper','speed':'1G','enabled':True},
            {'id':'link_b','a':'middle','a_port':'b','b':'end','b_port':'a','type':'copper','speed':'1G','enabled':True}])
        next(n for n in self.c['nodes'] if n['id']=='pc')['ports']['extra']=port_config('access',284)
        sim=Simulation(self.c)
        self.assertFalse(sim.path('pc','end',284)[0])

    def test_sample_scenarios(self):
        examples=Path(__file__).parent/'examples'
        manifest=json.loads((examples/'manifest.json').read_text(encoding='utf8'))
        for item in manifest:
            with self.subTest(scenario=item['id']):
                cfg=json.loads((examples/(item['id']+'.json')).read_text(encoding='utf8'))
                result=diag(cfg,item['test_source'],item['test_target'],item['test_protocol'],item['test_port'],item['test_method'])
                self.assertEqual(result['code'],item['expected_code'])

if __name__=='__main__':unittest.main()
