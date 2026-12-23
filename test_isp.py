import copy
import unittest
from engine import Simulation, diag, normalize, port_config
from test_fixture import lab
DEFAULT=lab()

class ISPTests(unittest.TestCase):
    def setUp(self):
        self.c=normalize(copy.deepcopy(DEFAULT))
    def test_default_isp_guest_internet(self):
        r=diag(self.c,'wifi','internet',method='traffic',protocol='tcp',port=443)
        self.assertEqual(r['code'],'TRAFFIC_OK',r)
        self.assertTrue(any('ISP dimostrativo' in x for x in r['trace']))
    def test_isp_service_offline(self):
        self.c['nodes'][-1]['service_up']=False
        self.assertEqual(diag(self.c,'wifi','internet','tcp',443)['code'],'ISP_SERVICE_DOWN')
    def test_wan_unplugged(self):
        self.c['links'][-1]['enabled']=False
        self.assertEqual(diag(self.c,'wifi','internet','tcp',443)['code'],'ISP_NO_UPLINK')
    def test_isp_port_speed_mismatch(self):
        isp=next(n for n in self.c['nodes'] if n['kind']=='isp')
        isp['ports']['uplink1']['speed']='100M'
        self.assertEqual(diag(self.c,'wifi','internet','tcp',443)['code'],'ISP_NO_UPLINK')
    def test_legacy_without_isp_retains_old_semantics(self):
        self.c['nodes']=[n for n in self.c['nodes'] if n['kind']!='isp']
        self.c['links']=[l for l in self.c['links'] if l['id']!='wan-link']
        self.assertEqual(diag(self.c,'wifi','internet','tcp',443)['code'],'TRAFFIC_OK')
    def test_fallback_to_secondary_isp(self):
        self.c['nodes'][-1]['service_up']=False
        self.c['nodes'].append({'id':'isp2','name':'Backup ISP','kind':'isp','vlan':1,'enabled':True,'service_up':True,'priority':2,'ports':{'wan2':port_config('access',173,medium='copper')}})
        router=next(n for n in self.c['nodes'] if n['kind']=='router')
        router['ports']['ether-wan2']=port_config('access',173,medium='copper')
        self.c['links'].append({'id':'wan2','a':'router','a_port':'ether-wan2','b':'isp2','b_port':'wan2','type':'copper','speed':'1G','enabled':True})
        r=diag(self.c,'wifi','internet','tcp',443)
        self.assertEqual(r['code'],'TRAFFIC_OK',r)
        self.assertTrue(any('Backup ISP' in s for s in r['trace']))
    def test_invalid_second_provider_does_not_forward_l2(self):
        self.c['links'].append({'id':'fake','a':'provider','a_port':'extra','b':'pc','b_port':'extra','type':'copper','speed':'1G','enabled':True})
        sim=Simulation(self.c)
        self.assertFalse(sim.path('pc','router',173)[0])

if __name__=='__main__':unittest.main()
