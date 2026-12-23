"""v0.7 tests: read-only virtual faceplates (zero device/network integration)."""
import copy
import unittest
from engine import normalize, port_config
from test_fixture import lab
DEFAULT=lab()
from portpanel import port_panel


class FaceplateTests(unittest.TestCase):
    def setUp(self):
        self.cfg=normalize(copy.deepcopy(DEFAULT))

    def get(self, node='core', port=None):
        data=port_panel(self.cfg,node)
        return next(p for p in data['ports'] if p['name']==port) if port is not None else data

    def test_demo_connected_port(self):
        p=self.get('core','service')
        self.assertEqual(p['status'],'up')
        self.assertEqual(p['peer']['node_id'],'web')

    def test_free_port(self):
        sw=next(n for n in self.cfg['nodes'] if n['id']=='core')
        sw['ports']['48']=port_config()
        self.assertEqual(self.get('core','48')['status'],'free')

    def test_port_disabled(self):
        sw=next(n for n in self.cfg['nodes'] if n['id']=='core')
        sw['ports']['service']['enabled']=False
        self.assertEqual(self.get('core','service')['status'],'down')

    def test_cable_disabled(self):
        next(l for l in self.cfg['links'] if l['id']=='web-link')['enabled']=False
        self.assertEqual(self.get('core','service')['status'],'down')

    def test_remote_device_disabled(self):
        next(n for n in self.cfg['nodes'] if n['id']=='web')['enabled']=False
        self.assertEqual(self.get('core','service')['status'],'down')

    def test_vlan_mismatch(self):
        sw=next(n for n in self.cfg['nodes'] if n['id']=='core')
        sw['ports']['service']['pvid']=284
        self.assertEqual(self.get('core','service')['status'],'warning')

    def test_medium_mismatch(self):
        sw=next(n for n in self.cfg['nodes'] if n['id']=='core')
        sw['ports']['service']['medium']='fiber'
        self.assertEqual(self.get('core','service')['status'],'error')

    def test_speed_mismatch(self):
        sw=next(n for n in self.cfg['nodes'] if n['id']=='core')
        sw['ports']['service']['speed']='100M'
        self.assertEqual(self.get('core','service')['status'],'error')

    def test_double_occupancy(self):
        self.cfg['links'].append({'id':'duplicate', 'a':'core', 'a_port':'service', 'b':'pc', 'b_port':'second', 'type':'copper','speed':'1G','enabled':True})
        self.assertEqual(self.get('core','service')['status'],'error')

    def test_invalid_node(self):
        with self.assertRaisesRegex(ValueError,'inesistente'):
            self.get('not-there')

    def test_poe_budget(self):
        sw=next(n for n in self.cfg['nodes'] if n['id']=='core')
        sw['poe_budget_w']=20
        sw['ports']['service'].update(poe_mode='on',poe_power_w=25)
        data=self.get()
        self.assertTrue(data['poe']['over_budget'])
        self.assertEqual(data['poe']['configured_draw_w'],25)

    def test_normalize_preserves_extra_port_fields(self):
        sw=next(n for n in self.cfg['nodes'] if n['id']=='core')
        sw['ports']['service'].update(poe_mode='on',poe_power_w=13)
        converted=normalize(self.cfg)
        self.assertEqual(next(n for n in converted['nodes'] if n['id']=='core')['ports']['service']['poe_power_w'],13)

    def test_no_mutation(self):
        before=copy.deepcopy(self.cfg)
        self.get()
        self.assertEqual(self.cfg,before)

    def test_fiber_port_group(self):
        data=port_panel(self.cfg,'core')
        self.assertTrue(any(p['medium']=='fiber' for p in data['ports']))

if __name__=='__main__': unittest.main()
