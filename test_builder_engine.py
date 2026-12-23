"""Validate actual frontend-generated configurations with the unchanged engine."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from engine import normalize,validate,health_report,diag
from stateful import flow

@unittest.skipUnless(shutil.which('node'),'Node.js required for frontend generator tests only')
class BuilderEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as folder:
            output=Path(folder)/'configs.json'
            subprocess.run(['node',str(Path(__file__).with_name('test_builder_import.cjs')),str(output)],check=True,capture_output=True,text=True)
            cls.configs={name:normalize(config) for name,config in json.loads(output.read_text()).items()}

    def test_all_presets_health(self):
        for name,config in self.configs.items():
            with self.subTest(name=name):
                self.assertEqual(validate(config),[])
                report=health_report(config)
                for key in ['count_dhcp_failed','count_gateway_failed','count_static_errors']:
                    self.assertEqual(report[key],0,report)

    def test_endpoint_traffic_and_handshake(self):
        for name,config in self.configs.items():
            for node in config['nodes']:
                if node['kind'] not in ['client','server','wifi_client']:
                    continue
                with self.subTest(preset=name,node=node['id']):
                    self.assertEqual(diag(config,node['id'],'internet','tcp',443)['ok'],config['wan'])
                    if config['wan']:
                        self.assertTrue(flow(config,node['id'],'internet',443)['ok'])

    def test_vlan_separation(self):
        for name in ['segmented','open','offline']:
            with self.subTest(name=name):
                result=diag(self.configs[name],'client-202-1','server-404-1','tcp',443)
                self.assertEqual(result['ok'],name!='segmented',result)

if __name__=='__main__':unittest.main()
