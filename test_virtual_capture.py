from test_fixture import lab
"""v0.9: synthetic PCAP correctness + authenticated per-project capture APIs."""
import http.client
import json
import os
import struct
import tempfile
import threading
import unittest
from pathlib import Path

sandbox=tempfile.TemporaryDirectory(prefix='networklab_v09_')
os.environ['NETWORK_LAB_DATA_DIR']=sandbox.name
import authdb
import server
from engine import normalize
from virtual_capture import create_capture,pcap_bytes,packet_filter,_checksum


class FrameTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.cfg=normalize(lab())

    def test_tcp_and_vlan_tag(self):
        cap=create_capture(self.cfg,{'source':'pc','target':'internet','method':'traffic','protocol':'tcp','port':443},now=1750000000)
        self.assertGreater(len(cap['packets']),0)
        self.assertEqual(cap['result']['code'],'FIREWALL_DENY')
        self.assertTrue(any(p['tagged'] for p in cap['packets']))
        tagged=next(p for p in cap['packets'] if p['tagged'])
        raw=bytes.fromhex(tagged['hex'])
        self.assertEqual(raw[12:14],b'\x81\x00')
        self.assertEqual(int.from_bytes(raw[14:16],'big')&0xfff,284)
        self.assertEqual(raw[16:18],b'\x08\x00')
        self.assertEqual(_checksum(raw[18:38]),0)
        self.assertEqual(tagged['dst_port'],443)
        self.assertTrue(all(p['phase']!='FIREWALL' for p in cap['packets']))

    def test_dhcp_dora_and_valid_pcap(self):
        cap=create_capture(self.cfg,{'source':'pc','target':'router','method':'dhcp','protocol':'udp','port':67},now=1750000000)
        phases={p['phase'] for p in cap['packets']}
        self.assertTrue({'DISCOVER','OFFER','REQUEST','ACK'} <= phases)
        buf=pcap_bytes(cap)
        self.assertEqual(buf[:4],b'\xd4\xc3\xb2\xa1')
        self.assertEqual(struct.unpack('<I',buf[20:24])[0],1)
        ptr=24
        for item in cap['packets']:
            ts_s,ts_us,inc,orig=struct.unpack('<IIII',buf[ptr:ptr+16]);ptr+=16
            self.assertEqual(inc,len(bytes.fromhex(item['hex'])))
            self.assertEqual(orig,inc)
            ptr+=inc
        self.assertEqual(ptr,len(buf))

    def test_dns_synthetic_and_filter(self):
        cap=create_capture(self.cfg,{'source':'wifi','target':'internet','method':'dns','protocol':'udp','port':53})
        self.assertTrue(cap['packets'])
        self.assertTrue(all(p['protocol']=='DNS' and p['dst_port']==53 for p in cap['packets']))
        self.assertEqual(len(packet_filter(cap['packets'],protocol='DNS',port=53)),len(cap['packets']))
        self.assertEqual(packet_filter(cap['packets'],protocol='TCP'),[])
        self.assertTrue(any(b'example\x07invalid' in bytes.fromhex(p['hex']) for p in cap['packets']))

    def test_invalid_and_no_network(self):
        for req in ({'source':'bad'},{'source':'pc','protocol':'ftp'}, {'source':'pc','port':99999}):
            with self.assertRaises(ValueError):create_capture(self.cfg,req)
        before=json.dumps(self.cfg,sort_keys=True)
        create_capture(self.cfg,{'source':'pc','target':'web'})
        self.assertEqual(json.dumps(self.cfg,sort_keys=True),before)

class CaptureAPITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        authdb.DATA=Path(sandbox.name)
        authdb.DB=authdb.DATA/'network_lab.sqlite3'
        authdb.init_db()
        authdb.add_user('owner09','secure-password-owner09')
        authdb.add_user('reader09','secure-password-reader09')
        authdb.add_user('outsider09','secure-password-outsider09')
        cls.pid=authdb.create_project(1,'Project 09',normalize(lab()))
        cls.http=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler)
        server.PORT=cls.http.server_port
        cls.thread=threading.Thread(target=cls.http.serve_forever,daemon=True);cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown();cls.http.server_close();cls.thread.join(timeout=3)
        sandbox.cleanup()

    def request(self,method,path,body=None,cookie='',csrf=''):
        conn=http.client.HTTPConnection('127.0.0.1',self.http.server_port,timeout=4)
        headers={'Host':f'127.0.0.1:{self.http.server_port}'}
        if cookie:headers['Cookie']='network_lab_session='+cookie
        if csrf:headers['X-CSRF-Token']=csrf
        payload=json.dumps(body).encode() if body is not None else None
        if payload is not None:headers['Content-Type']='application/json'
        conn.request(method,path,payload,headers);res=conn.getresponse();raw=res.read();content=res.getheader('Content-Type','')
        data=json.loads(raw) if content.startswith('application/json') else raw
        response=(res.status,data,res.getheader('Set-Cookie'),content)
        conn.close();return response

    def login(self,user,password):
        status,data,cookie,_=self.request('POST','/api/login',{'username':user,'password':password})
        self.assertEqual(status,200)
        return cookie.split(';',1)[0].split('=',1)[1],data['csrf']

    def test_auth_capture_and_project_isolation(self):
        owner,cs=self.login('owner09','secure-password-owner09')
        viewer,vs=self.login('reader09','secure-password-reader09')
        outsider,os=self.login('outsider09','secure-password-outsider09')
        self.assertEqual(self.request('GET','/api/captures')[0],401)
        self.assertEqual(self.request('GET','/api/captures',cookie=outsider)[0],404)
        self.assertEqual(self.request('POST','/api/capture/create',{'source':'pc'},owner,'invalid')[0],403)
        data=self.request('POST','/api/capture/create',{'source':'pc','target':'internet','method':'traffic','protocol':'tcp','port':443,'label':'test'},owner,cs)
        self.assertEqual(data[0],200,data[1])
        ident=data[1]['id']
        self.assertGreater(data[1]['count'],0)
        self.assertEqual(self.request('GET',f'/api/capture?id={ident}',cookie=outsider)[0],404)
        self.assertEqual(self.request('GET',f'/api/capture/pcap?id={ident}',cookie=outsider)[0],404)
        project=authdb.project_access(self.pid,1)
        authdb.share(project,'reader09','viewer')
        self.assertEqual(self.request('POST','/api/project/switch',{'id':self.pid},viewer,vs)[0],200)
        self.assertEqual(self.request('GET',f'/api/capture?id={ident}',cookie=viewer)[0],200)
        self.assertEqual(self.request('POST','/api/capture/create',{'source':'pc'},viewer,vs)[0],403)
        self.assertEqual(self.request('POST','/api/capture/delete',{'id':ident},viewer,vs)[0],403)
        result=self.request('POST','/api/capture/filter',{'id':ident,'protocol':'TCP'},viewer,vs)
        self.assertEqual(result[0],200)
        self.assertGreater(result[1]['count'],0)
        pcap=self.request('GET',f'/api/capture/pcap?id={ident}',cookie=viewer)
        self.assertEqual(pcap[0],200)
        self.assertEqual(pcap[1][:4],b'\xd4\xc3\xb2\xa1')
        self.assertEqual(self.request('POST','/api/capture/delete',{'id':ident},owner,cs)[0],200)
        self.assertEqual(self.request('GET',f'/api/capture?id={ident}',cookie=owner)[0],404)

    def test_dnat_and_isolation_permissions(self):
        owner,cs=self.login('owner09','secure-password-owner09')
        reader,rs=self.login('reader09','secure-password-reader09')
        outsider,os=self.login('outsider09','secure-password-outsider09')
        self.assertEqual(self.request('POST','/api/inbound',{'port':8443})[0],401)
        self.assertEqual(self.request('POST','/api/isolation',{},outsider,os)[0],404)
        self.assertEqual(self.request('POST','/api/inbound',{'port':8443},owner,'wrong')[0],403)
        status,config,_,_=self.request('GET','/api/config',cookie=owner)
        self.assertEqual(status,200)
        config['forwards']=[dict(id='dn1',name='HTTPS',external_port=8443,internal_port=443,target='web',enabled=True)]
        config['isolation']=[dict(id='iso1',name='Guest',src_vlan=406,dst_vlan=395,protocol='tcp',port=443,expect='blocked',enabled=True)]
        config['rules'].insert(0,dict(id='allowwan',src_vlan='internet',dst_vlan=395,protocol='tcp',port='443',action='allow'))
        next(n for n in config['nodes'] if n['id']=='web')['services_tcp']=[443]
        self.assertEqual(self.request('POST','/api/save',config,owner,cs)[0],200)
        authdb.share(authdb.project_access(self.pid,1),'reader09','viewer')
        self.assertEqual(self.request('POST','/api/project/switch',{'id':self.pid},reader,rs)[0],200)
        self.assertEqual(self.request('POST','/api/inbound',{'port':8443},reader,rs)[1]['code'],'TCP_ESTABLISHED')
        self.assertEqual(self.request('POST','/api/isolation',{},reader,rs)[1]['reports'][0]['status'],'pass')
        req=dict(source='wan',target='internet',method='dnat',protocol='tcp',port=8443)
        self.assertEqual(self.request('POST','/api/capture/create',req,reader,rs)[0],403)
        status,result,_,_=self.request('POST','/api/capture/create',req,owner,cs)
        self.assertEqual(status,200,result)
        self.assertTrue(result['result']['ok'])
        self.assertEqual(self.request('GET',f'/api/capture/pcap?id={result["id"]}',cookie=reader)[0],200)

    def test_frontend_asset_and_version(self):
        owner,_=self.login('owner09','secure-password-owner09')
        self.assertEqual(self.request('GET','/api/version')[1]['version'],'0.12.1')
        self.assertEqual(self.request('GET','/virtual_wireshark.js',cookie=owner)[0],200)
        self.assertEqual(self.request('GET','/virtual_wireshark.js')[0],302)
        self.assertEqual(self.request('GET','/api/healthz')[1]['mode'],'loopback-only')

if __name__=='__main__':unittest.main()
