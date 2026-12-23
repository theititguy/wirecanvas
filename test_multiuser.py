"""v0.8 regression: real local HTTP requests and SQLite permissions; no external traffic."""
import copy
import http.client
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

sandbox=tempfile.TemporaryDirectory(prefix='networklab_auth_test_')
os.environ['NETWORK_LAB_DATA_DIR']=sandbox.name
import authdb
import server


class MultiuserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        authdb.DATA=Path(sandbox.name)
        authdb.DB=authdb.DATA/'network_lab.sqlite3'
        authdb.init_db()
        authdb.add_user('adminlab','secure-test-admin-password',admin=True)
        authdb.add_user('alice','secure-test-alice-password')
        authdb.add_user('bob','secure-test-bob-password')
        authdb.add_user('charlie','secure-test-charlie-password')
        server.seed_project()
        cls.http=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler)
        server.PORT=cls.http.server_port
        cls.thread=threading.Thread(target=cls.http.serve_forever,daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown();cls.http.server_close();cls.thread.join(timeout=3)
        sandbox.cleanup()

    def request(self,method,path,body=None,cookie=None,csrf=None,origin=None,host=None):
        conn=http.client.HTTPConnection('127.0.0.1',self.http.server_port,timeout=3)
        headers={'Host':host or f'127.0.0.1:{self.http.server_port}'}
        if cookie:headers['Cookie']='network_lab_session='+cookie
        if csrf:headers['X-CSRF-Token']=csrf
        if origin:headers['Origin']=origin
        payload=json.dumps(body).encode() if body is not None else None
        if payload is not None:headers['Content-Type']='application/json'
        conn.request(method,path,body=payload,headers=headers)
        response=conn.getresponse();raw=response.read()
        data=json.loads(raw) if response.getheader('Content-Type','').startswith('application/json') else raw
        out=(response.status,data,response.getheader('Set-Cookie'))
        conn.close();return out

    def login(self,username,password):
        status,data,cookie=self.request('POST','/api/login',{'username':username,'password':password})
        self.assertEqual(status,200,data)
        return cookie.split(';',1)[0].split('=',1)[1],data['csrf']

    def test_01_unauthenticated_blocks(self):
        self.assertEqual(self.request('GET','/api/config')[0],401)
        self.assertEqual(self.request('POST','/api/save',{})[0],401)
        self.assertEqual(self.request('GET','/')[0],302)
        self.assertEqual(self.request('GET','/login')[0],200)
        self.assertEqual(self.request('GET','/login.js')[0],200)
        self.assertEqual(self.request('GET','/api/healthz')[0],200)
        self.assertEqual(self.request('GET','/login',host='evil.test')[0],403)

    def test_02_login_and_separation(self):
        admin,token=self.login('adminlab','secure-test-admin-password')
        alice,alice_csrf=self.login('alice','secure-test-alice-password')
        bob,bob_csrf=self.login('bob','secure-test-bob-password')
        status,data,_=self.request('GET','/api/session',cookie=alice)
        self.assertEqual(status,200)
        self.assertIsNone(data['project'])
        self.assertEqual(self.request('GET','/api/config',cookie=alice)[0],404)
        self.assertEqual(self.request('POST','/api/project/create',{'name':'Lab A','template':'demo'},alice,alice_csrf)[0],200)
        status,config,_=self.request('GET','/api/config',cookie=alice)
        self.assertEqual(status,200)
        self.assertEqual(config['_revision'],1)
        self.assertEqual(self.request('GET','/api/projects',cookie=bob)[1]['projects'],[])
        self.assertEqual(self.request('POST','/api/project/switch',{'id':2},bob,bob_csrf)[0],403)
        # Alice's project cannot be read from Bob's session.
        self.assertEqual(self.request('GET','/api/config',cookie=bob)[0],404)
        self.assertEqual(self.request('POST','/api/save',config,alice,'wrong')[0],403)
        self.assertEqual(self.request('POST','/api/save',config,alice,alice_csrf,origin='http://attacker.invalid')[0],403)
        self.assertEqual(self.request('POST','/api/save',config,alice,alice_csrf,host='attacker.invalid')[0],403)
        self.assertEqual(self.request('POST','/api/save',config,alice,alice_csrf)[0],200)
        self.assertEqual(self.request('POST','/api/save',config,alice,alice_csrf)[0],409)
        # Authenticated admin is NOT automatically entitled to another user's lab.
        self.assertEqual(self.request('POST','/api/project/switch',{'id':2},admin,token)[0],403)

    def test_03_sharing_and_permissions(self):
        alice,csrf=self.login('alice','secure-test-alice-password')
        bob,bcs=self.login('bob','secure-test-bob-password')
        self.assertEqual(self.request('POST','/api/project/share',{'username':'bob','permission':'viewer'},alice,csrf)[0],200)
        self.assertEqual(self.request('POST','/api/project/switch',{'id':2},bob,bcs)[0],200)
        status,cfg,_=self.request('GET','/api/config',cookie=bob)
        self.assertEqual(status,200)
        self.assertEqual(self.request('POST','/api/save',cfg,bob,bcs)[0],403)
        self.assertEqual(self.request('POST','/api/trace',{'source':'pc','target':'internet'},bob,bcs)[0],200)
        self.assertEqual(self.request('POST','/api/snapshot',{},bob,bcs)[0],403)
        self.assertEqual(self.request('POST','/api/project/share',{'username':'charlie','permission':'editor'},bob,bcs)[0],403)
        self.assertEqual(self.request('POST','/api/project/share',{'username':'bob','permission':'editor'},alice,csrf)[0],200)
        cfg['_revision']=self.request('GET','/api/config',cookie=bob)[1]['_revision']
        self.assertEqual(self.request('POST','/api/save',cfg,bob,bcs)[0],200)
        self.assertEqual(self.request('POST','/api/project/share',{'username':'bob','permission':'remove'},alice,csrf)[0],200)
        self.assertEqual(self.request('GET','/api/config',cookie=bob)[0],404)
        self.assertEqual(self.request('POST','/api/project/switch',{'id':2},bob,bcs)[0],403)

    def test_04_snapshots_and_project_isolation(self):
        alice,csrf=self.login('alice','secure-test-alice-password')
        self.assertEqual(self.request('POST','/api/snapshot',{},alice,csrf)[0],200)
        snaps=self.request('GET','/api/snapshots',cookie=alice)[1]['snapshots']
        self.assertEqual(len(snaps)>0,True)
        self.assertEqual(self.request('POST','/api/restore',{'filename':'../etc/passwd'},alice,csrf)[0],400)
        self.assertEqual(self.request('POST','/api/restore',{'filename':snaps[0]},alice,csrf)[0],200)
        self.assertEqual(self.request('GET','/api/project/audit',cookie=alice)[0],200)
        self.assertEqual(self.request('GET','/api/port-panel?node=switch',cookie=alice)[0],200)

    def test_05_wrong_password_and_revoked_sessions(self):
        self.assertEqual(self.request('POST','/api/login',{'username':'charlie','password':'wrong'})[0],401)
        charlie,csrf=self.login('charlie','secure-test-charlie-password')
        authdb.set_password('charlie','an-updated-secure-password')
        self.assertEqual(self.request('GET','/api/session',cookie=charlie)[0],401)
        admin,csrf=self.login('adminlab','secure-test-admin-password')
        self.assertEqual(self.request('POST','/api/logout',{},admin,csrf)[0],200)
        self.assertEqual(self.request('GET','/api/session',cookie=admin)[0],401)

    def test_06_old_format_and_validation(self):
        alice,csrf=self.login('alice','secure-test-alice-password')
        cfg=self.request('GET','/api/config',cookie=alice)[1]
        self.assertEqual(self.request('POST','/api/save',{'bad':'data','_revision':cfg['_revision']},alice,csrf)[0],400)
        self.assertEqual(self.request('GET','/api/export',cookie=alice)[0],200)
        self.assertNotIn('_revision',self.request('GET','/api/export',cookie=alice)[1])
        self.assertEqual(self.request('POST','/api/save',cfg,alice,csrf)[0],200)

if __name__=='__main__':unittest.main()
