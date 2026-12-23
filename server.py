"""WireCanvas authenticated loopback HTTP API. Virtual configurations only."""
import copy
import json
import os
import re
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from http.cookies import SimpleCookie
import time
import ipaddress
import authdb

from engine import audit, diag, matrix, normalize, validate, vlan_report, dhcp_report, health_report, Simulation
from tracer import packet_trace
from portpanel import port_panel
from virtual_capture import create_capture,pcap_bytes,packet_filter
from stateful import flow as stateful_flow
from policies import inbound, isolation_report

HOME=Path(__file__).resolve().parent
FILE=HOME/'network_lab.json'
BACKUPS=HOME/'snapshots'
EXAMPLES=HOME/'examples'
MAX_BYTES=3_000_000
DEFAULT=json.loads((EXAMPLES/'basic-lan.json').read_text('utf8'))
BLANK={'version':4,'wan':False,'nat':False,'vlans':[],'nodes':[],'links':[],'pools':[],'rules':[],'ssids':[],
       'notes':'Progetto vuoto. Aggiungi VLAN, dispositivi, collegamenti, porte, DHCP e regole firewall.'}

# Bind ONLY to loopback. For multiple IT users, put an authenticated HTTPS reverse
# proxy on the MANAGEMENT plane; no virtual lab dataplane ever connects to it.
BIND='127.0.0.1'
PORT=int(os.getenv('NETWORK_LAB_PORT','8765'))
PUBLIC_HOST=os.getenv('NETWORK_LAB_PUBLIC_HOST','').strip().lower()
if PUBLIC_HOST and (not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,250}',PUBLIC_HOST) or PUBLIC_HOST.startswith('127.') or PUBLIC_HOST=='localhost'):
    raise RuntimeError('NETWORK_LAB_PUBLIC_HOST non valido')
STATIC={'/':'index.html','/index.html':'index.html','/app.js':'app.js','/ux.js':'ux.js','/workspace.js':'workspace.js','/link_wizard.js':'link_wizard.js','/faceplate.js':'faceplate.js','/virtual_wireshark.js':'virtual_wireshark.js','/style.css':'style.css'}
POST_ROUTES={'/api/login','/api/logout','/api/project/create','/api/project/switch','/api/project/share',
 '/api/save','/api/test','/api/audit','/api/reset','/api/blank','/api/matrix','/api/snapshot',
 '/api/restore','/api/capture/create','/api/capture/delete','/api/capture/filter','/api/vlan-report','/api/dhcp-report','/api/health','/api/demo','/api/trace','/api/stp','/api/stateful','/api/inbound','/api/isolation'}
READONLY_ROUTES={'/api/capture/filter','/api/test','/api/audit','/api/matrix','/api/vlan-report','/api/dhcp-report','/api/health','/api/trace','/api/stp','/api/stateful','/api/inbound','/api/isolation'}
LOGIN_ATTEMPTS={}
ATTEMPTS_LOCK=threading.Lock()


def seed_project():
    # One-time migration of the user's existing v0.7 file; never alter the old JSON.
    with authdb.connect() as db:
        user=db.execute('SELECT id FROM users ORDER BY id LIMIT 1').fetchone()
        exists=db.execute('SELECT id FROM projects LIMIT 1').fetchone()
    if not user or exists:return
    initial=BLANK
    if FILE.exists():
        try:
            candidate=json.loads(FILE.read_text('utf8'))
            if not validate(candidate):initial=candidate
        except (OSError,ValueError):pass
    authdb.create_project(user['id'],'Laboratorio importato v0.7' if FILE.exists() else 'Nuovo laboratorio',normalize(initial))


def safe_name(value):
    return isinstance(value,str) and 1<=len(value)<=80 and '\x00' not in value


class Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def allowed_host(self):
        host=self.headers.get('Host','').lower()
        return host in (f'127.0.0.1:{PORT}',f'localhost:{PORT}','127.0.0.1','localhost') or (PUBLIC_HOST and host==PUBLIC_HOST)

    def allowed_origin(self):
        origin=self.headers.get('Origin','')
        if not origin:return True
        valid={f'http://localhost:{PORT}',f'http://127.0.0.1:{PORT}'}
        if PUBLIC_HOST:valid.add('https://'+PUBLIC_HOST)
        return origin in valid

    def get_cookie(self):
        try:
            cookie=SimpleCookie();cookie.load(self.headers.get('Cookie',''))
            return cookie['network_lab_session'].value if 'network_lab_session' in cookie else ''
        except Exception:return ''

    def session(self):return authdb.get_session(self.get_cookie())

    def common_headers(self):
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Cache-Control','no-store')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('Content-Security-Policy',"default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        self.send_header('Permissions-Policy','camera=(), microphone=(), geolocation=()')

    def reply(self,data,status=200,cookie=None):
        raw=json.dumps(data,ensure_ascii=False).encode('utf8')
        self.send_response(status)
        self.send_header('Content-Type','application/json; charset=utf-8')
        self.common_headers()
        if cookie is not None:
            parts=[f'network_lab_session={cookie}','Path=/','HttpOnly','SameSite=Strict']
            if PUBLIC_HOST:parts.append('Secure')
            if not cookie:parts.append('Max-Age=0')
            else:parts.append('Max-Age='+str(authdb.SESSION_TTL))
            self.send_header('Set-Cookie','; '.join(parts))
        self.send_header('Content-Length',str(len(raw)))
        self.end_headers();self.wfile.write(raw)

    def file(self,filename):
        data=(HOME/filename).read_bytes()
        mime={'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8'}
        self.send_response(200)
        self.send_header('Content-Type',mime[Path(filename).suffix])
        self.common_headers()
        self.send_header('Content-Length',str(len(data)))
        self.end_headers();self.wfile.write(data)

    def redirect_login(self):
        self.send_response(302);self.send_header('Location','/login');self.common_headers();self.send_header('Content-Length','0');self.end_headers()

    def project(self,s):
        obj=authdb.selected_project(s)
        if not obj:raise LookupError('Nessun progetto accessibile. Creane uno da Progetti.')
        return obj

    def current(self,s):
        obj=self.project(s)
        return obj,json.loads(obj['config'])

    def authorize_write(self,project):
        if project['permission'] not in ('owner','editor'):raise PermissionError('Progetto condiviso in sola lettura')

    def do_GET(self):
        if not self.allowed_host():return self.reply({'error':'Host non consentito'},403)
        path=urlsplit(self.path).path
        if path=='/api/healthz':return self.reply({'ok':True,'mode':'loopback-only','login_required':True})
        if path=='/api/version':return self.reply({'name':'WireCanvas','version':'0.12.1','api_version':2,'simulation':'logical-only','external_connections':False})
        if path=='/login':return self.file('login.html')
        if path=='/login.js':return self.file('login.js')
        s=self.session()
        if not s:
            if path in STATIC:return self.redirect_login()
            return self.reply({'error':'Autenticazione richiesta'},401)
        if path in STATIC:return self.file(STATIC[path])
        try:
            if path=='/api/session':
                p=authdb.selected_project(s)
                return self.reply({'username':s['username'],'admin':bool(s['admin']),'csrf':s['csrf'],'project':{'id':p['id'],'name':p['name'],'permission':p['permission'],'revision':p['revision']} if p else None})
            if path=='/api/projects':return self.reply({'projects':authdb.get_projects(s['user_id'])})
            if path=='/api/project/members':
                p=self.project(s)
                return self.reply({'members':authdb.members(p) if p['permission']=='owner' else [],'permission':p['permission']})
            if path=='/api/project/audit':return self.reply({'events':authdb.audit_recent(s['user_id'])})
            if path=='/api/demos':return self.reply({'demos':json.loads((EXAMPLES/'manifest.json').read_text('utf8'))})
            if path=='/api/snapshots':return self.reply({'snapshots':authdb.list_snapshots(self.project(s))})
            p,data=self.current(s)
            if path=='/api/port-panel':
                node=parse_qs(urlsplit(self.path).query).get('node',[''])[0]
                return self.reply(port_panel(data,node))
            if path=='/api/captures':return self.reply({'captures':authdb.capture_list(p)})
            if path=='/api/capture':
                raw=parse_qs(urlsplit(self.path).query).get('id',[''])[0]
                if not raw.isdigit():raise ValueError('ID cattura non valido')
                capture=authdb.capture_get(p,int(raw))
                if capture is None:return self.reply({'error':'Cattura non trovata'},404)
                return self.reply(capture)
            if path=='/api/capture/pcap':
                raw=parse_qs(urlsplit(self.path).query).get('id',[''])[0]
                if not raw.isdigit():raise ValueError('ID cattura non valido')
                capture=authdb.capture_get(p,int(raw))
                if capture is None:return self.reply({'error':'Cattura non trovata'},404)
                output=pcap_bytes(capture)
                self.send_response(200);self.send_header('Content-Type','application/vnd.tcpdump.pcap')
                self.send_header('Content-Disposition',f'attachment; filename="network-lab-synthetic-{int(raw)}.pcap"')
                self.common_headers();self.send_header('Content-Length',str(len(output)))
                self.end_headers();self.wfile.write(output);return
            if path=='/api/config':return self.reply({**data,'_revision':p['revision']})
            if path=='/api/export':return self.reply(data)
            return self.reply({'error':'Non trovato'},404)
        except LookupError as exc:return self.reply({'error':str(exc)},404)
        except (ValueError,TypeError,OSError) as exc:return self.reply({'error':str(exc)},400)

    def read_body(self):
        try:n=int(self.headers.get('Content-Length','-1'))
        except ValueError:raise ValueError('Content-Length non valido')
        if n<0:raise ValueError('Content-Length necessario')
        if n>MAX_BYTES:raise OverflowError('Richiesta superiore a 3 MB')
        obj=json.loads(self.rfile.read(n))
        if not isinstance(obj,dict):raise ValueError('Oggetto JSON richiesto')
        return obj

    def do_POST(self):
        path=urlsplit(self.path).path
        if not self.allowed_host() or not self.allowed_origin():return self.reply({'error':'Host o Origin non autorizzato'},403)
        if path not in POST_ROUTES:return self.reply({'error':'Non trovato'},404)
        try:body=self.read_body()
        except OverflowError as exc:return self.reply({'error':str(exc)},413)
        except (ValueError,UnicodeDecodeError) as exc:return self.reply({'error':'JSON non valido: '+str(exc)},400)
        if path=='/api/login':
            username=body.get('username','');password=body.get('password','')
            if not isinstance(username,str) or not isinstance(password,str) or len(username)>80 or len(password)>256:
                return self.reply({'error':'Credenziali non valide'},400)
            client=(self.client_address[0],username)
            now=time.monotonic()
            with ATTEMPTS_LOCK:
                attempt=LOGIN_ATTEMPTS.get(client,(0,0))
                if now-attempt[1]>300:attempt=(0,0)
                if attempt[0]>=8:return self.reply({'error':'Troppi tentativi. Riprova più tardi.'},429)
            logged=authdb.login(username,password)
            if not logged:
                with ATTEMPTS_LOCK:LOGIN_ATTEMPTS[client]=(attempt[0]+1,now)
                return self.reply({'error':'Credenziali non valide'},401)
            with ATTEMPTS_LOCK:LOGIN_ATTEMPTS.pop(client,None)
            authdb.audit(logged['user_id'],None,'login')
            return self.reply({'ok':True,'username':logged['username'],'csrf':logged['csrf']},cookie=logged['token'])
        s=self.session()
        if not s:return self.reply({'error':'Sessione scaduta: esegui nuovamente il login'},401)
        if not self.headers.get('X-CSRF-Token') or not __import__('hmac').compare_digest(self.headers.get('X-CSRF-Token'),s['csrf']):
            return self.reply({'error':'Token CSRF non valido'},403)
        if path=='/api/logout':
            authdb.audit(s['user_id'],s['project_id'],'logout')
            authdb.logout(self.get_cookie())
            return self.reply({'ok':True},cookie='')
        try:
            if path=='/api/project/create':
                name=body.get('name','')
                if not safe_name(name):raise ValueError('Nome del progetto non valido')
                initial=normalize(DEFAULT if body.get('template')=='demo' else BLANK)
                pid=authdb.create_project(s['user_id'],name,initial)
                authdb.choose_project(s,pid)
                authdb.audit(s['user_id'],pid,'create_project',name)
                return self.reply({'ok':True,'project_id':pid})
            if path=='/api/project/switch':
                pid=int(body.get('id',0))
                if not authdb.choose_project(s,pid):return self.reply({'error':'Progetto non accessibile'},403)
                return self.reply({'ok':True})
            p,data=self.current(s)
            if path=='/api/project/share':
                authdb.share(p,body.get('username',''),body.get('permission',''))
                authdb.audit(s['user_id'],p['id'],'share',str(body.get('username',''))+':'+str(body.get('permission','')))
                return self.reply({'ok':True})
            if path not in READONLY_ROUTES:self.authorize_write(p)
            if path=='/api/save':
                expected=body.get('_revision')
                if not isinstance(expected,int):return self.reply({'error':'Revisione mancante. Ricarica il progetto.'},409)
                conf=copy.deepcopy(body);conf.pop('_revision',None)
                errors=validate(conf)
                if errors:return self.reply({'error':'; '.join(errors)},400)
                newrev=authdb.write_project(p,normalize(conf),expected)
                authdb.audit(s['user_id'],p['id'],'save',f'revision {newrev}')
                return self.reply({'ok':True,'revision':newrev})
            if path=='/api/snapshot':
                filename=authdb.snapshot(p,data)
                authdb.audit(s['user_id'],p['id'],'snapshot',filename)
                return self.reply({'ok':True,'filename':filename})
            if path=='/api/restore':
                name=body.get('filename','')
                if not isinstance(name,str) or not re.fullmatch(r'snapshot_\d{8}_\d{6}_\d{6}\.json',name):raise ValueError('Nome snapshot non valido')
                previous=authdb.get_snapshot(p,name)
                if previous is None:return self.reply({'error':'Snapshot inesistente'},404)
                err=validate(previous)
                if err:return self.reply({'error':'Snapshot non valido'},400)
                authdb.snapshot(p,data)
                authdb.write_project(p,normalize(previous),p['revision'])
                authdb.audit(s['user_id'],p['id'],'restore',name)
                return self.reply({'ok':True})
            if path=='/api/demo':
                did=body.get('id','')
                if not isinstance(did,str) or not re.fullmatch(r'[a-z0-9_]{1,64}',did):raise ValueError('Scenario non valido')
                manifest=json.loads((EXAMPLES/'manifest.json').read_text('utf8'))
                demo=next((d for d in manifest if d['id']==did),None)
                if not demo:return self.reply({'error':'Scenario non trovato'},404)
                new=json.loads((EXAMPLES/(did+'.json')).read_text('utf8'))
                err=validate(new)
                if err:raise ValueError('Scenario invalido')
                authdb.snapshot(p,data)
                authdb.write_project(p,normalize(new),p['revision'])
                authdb.audit(s['user_id'],p['id'],'load_scenario',did)
                return self.reply({'ok':True,'scenario':demo})
            if path in ('/api/blank','/api/reset'):
                authdb.snapshot(p,data)
                authdb.write_project(p,normalize(DEFAULT if path=='/api/reset' else BLANK),p['revision'])
                authdb.audit(s['user_id'],p['id'],path.rsplit('/',1)[-1])
                return self.reply({'ok':True})
            if path=='/api/capture/create':
                req={k:body.get(k) for k in ('source','target','method','protocol','port','src_port') if k in body}
                cap=create_capture(data,req)
                label=str(body.get('label',''))
                cid=authdb.save_capture(p,s['user_id'],cap,label)
                authdb.audit(s['user_id'],p['id'],'capture_create',f'id={cid}, frames={len(cap["packets"])}')
                return self.reply({'id':cid,'count':len(cap['packets']),'result':cap['result']})
            if path=='/api/capture/delete':
                ident=int(body.get('id',0))
                if not authdb.capture_delete(p,ident):return self.reply({'error':'Cattura inesistente'},404)
                authdb.audit(s['user_id'],p['id'],'capture_delete',str(ident))
                return self.reply({'ok':True})
            if path=='/api/capture/filter':
                ident=int(body.get('id',0))
                cap=authdb.capture_get(p,ident)
                if cap is None:return self.reply({'error':'Cattura non trovata'},404)
                protocol=body.get('protocol','');node=body.get('node','');search=body.get('search','');link=body.get('link','');physical_port=body.get('physical_port','')
                if not all(isinstance(x,str) and len(x)<=100 for x in (protocol,node,search,link,physical_port)):raise ValueError('Filtro eccessivo')
                vlan=body.get('vlan');port=body.get('port')
                if vlan not in (None,'') and not 0<=int(vlan)<=4094:raise ValueError('VLAN non valida')
                if port not in (None,'') and not 0<=int(port)<=65535:raise ValueError('Porta non valida')
                packets=packet_filter(cap['packets'],protocol,vlan,node,port,search,link,physical_port)
                return self.reply({'packets':packets,'count':len(packets),'total':len(cap['packets']),'result':cap['result']})
            if path=='/api/audit':return self.reply({'results':audit(data)})
            if path=='/api/vlan-report':return self.reply(vlan_report(data,body.get('vlan',1)))
            if path=='/api/dhcp-report':return self.reply({'results':dhcp_report(data)})
            if path=='/api/health':return self.reply(health_report(data))
            if path=='/api/stp':return self.reply(Simulation(data).stp_topology(int(body.get('vlan',1))))
            if path=='/api/inbound':return self.reply(inbound(data,body.get('port',443),body.get('src_port',49152)))
            if path=='/api/isolation':return self.reply(isolation_report(data))
            if path=='/api/stateful':return self.reply(stateful_flow(data,body.get('source',''),body.get('target','internet'),body.get('port',443),body.get('src_port',0)))
            if path=='/api/trace':return self.reply(packet_trace(data,body.get('source',''),body.get('target','internet'),body.get('method','traffic'),body.get('protocol','tcp'),body.get('port',443),body.get('src_port',0),body.get('dst_ip','')))
            if path=='/api/matrix':return self.reply({'results':matrix(data,body.get('source',''))})
            if path=='/api/test':return self.reply(diag(data,body.get('source',''),body.get('target','internet'),body.get('protocol','icmp'),body.get('port',0),body.get('method','traffic'),body.get('src_port',0),body.get('dst_ip','')))
            return self.reply({'error':'Non trovato'},404)
        except PermissionError as exc:return self.reply({'error':str(exc)},403)
        except RuntimeError as exc:return self.reply({'error':str(exc)},409)
        except LookupError as exc:return self.reply({'error':str(exc)},404)
        except (ValueError,KeyError,TypeError,OSError) as exc:return self.reply({'error':str(exc)},400)

    def log_message(self,fmt,*args):pass


if __name__=='__main__':
    authdb.init_db()
    if not authdb.user_count():
        raise SystemExit('Prima configurazione: python manage.py init-admin tecnico  (crea credenziali locali)')
    seed_project()
    server=ThreadingHTTPServer((BIND,PORT),Handler)
    print(f'WireCanvas v0.12.1: http://{BIND}:{PORT} [autenticato, loopback]')
    print('Accesso IT remoto: solo reverse proxy HTTPS con controllo accessi.')
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()
