"""Local users, sessions and virtual projects. No access to physical network devices."""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from contextlib import contextmanager

HOME=Path(__file__).resolve().parent
DATA=Path(os.environ.get('NETWORK_LAB_DATA_DIR', str(HOME/'data'))).resolve()
DB=DATA/'network_lab.sqlite3'
LOCK=threading.RLock()
SESSION_TTL=12*60*60
USERNAME=re.compile(r'[A-Za-z][A-Za-z0-9_.-]{2,39}\Z')


@contextmanager
def connect():
    DATA.mkdir(mode=0o700,parents=True,exist_ok=True)
    con=sqlite3.connect(DB,timeout=15,isolation_level=None)
    con.row_factory=sqlite3.Row
    con.execute('PRAGMA foreign_keys=ON')
    con.execute('PRAGMA busy_timeout=15000')
    try:yield con
    finally:con.close()


def init_db():
    with LOCK,connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL, passhash TEXT NOT NULL, admin INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS projects (id INTEGER PRIMARY KEY,name TEXT NOT NULL,owner_id INTEGER NOT NULL REFERENCES users(id), config TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS members (project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,user_id INTEGER NOT NULL REFERENCES users(id),permission TEXT NOT NULL CHECK(permission IN ('viewer','editor')),PRIMARY KEY(project_id,user_id));
        CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),csrf TEXT NOT NULL,project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,expires INTEGER NOT NULL,created_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,filename TEXT NOT NULL,config TEXT NOT NULL,created_at INTEGER NOT NULL,UNIQUE(project_id,filename));
        CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY,ts INTEGER NOT NULL,user_id INTEGER,project_id INTEGER,action TEXT NOT NULL,detail TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS captures (id INTEGER PRIMARY KEY,project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE, user_id INTEGER NOT NULL REFERENCES users(id), created_at INTEGER NOT NULL, label TEXT NOT NULL, data TEXT NOT NULL);
        ''')
    if os.name!='nt':
        try:os.chmod(DATA,0o700);os.chmod(DB,0o600)
        except OSError:pass


def password_hash(password):
    if len(password)<12 or len(password)>256:raise ValueError('Password: almeno 12 caratteri, massimo 256')
    salt=secrets.token_bytes(16)
    digest=hashlib.pbkdf2_hmac('sha256',password.encode('utf8'),salt,480000)
    return 'pbkdf2_sha256$480000$'+salt.hex()+'$'+digest.hex()


def verify_password(password,encoded):
    try:
        scheme,rounds,salt,target=encoded.split('$')
        if scheme!='pbkdf2_sha256' or not 300000<=int(rounds)<=1000000:return False
        return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',password.encode('utf8'),bytes.fromhex(salt),int(rounds)),bytes.fromhex(target))
    except (ValueError,TypeError,OverflowError):return False


def user_count():
    with connect() as db:return db.execute('SELECT count(*) FROM users').fetchone()[0]


def add_user(username,password,admin=False):
    if not isinstance(username,str) or not USERNAME.fullmatch(username):raise ValueError('Username: 3-40 caratteri, iniziale alfabetica')
    encoded=password_hash(password)
    with LOCK,connect() as db:
        now=int(time.time())
        try:cur=db.execute('INSERT INTO users(username,passhash,admin,created_at) VALUES(?,?,?,?)',(username,encoded,int(admin),now))
        except sqlite3.IntegrityError as exc:raise ValueError('Utente già presente') from exc
        return cur.lastrowid


def set_password(username,password):
    encoded=password_hash(password)
    with LOCK,connect() as db:
        row=db.execute('SELECT id FROM users WHERE username=?',(username,)).fetchone()
        if not row:raise ValueError('Utente non trovato')
        db.execute('UPDATE users SET passhash=? WHERE id=?',(encoded,row['id']))
        db.execute('DELETE FROM sessions WHERE user_id=?',(row['id'],))


def set_disabled(username,disabled):
    with LOCK,connect() as db:
        row=db.execute('SELECT id FROM users WHERE username=?',(username,)).fetchone()
        if not row:raise ValueError('Utente non trovato')
        db.execute('UPDATE users SET disabled=? WHERE id=?',(int(disabled),row['id']))
        if disabled:db.execute('DELETE FROM sessions WHERE user_id=?',(row['id'],))


def login(username,password):
    with LOCK,connect() as db:
        row=db.execute('SELECT * FROM users WHERE username=? COLLATE BINARY',(username,)).fetchone()
        # Constant-ish dummy derivation for unknown users.
        if not row:
            hashlib.pbkdf2_hmac('sha256',str(password).encode('utf8'),b'network-lab-dummy',480000)
            return None
        if row['disabled'] or not verify_password(password,row['passhash']):return None
        raw=secrets.token_urlsafe(32);csrf=secrets.token_urlsafe(32);now=int(time.time())
        db.execute('DELETE FROM sessions WHERE expires < ?',(now,))
        project=db.execute('SELECT id FROM projects WHERE owner_id=? OR id IN (SELECT project_id FROM members WHERE user_id=?) ORDER BY updated_at DESC LIMIT 1',(row['id'],row['id'])).fetchone()
        db.execute('INSERT INTO sessions VALUES(?,?,?,?,?,?)',(hashlib.sha256(raw.encode()).hexdigest(),row['id'],csrf,project['id'] if project else None,now+SESSION_TTL,now))
        return {'token':raw,'csrf':csrf,'user_id':row['id'],'username':row['username'],'admin':bool(row['admin'])}


def get_session(raw):
    if not raw or len(raw)>128:return None
    with connect() as db:
        row=db.execute('''SELECT s.*,u.username,u.admin,u.disabled FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>?''',(hashlib.sha256(raw.encode()).hexdigest(),int(time.time()))).fetchone()
        return dict(row) if row and not row['disabled'] else None


def logout(raw):
    if not raw:return
    with LOCK,connect() as db:db.execute('DELETE FROM sessions WHERE token_hash=?',(hashlib.sha256(raw.encode()).hexdigest(),))


def get_projects(user_id):
    with connect() as db:
        return [dict(x) for x in db.execute('''SELECT p.id,p.name,p.revision,p.updated_at,p.owner_id,
          CASE WHEN p.owner_id=? THEN 'owner' ELSE (SELECT m.permission FROM members m WHERE m.project_id=p.id AND m.user_id=?) END permission
          FROM projects p WHERE p.owner_id=? OR EXISTS(SELECT 1 FROM members m WHERE m.project_id=p.id AND m.user_id=?) ORDER BY p.updated_at DESC''',(user_id,user_id,user_id,user_id))]


def project_access(project_id,user_id):
    if project_id is None:return None
    with connect() as db:
        row=db.execute('''SELECT p.*,CASE WHEN p.owner_id=? THEN 'owner' ELSE (SELECT permission FROM members WHERE project_id=p.id AND user_id=?) END permission FROM projects p WHERE p.id=?''',(user_id,user_id,project_id)).fetchone()
        return dict(row) if row and row['permission'] else None


def selected_project(session):
    chosen=project_access(session['project_id'],session['user_id'])
    if chosen:return chosen
    projects=get_projects(session['user_id'])
    if not projects:return None
    choose_project(session,projects[0]['id'])
    return project_access(projects[0]['id'],session['user_id'])


def choose_project(session,project_id):
    obj=project_access(project_id,session['user_id'])
    if not obj:return False
    with LOCK,connect() as db:db.execute('UPDATE sessions SET project_id=? WHERE token_hash=?',(project_id,session['token_hash']))
    return True


def create_project(user_id,name,config):
    if not isinstance(name,str) or not 1<=len(name.strip())<=80:raise ValueError('Nome progetto: 1-80 caratteri')
    now=int(time.time())
    with LOCK,connect() as db:
        cur=db.execute('INSERT INTO projects(name,owner_id,config,created_at,updated_at) VALUES(?,?,?,?,?)',(name.strip(),user_id,json.dumps(config,ensure_ascii=False),now,now))
        return cur.lastrowid


def write_project(project,config,expected_revision):
    if project['permission'] not in ('owner','editor'):raise PermissionError('Progetto in sola lettura')
    with LOCK,connect() as db:
        current=db.execute('SELECT revision FROM projects WHERE id=?',(project['id'],)).fetchone()
        if not current:raise LookupError('Progetto assente')
        if expected_revision!=current['revision']:raise RuntimeError('Conflitto: progetto modificato da un altro tecnico. Esporta una copia, poi ricarica.')
        nextrev=current['revision']+1
        db.execute('UPDATE projects SET config=?,revision=?,updated_at=? WHERE id=?',(json.dumps(config,ensure_ascii=False),nextrev,int(time.time()),project['id']))
        return nextrev


def snapshot(project,config):
    if project['permission'] not in ('owner','editor'):raise PermissionError('Progetto in sola lettura')
    import datetime
    filename='snapshot_'+datetime.datetime.now().strftime('%Y%m%d_%H%M%S_%f')+'.json'
    with LOCK,connect() as db:
        db.execute('INSERT INTO snapshots(project_id,filename,config,created_at) VALUES(?,?,?,?)',(project['id'],filename,json.dumps(config,ensure_ascii=False),int(time.time())))
        ids=[x['id'] for x in db.execute('SELECT id FROM snapshots WHERE project_id=? ORDER BY id DESC LIMIT -1 OFFSET 30',(project['id'],))]
        if ids:db.executemany('DELETE FROM snapshots WHERE id=?',[(x,) for x in ids])
    return filename


def list_snapshots(project):
    with connect() as db:return [x['filename'] for x in db.execute('SELECT filename FROM snapshots WHERE project_id=? ORDER BY id DESC',(project['id'],))]


def get_snapshot(project,filename):
    with connect() as db:
        row=db.execute('SELECT config FROM snapshots WHERE project_id=? AND filename=?',(project['id'],filename)).fetchone()
        return json.loads(row['config']) if row else None


def share(project,username,permission):
    if project['permission']!='owner':raise PermissionError('Solo il proprietario può condividere')
    if permission not in ('viewer','editor','remove'):raise ValueError('Permesso non valido')
    with LOCK,connect() as db:
        user=db.execute('SELECT id,disabled FROM users WHERE username=?',(username,)).fetchone()
        if not user or user['disabled']:raise ValueError('Utente inesistente o disabilitato')
        if user['id']==project['owner_id']:raise ValueError('Il proprietario è già autorizzato')
        if permission=='remove':db.execute('DELETE FROM members WHERE project_id=? AND user_id=?',(project['id'],user['id']))
        else:db.execute('INSERT INTO members(project_id,user_id,permission) VALUES(?,?,?) ON CONFLICT(project_id,user_id) DO UPDATE SET permission=excluded.permission',(project['id'],user['id'],permission))


def members(project):
    with connect() as db:return [dict(x) for x in db.execute('SELECT u.username,m.permission FROM members m JOIN users u ON u.id=m.user_id WHERE m.project_id=? ORDER BY u.username',(project['id'],))]


def audit(user_id,project_id,action,detail=''):
    with LOCK,connect() as db:db.execute('INSERT INTO audit_log(ts,user_id,project_id,action,detail) VALUES(?,?,?,?,?)',(int(time.time()),user_id,project_id,action,str(detail)[:200]))


def audit_recent(user_id,limit=80):
    with connect() as db:return [dict(x) for x in db.execute('''SELECT a.ts,a.action,a.detail,u.username,p.name project FROM audit_log a LEFT JOIN users u ON u.id=a.user_id LEFT JOIN projects p ON p.id=a.project_id WHERE a.user_id=? OR a.project_id IN (SELECT id FROM projects WHERE owner_id=?) ORDER BY a.id DESC LIMIT ?''',(user_id,user_id,limit))]


# Captures are never exposed by ID alone; callers MUST already have project_access.
def save_capture(project,user_id,capture,label):
    if project['permission'] not in ('owner','editor'):raise PermissionError('Cattura consentita soltanto a proprietari/editor')
    if not isinstance(label,str) or len(label)>90:raise ValueError('Etichetta cattura troppo lunga')
    text=json.dumps(capture,ensure_ascii=False,separators=(',',':'))
    if len(text)>2_000_000:raise ValueError('Cattura eccessiva')
    with LOCK,connect() as db:
        cur=db.execute('INSERT INTO captures(project_id,user_id,created_at,label,data) VALUES(?,?,?,?,?)',
                       (project['id'],user_id,int(time.time()),label or 'Cattura sintetica',text))
        old=[x['id'] for x in db.execute('SELECT id FROM captures WHERE project_id=? ORDER BY id DESC LIMIT -1 OFFSET 25',(project['id'],))]
        if old:db.executemany('DELETE FROM captures WHERE id=?',[(x,) for x in old])
        return cur.lastrowid

def capture_list(project):
    with connect() as db:
        return [dict(x) for x in db.execute('''SELECT c.id,c.created_at,c.label,u.username FROM captures c JOIN users u ON u.id=c.user_id WHERE c.project_id=? ORDER BY c.id DESC LIMIT 25''',(project['id'],))]

def capture_get(project,capture_id):
    with connect() as db:
        row=db.execute('SELECT data FROM captures WHERE id=? AND project_id=?',(capture_id,project['id'])).fetchone()
        return json.loads(row['data']) if row else None

def capture_delete(project,capture_id):
    if project['permission'] not in ('owner','editor'):raise PermissionError('Rimozione cattura riservata a editor/proprietario')
    with LOCK,connect() as db:
        cur=db.execute('DELETE FROM captures WHERE id=? AND project_id=?',(capture_id,project['id']))
        return cur.rowcount>0
