"""Transactional SQLite backup for local WireCanvas administrators."""
import sqlite3
import sys
from pathlib import Path
from authdb import DB,init_db

def main():
    if len(sys.argv)!=2:raise SystemExit('Uso: python backup_db.py /cartella/copia.sqlite3')
    dest=Path(sys.argv[1]).resolve()
    if dest==DB:raise SystemExit('Il backup deve essere in un percorso diverso dal database attivo')
    dest.parent.mkdir(parents=True,exist_ok=True)
    init_db()
    with sqlite3.connect(DB) as source,sqlite3.connect(dest) as target:source.backup(target)
    if __import__('os').name!='nt':dest.chmod(0o600)
    print('Backup SQLite completato:',dest)
if __name__=='__main__':main()
