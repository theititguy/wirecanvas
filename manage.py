"""Offline user administration. Run on the server, never remotely via the web app."""
import argparse
import getpass
import sys
from authdb import init_db,add_user,set_password,set_disabled,user_count

def main():
    p=argparse.ArgumentParser(description='WireCanvas: amministrazione utenti locali')
    sub=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('init-admin','add-user','set-password','disable-user','enable-user'):
        sp=sub.add_parser(cmd);sp.add_argument('username')
    args=p.parse_args();init_db()
    try:
        if args.cmd=='init-admin' and user_count():raise ValueError('Utenti già presenti: usare add-user')
        if args.cmd in ('init-admin','add-user','set-password'):
            password=getpass.getpass('Password (non visibile): ')
            confirm=getpass.getpass('Ripeti password: ')
            if password!=confirm:raise ValueError('Le password non coincidono')
            if args.cmd=='set-password':set_password(args.username,password)
            else:add_user(args.username,password,admin=(args.cmd=='init-admin'))
        elif args.cmd=='disable-user':set_disabled(args.username,True)
        elif args.cmd=='enable-user':set_disabled(args.username,False)
        print('Operazione completata.')
    except ValueError as exc:print('Errore:',exc,file=sys.stderr);sys.exit(1)

if __name__=='__main__':main()
