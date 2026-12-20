"""Инициализация и согласованная резервная копия SQLite."""
import argparse,sqlite3
from pathlib import Path
from datetime import datetime
from app import ROOT,connect
from seed import seed

def backup(source,destination):
    destination=Path(destination);destination.parent.mkdir(parents=True,exist_ok=True)
    if destination.exists():raise ValueError('Файл копии уже существует.')
    src=sqlite3.connect(Path(source).resolve().as_uri() + '?mode=ro',uri=True)
    try:
        with sqlite3.connect(destination) as target:src.backup(target)
    finally:src.close()
    with sqlite3.connect(destination) as check:
        if check.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise ValueError('Ошибка целостности копии.')
    return destination

def upgrade_demo(db):
    """Only replace the legacy demo default, never an individually chosen password."""
    from demo_accounts import is_demo, DEMO_PASSWORD
    from werkzeug.security import check_password_hash, generate_password_hash
    from app import HASH_METHOD, now_text

    count = 0
    with db:
        db.execute('BEGIN IMMEDIATE')
        for user in db.execute('SELECT id, username, password_hash FROM users WHERE id BETWEEN 1 AND 6').fetchall():
            if not is_demo(user) or not check_password_hash(user['password_hash'], 'Demo-School-2026!'):
                continue
            db.execute('UPDATE users SET password_hash=?, session_version=session_version+1 WHERE id=?',
                       (generate_password_hash(DEMO_PASSWORD, method=HASH_METHOD), user['id']))
            db.execute("INSERT INTO audit_log(created,actor_id,action,object_type,object_id) VALUES(?,NULL,'demo_password_updated','user',?)",
                       (now_text(), str(user['id'])))
            count += 1
    return count


def main():
    p=argparse.ArgumentParser();p.add_argument('command',choices=['init-demo','backup','upgrade-demo']);p.add_argument('--output');a=p.parse_args()
    folder=ROOT/'instance';folder.mkdir(exist_ok=True);dbpath=folder/'school.sqlite3'
    if a.command=='init-demo':
        db=connect(dbpath)
        try:
            db.executescript((ROOT/'schema.sql').read_text(encoding='utf-8'));seed(db)
            print('Демонстрационная база создана. Аккаунты и пароль см. в README.md.')
        finally:db.close()
    else:
        if not dbpath.exists():raise SystemExit('База не найдена.')
        path=Path(a.output) if a.output else ROOT/'backups'/('school-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'.sqlite3')
        print('Копия создана:',backup(dbpath,path))
        if a.command == 'upgrade-demo':
            db = connect(dbpath)
            try:
                print('Обновлено учебных паролей:', upgrade_demo(db))
            finally:
                db.close()
if __name__=='__main__':main()
