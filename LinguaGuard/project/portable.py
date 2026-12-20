"""Portable local demo. Run via START.bat, CHECK_DB.bat or BACKUP.bat."""
from contextlib import closing
from datetime import datetime
from pathlib import Path
import os
import sys
import webbrowser

from waitress import create_server
from app import ROOT, connect, create_app
from manage import backup
from seed import seed

DB = ROOT / 'instance' / 'school.sqlite3'
TABLES = ('users', 'courses', 'study_groups', 'enrollments', 'lessons', 'homework',
          'submissions', 'materials', 'questions', 'attempts', 'attempt_answers',
          'login_failures', 'audit_log')


def initialize(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation protects an existing demo when the launcher is run twice.
    try:
        path.touch(exist_ok=False)
    except FileExistsError:
        return False
    try:
        with closing(connect(path)) as db:
            db.executescript((ROOT / 'schema.sql').read_text(encoding='utf-8'))
            seed(db)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return True


def check_database(path):
    if not path.is_file():
        raise FileNotFoundError('Start the project once with START.bat to create the database.')
    with closing(connect(path)) as db:
        if db.execute('PRAGMA integrity_check').fetchall()[0][0] != 'ok':
            raise ValueError('SQLite integrity check failed.')
        if db.execute('PRAGMA foreign_key_check').fetchall():
            raise ValueError('Broken foreign key references.')
        existing = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        missing = set(TABLES) - existing
        if missing:
            raise ValueError('Missing tables: ' + ', '.join(sorted(missing)))
        counts = {table: db.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0] for table in TABLES}
        if not db.execute("SELECT 1 FROM users WHERE role='admin' AND active=1").fetchone():
            raise ValueError('No active administrator.')
        # Verify that the storage is writable without leaving any test records.
        db.execute('BEGIN IMMEDIATE')
        try:
            db.execute("INSERT INTO audit_log(created,action,object_type,object_id) VALUES('test','write_test','test','0')")
        finally:
            db.rollback()
        return counts


def main(mode='run'):
    if mode == 'backup':
        if not DB.is_file():
            raise FileNotFoundError('No database. Please run START.bat first.')
        filename = 'school-' + datetime.now().strftime('%Y%m%d-%H%M%S-%f') + '.sqlite3'
        backup(DB, ROOT / 'backups' / filename)
        print('Backup OK: project/backups/' + filename)
        return
    if mode not in ('run','check'):
        raise ValueError('Use run, check or backup.')
    if mode == 'run' and initialize(DB):
        print('Created project/instance/school.sqlite3')
    counts = check_database(DB)
    if mode == 'check':
        for name, n in counts.items():
            print(f'{name:22} {n:6} rows')
    print(f'SQLite OK: {len(counts)} tables, integrity OK, foreign keys OK, write + rollback OK.')
    if mode == 'check':
        return
    app = create_app({'SESSION_COOKIE_SECURE': False})
    try:
        server = create_server(app, host='127.0.0.1', port=5000, threads=4)
    except OSError:
        server = create_server(app, host='127.0.0.1', port=0, threads=4)
    url = f'http://127.0.0.1:{server.effective_port}/login'
    print('Open in your browser: ' + url)
    print('Keep this window open. Press Ctrl+C to stop before removing the drive.', flush=True)
    if os.name == 'nt' and not os.environ.get('LINGUAGUARD_NO_BROWSER'):
        try:
            webbrowser.open(url)
        except (OSError, webbrowser.Error):
            print('Please open the address above manually.')
    server.run()


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv)>1 else 'run')
