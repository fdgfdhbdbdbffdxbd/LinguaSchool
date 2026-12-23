"""Launcher for Windows x64. Can use Linux PostgreSQL 17 during development."""
from contextlib import contextmanager
import os
import sys
import webbrowser
from waitress import create_server
from app import create_app
from database import STATE, ROOT, options
from manage import check_database, local_server, is_running, stop, command, client_env, backup
from lesson_data import export_lessons


@contextmanager
def one_launcher():
    STATE.mkdir(parents=True, exist_ok=True)
    with (STATE/'launcher.lock').open('a+b') as fh:
        if not fh.tell():
            fh.write(b'1')
            fh.flush()
        fh.seek(0)
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise SystemExit('LinguaGuard is already running. See the first START window.')
        yield


def serve():
    app = create_app({'SESSION_COOKIE_SECURE':False})
    try:
        server = create_server(app, host='127.0.0.1', port=5000, threads=4)
    except OSError:
        server = create_server(app, host='127.0.0.1', port=0, threads=4)
    url = f'http://127.0.0.1:{server.effective_port}'
    print('School: '+url+'/login')
    print('Database overview: '+url+'/admin/database')
    print('Keep this window open. Press Ctrl+C here to stop the site and database.',flush=True)
    if os.name=='nt' and not os.environ.get('LINGUAGUARD_NO_BROWSER'):
        try:
            webbrowser.open(url+'/login')
        except (OSError,webbrowser.Error):
            print('Please open the address above manually.')
    try:
        server.run()
    finally:
        server.close()


def main(mode='run'):
    if mode == 'stop':
        with one_launcher():
            stop()
        return
    if mode not in ('run','check','backup','sql','export','demo'):
        raise SystemExit('Use run, check, backup, sql, export, demo or stop.')
    if mode == 'run':
        with one_launcher():
            was_running = is_running()
            try:
                with local_server():
                    show_check(False)
                    serve()
            finally:
                if was_running and is_running():
                    stop()
        return
    # Reuse a running demo if possible. A standalone check closes its own DB.
    if is_running():
        task(mode)
    else:
        with one_launcher(), local_server():
            task(mode)


def show_check(verbose):
    version, counts = check_database()
    print(f'PostgreSQL {version[0]} | 127.0.0.1:{version[2]} | {version[1]}')
    if verbose:
        for name,n in counts.items():
            print(f'{name:22} {n:6} rows')
        print('SELECT COUNT(*) FROM lessons;')
    print(f"Database OK. Tables: {len(counts)}. Lessons: {counts['lessons']}.", flush=True)


def task(mode):
    if mode=='check':
        show_check(True)
    elif mode=='backup':
        print('Verified archive:',backup().name)
    elif mode=='export':
        export_lessons(ROOT.parent/'lessons_current.csv')
        print('Saved lessons_current.csv')
    elif mode=='demo':
        import locale
        env = client_env(options())
        # UTF-8 SQL source; display psql's UTF-8 output correctly in old Windows consoles.
        env['PGOPTIONS'] = '-c default_transaction_read_only=on'
        output = command('psql', '-X', '-w', '-P', 'pager=off', '-v', 'ON_ERROR_STOP=1',
                         '-f', ROOT.parent/'DATABASE'/'03_show_queries.sql',
                         env=env, capture_output=True, text=True, encoding='utf-8', errors='replace', check=False)
        def printable(text):
            enc = sys.stdout.encoding or locale.getpreferredencoding(False)
            return text.encode(enc, errors='replace').decode(enc)
        print(printable(output.stdout), end='', flush=True)
        if output.stderr:
            print(printable(output.stderr), file=sys.stderr, end='', flush=True)
        if output.returncode:
            raise SystemExit(output.returncode)
    elif mode=='sql':
        print('Try SELECT COUNT(*) FROM lessons;   Exit with \\q',flush=True)
        env=client_env(options())
        env['PGOPTIONS']='-c default_transaction_read_only=on'
        command('psql','-X','-w','-P','pager=off',env=env)


if __name__=='__main__':
    try:
        main(sys.argv[1] if len(sys.argv)>1 else 'run')
    except KeyboardInterrupt:
        print('Stopped.')
