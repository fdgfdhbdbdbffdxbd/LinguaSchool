"""Local PostgreSQL cluster only. The system PostgreSQL service is never used."""
from contextlib import contextmanager, closing
from datetime import datetime
from pathlib import Path
import os
import secrets
import socket
import subprocess
from database import ROOT, CONFIG, STATE, connect, options, settings, table_counts
from seed import seed

BIN = Path(os.environ.get('LG_PG_BIN', ROOT.parent / 'postgresql' / 'bin')).resolve()
DATA = STATE / 'pgdata'
LOG = STATE / 'postgres.log'


def command(name, *args, env=None, check=True, **kwargs):
    tool = BIN / (name + ('.exe' if os.name == 'nt' else ''))
    # Ignore PGHOST, PGSERVICE and other settings of a separate system installation.
    child = {k:v for k,v in os.environ.items() if not k.upper().startswith('PG')}
    child.update({'PGCLIENTENCODING':'UTF8', 'LC_MESSAGES':'C'})
    if env:
        child.update(env)
    return subprocess.run([str(tool), *map(str,args)], cwd=STATE, env=child, check=check, **kwargs)


def free_port(preferred=55432):
    with socket.socket() as probe:
        try:
            probe.bind(('127.0.0.1', preferred))
        except OSError:
            probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def write_config(cfg):
    temp = STATE / '.env.tmp'
    temp.write_text(''.join(f'{k}={v}\n' for k,v in cfg.items()), encoding='ascii')
    temp.chmod(0o600)
    temp.replace(CONFIG)


def prepare():
    STATE.mkdir(parents=True, exist_ok=True)
    if not CONFIG.exists():
        if DATA.exists():
            raise RuntimeError('Existing cluster without instance/.env. Restore the matching .env file.')
        write_config(dict(PGPORT=free_port(), OWNER_PASSWORD=secrets.token_urlsafe(32),
                          APP_PASSWORD=secrets.token_urlsafe(32)))
    if (DATA/'PG_VERSION').is_file():
        if (DATA/'PG_VERSION').read_text().strip() != '17':
            raise RuntimeError('This package requires a PostgreSQL 17 data directory.')
        return
    if DATA.exists():
        raise RuntimeError('Unrecognized pgdata folder. No files overwritten.')
    print('First start: creating the local PostgreSQL cluster...', flush=True)
    temp = STATE / ('.init-' + secrets.token_hex(8))
    try:
        with open(temp, 'x', encoding='ascii') as fh:
            temp.chmod(0o600)
            fh.write(settings()['OWNER_PASSWORD']+'\n')
        command('initdb','-D','pgdata','-U','lg_owner','--encoding=UTF8','--locale=C',
                '--auth=scram-sha-256','--pwfile='+temp.name,'--data-checksums')
    finally:
        temp.unlink(missing_ok=True)
    with (DATA/'postgresql.conf').open('a',encoding='ascii') as conf:
        conf.write("\nlisten_addresses = '127.0.0.1'\nunix_socket_directories = ''\n"
                   "shared_buffers = '32MB'\nmax_connections = 30\njit = off\n"
                   "password_encryption = 'scram-sha-256'\n")


def is_running():
    if not (DATA/'PG_VERSION').is_file():
        return False
    return command('pg_ctl','-D','pgdata','status',check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def stop():
    if is_running():
        command('pg_ctl','-D','pgdata','-w','-t','60','-m','fast','stop')


def start():
    prepare()
    if is_running():
        return False
    cfg = settings()
    port = free_port(int(cfg['PGPORT']))
    if port != int(cfg['PGPORT']):
        cfg['PGPORT'] = port
        write_config(cfg)
    command('pg_ctl','-D','pgdata','-l',LOG.name,'-o',f'-p {port}', '-w','-t','90','start')
    return True


def provision():
    """Idempotent setup. Never overwrite an existing school database."""
    with closing(connect(options('postgres', owner=True))) as owner:
        owner.autocommit=True
        if not owner.execute("SELECT 1 FROM pg_roles WHERE rolname='lg_app'").fetchone():
            owner.execute("CREATE ROLE lg_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %s",
                          (settings()['APP_PASSWORD'],))
        if not owner.execute("SELECT 1 FROM pg_database WHERE datname='linguaguard'").fetchone():
            owner.execute('CREATE DATABASE linguaguard ENCODING \'UTF8\' TEMPLATE template0')
    with connect(options(owner=True)) as owner:
        owner.execute('SELECT pg_advisory_xact_lock(742900)')
        if not owner.execute("SELECT to_regclass('public.users')").fetchone()[0]:
            print('Loading the demonstration database and 5200 lessons...', flush=True)
            owner.execute((ROOT/'schema.sql').read_text(encoding='utf-8'))
            seed(owner)
            owner.execute('REVOKE CREATE ON SCHEMA public FROM PUBLIC')
            owner.execute('GRANT USAGE ON SCHEMA public TO lg_app')
            owner.execute('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lg_app')
            owner.execute('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lg_app')
            owner.execute('REVOKE UPDATE, DELETE ON audit_log FROM lg_app')
            if owner.execute('SELECT count(*) FROM lessons').fetchone()[0] != 5200:
                raise RuntimeError('Incomplete import; rolling back')
        if not owner.execute("SELECT to_regclass('public.course_requests')").fetchone()[0]:
            owner.execute((ROOT/'migrations'/'001_course_requests.sql').read_text(encoding='utf-8'))
            owner.execute('GRANT SELECT, INSERT, UPDATE ON course_requests TO lg_app')
            owner.execute('GRANT USAGE, SELECT ON SEQUENCE course_requests_id_seq TO lg_app')



@contextmanager
def local_server():
    started = start()
    try:
        provision()
        yield
    finally:
        if started:
            stop()


def check_database(config=None):
    with connect(config) as db:
        version = db.execute("SELECT current_setting('server_version'), current_database(), inet_server_port()").fetchone()
        counts = table_counts(db)
        if db.execute("SELECT 1 FROM pg_constraint WHERE connamespace='public'::regnamespace AND NOT convalidated").fetchone():
            raise ValueError('There are unvalidated constraints')
        if not db.execute("SELECT 1 FROM users WHERE role='admin' AND active=1").fetchone():
            raise ValueError('No active administrator')
        if db.execute("""SELECT 1 FROM lessons l LEFT JOIN study_groups g ON l.group_id=g.id
                       LEFT JOIN courses c ON g.course_id=c.id WHERE c.id IS NULL LIMIT 1""").fetchone():
            raise ValueError('Invalid group or course reference')
        db.execute('SAVEPOINT check_write')
        db.execute('UPDATE users SET active=active WHERE id=(SELECT min(id) FROM users)')
        db.execute('ROLLBACK TO SAVEPOINT check_write')
        return version, counts


def client_env(config):
    return dict(PGHOST=config['host'], PGPORT=str(config['port']),PGUSER=config['user'],
                PGPASSWORD=config['password'],PGDATABASE=config['dbname'],PGSSLMODE='disable')


def backup(config=None, target=None):
    config = config or options(owner=True)
    path = target or ROOT/'backups'/datetime.now().strftime('school-%Y%m%d-%H%M%S-%f.dump')
    path = Path(path).resolve()
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as dest:
        command('pg_dump','--no-password','-Fc','--no-owner','--no-privileges',
                env=client_env(config), stdout=dest)
    with path.open('rb') as source:
        command('pg_restore','--list',stdin=source,stdout=subprocess.DEVNULL)
    return path


if __name__=='__main__':
    from portable import main
    import sys
    main(sys.argv[1] if len(sys.argv)>1 else 'check')
