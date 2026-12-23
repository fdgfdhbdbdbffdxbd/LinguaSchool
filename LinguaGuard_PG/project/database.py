"""PostgreSQL connections used by Flask, the launcher and tests."""
import os
from pathlib import Path
import psycopg2
from psycopg2 import extensions, extras, sql

ROOT = Path(__file__).resolve().parent
STATE = Path(os.environ.get('LG_STATE_DIR', ROOT / 'instance')).resolve()
CONFIG = STATE / '.env'
TABLES = ('users', 'courses', 'study_groups', 'enrollments', 'lessons', 'homework',
          'submissions', 'materials', 'questions', 'attempts', 'attempt_answers',
          'login_failures', 'audit_log', 'course_requests')


def settings():
    return dict(line.split('=', 1) for line in CONFIG.read_text(encoding='ascii').splitlines() if '=' in line)


def options(dbname='linguaguard', owner=False):
    cfg = settings()
    return dict(host='127.0.0.1', port=int(cfg['PGPORT']), dbname=dbname,
                user='lg_owner' if owner else 'lg_app',
                password=cfg['OWNER_PASSWORD' if owner else 'APP_PASSWORD'],
                connect_timeout=6, sslmode='disable', client_encoding='UTF8',
                application_name='LinguaGuard')


class Connection(extensions.connection):
    def execute(self, statement, args=None):
        cur = self.cursor(cursor_factory=extras.DictCursor)
        cur.execute(statement, args)
        return cur

    def executemany(self, statement, rows):
        with self.cursor() as cur:
            extras.execute_batch(cur, statement, rows, page_size=200)

    def __exit__(self, *args):
        try:
            return super().__exit__(*args)
        finally:
            self.close()


def connect(config=None):
    db = psycopg2.connect(connection_factory=Connection, **(config or options()))
    # Templates and datetime-local inputs expect ISO date, T and minutes.
    def local_minutes(value, cur):
        return value[:16].replace(' ', 'T') if value else value
    extensions.register_type(extensions.new_type((1114,), 'LOCAL_MINUTES', local_minutes), db)
    return db


def table_counts(db):
    return {name: db.execute(sql.SQL('SELECT count(*) FROM {}').format(sql.Identifier(name))).fetchone()[0]
            for name in TABLES}
