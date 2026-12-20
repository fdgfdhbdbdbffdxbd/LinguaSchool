"""Reproducible synthetic timetable for the school demo."""
from datetime import date, datetime, timedelta
from pathlib import Path
import csv
import sqlite3
from contextlib import closing

HERE = Path(__file__).resolve().parent
SLOTS = [(2,9,0), (1,10,30), (2,12,0), (1,14,0), (2,16,0), (1,18,0)]
TOPICS = {
    1: ('Daily routines', 'Travel vocabulary', 'Asking for directions', 'At the café',
        'My family', 'Past Simple', 'Going shopping', 'A day in town', 'Free time',
        'Food and recipes', 'Future plans', 'At the airport', 'The weather', 'My first job'),
    2: ('Begrüßung', 'Meine Familie', 'Einkaufen', 'Im Café', 'Zahlen und Uhrzeit',
        'Mein Tag', 'Wegbeschreibung', 'Am Bahnhof', 'Schule und Beruf', 'Meine Wohnung',
        'Wochentage', 'Reisen', 'Essen und Trinken', 'Das Wetter')
}
MODES = ('Лексика', 'Аудирование', 'Практика диалога', 'Чтение', 'Письмо', 'Повторение')


def add_history(db, before=None):
    """Add 866 weekdays × 6 lessons to the four live demo lessons during seeding."""
    if db.execute('SELECT COUNT(*) FROM lessons').fetchone()[0] != 4:
        raise ValueError('Учебный архив создаётся только при первичном заполнении базы.')
    group_ids = {}
    for pair, label in enumerate(('Пн, Ср, Пт', 'Вт, Чт')):
        for course, hour, minute in SLOTS:
            if not pair and hour in (9, 18):
                gid = 1 if course == 1 else 2
            else:
                title = ('English A2' if course == 1 else 'Deutsch A1') + f' · {label} {hour:02d}:{minute:02d}'
                gid = db.execute('INSERT INTO study_groups(title,course_id) VALUES(?,?)', (title,course)).lastrowid
            group_ids[pair, hour] = gid
    day = before or date.today()
    days = []
    while len(days) < 866:
        day -= timedelta(days=1)
        if day.weekday()<5:
            days.append(day)
    rows = []
    counters = {}
    for day in reversed(days):
        for course, hour, minute in SLOTS:
            gid = group_ids[day.weekday()%2, hour]
            k = counters.get(gid,0)
            counters[gid] = k+1
            start = datetime(day.year,day.month,day.day,hour,minute)
            end = start + timedelta(minutes=80)
            topic = TOPICS[course][(k//3+gid)%len(TOPICS[course])]
            mode = MODES[(k+gid)%len(MODES)]
            room = 'Кабинет 204' if course == 1 else 'Кабинет 305'
            rows.append((gid, start.isoformat(timespec='minutes'), end.isoformat(timespec='minutes'), room, f'{topic} · {mode}'))
    db.executemany('INSERT INTO lessons(group_id,starts,ends,room,topic) VALUES(?,?,?,?,?)', rows)


def export_lessons(source, dest):
    """Snapshot for spreadsheet or DataLens import. No login data is exported."""
    with closing(sqlite3.connect(source.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        rows = db.execute("""SELECT l.id, l.group_id, g.title, c.title, c.language, c.level,
            c.teacher_id, l.starts, l.ends, l.room, l.topic,
            round((julianday(l.ends)-julianday(l.starts))*1440)
            FROM lessons l JOIN study_groups g ON g.id=l.group_id
            JOIN courses c ON c.id=g.course_id ORDER BY l.id""")
        with dest.open('w', encoding='utf-8-sig', newline='') as fh:
            out=csv.writer(fh,delimiter=';')
            out.writerow(('id','group_id','group_name','course','language','level','teacher_id',
                          'starts','ends','room','topic','duration_minutes'))
            for row in rows:
                out.writerow([("'" + v) if isinstance(v,str) and v.lstrip().startswith(('=', '+', '-', '@')) else v
                              for v in row])


if __name__ == '__main__':
    export_lessons(HERE/'instance'/'school.sqlite3', HERE.parent/'lessons_export.csv')
