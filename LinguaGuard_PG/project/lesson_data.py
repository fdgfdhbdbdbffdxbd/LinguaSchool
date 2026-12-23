"""Load the same 5,200 demonstration lessons from the previous project."""
import csv
from pathlib import Path
from psycopg2.extras import execute_values
from database import connect

CSV = Path(__file__).resolve().parents[1] / 'lessons_export.csv'


def load_timetable(db):
    with CSV.open(encoding='utf-8-sig', newline='') as stream:
        data = list(csv.DictReader(stream, delimiter=';'))
    groups = {}
    lessons = []
    for item in data:
        gid = int(item['group_id'])
        course = int(item['teacher_id']) - 1
        group = (item['group_name'], course)
        if groups.setdefault(gid, group) != group:
            raise ValueError('Conflicting group in the demonstration snapshot')
        lessons.append((int(item['id']),gid,item['starts'],item['ends'],item['room'],item['topic']))
    if len(lessons)!=5200 or sorted(groups)!=list(range(1,13)):
        raise ValueError('Expected the original 5200 lessons and 12 study groups')
    with db.cursor() as cursor:
        execute_values(cursor,'INSERT INTO study_groups(id,title,course_id) VALUES %s',
                       [(gid, *groups[gid]) for gid in sorted(groups)])
        execute_values(cursor,'INSERT INTO lessons(id,group_id,starts,ends,room,topic) VALUES %s',lessons,page_size=500)
        cursor.execute("SELECT setval(pg_get_serial_sequence('lessons','id'),max(id)) FROM lessons")
        cursor.execute("SELECT setval(pg_get_serial_sequence('study_groups','id'),max(id)) FROM study_groups")


def export_lessons(dest):
    with connect() as db:
        rows = db.execute("""SELECT l.id, l.group_id, g.title, c.title, c.language, c.level,
            COALESCE(g.teacher_id,c.teacher_id), l.starts, l.ends, l.room, l.topic,
            CAST(EXTRACT(EPOCH FROM (l.ends-l.starts))/60 AS int)
            FROM lessons l JOIN study_groups g ON g.id=l.group_id
            JOIN courses c ON c.id=g.course_id ORDER BY l.id""")
        with dest.open('w', encoding='utf-8-sig', newline='') as fh:
            out=csv.writer(fh,delimiter=';')
            out.writerow(('id','group_id','group_name','course','language','level','teacher_id',
                          'starts','ends','room','topic','duration_minutes'))
            for row in rows:
                out.writerow([("'" + v) if isinstance(v,str) and v.lstrip().startswith(('=', '+', '-', '@')) else v
                              for v in row])
