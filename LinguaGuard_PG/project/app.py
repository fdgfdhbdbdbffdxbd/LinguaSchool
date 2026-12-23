"""LinguaGuard: локальная учебная ИС школы иностранных языков."""
from __future__ import annotations
import functools
import hmac
import json
import os
import re
import secrets
from psycopg2 import IntegrityError
from database import connect, table_counts
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from demo_accounts import DEMO_PASSWORD, is_demo
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for, Response
from werkzeug.security import generate_password_hash, check_password_hash

ROOT = Path(__file__).resolve().parent
HASH_METHOD = 'pbkdf2:sha256:600000'
ROLES = {'admin': 'Администратор', 'teacher': 'Преподаватель', 'student': 'Ученик'}

def get_db():
    if 'db' not in g:
        from flask import current_app
        g.db = connect(current_app.config['DATABASE'])
    return g.db

def query(sql, params=(), one=False):
    rows = get_db().execute(sql, params).fetchall()
    return (rows[0] if rows else None) if one else rows

def now_text():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')

def audit(action, kind='', obj='', detail=''):
    get_db().execute('INSERT INTO audit_log(created,actor_id,action,object_type,object_id,detail) VALUES(%s,%s,%s,%s,%s,%s)',
                     (now_text(), g.user['id'] if getattr(g,'user',None) else None, action, kind, str(obj), detail[:250]))

def require(*roles):
    def deco(fn):
        @functools.wraps(fn)
        def inner(*args, **kwargs):
            if not g.user:
                if request.endpoint == 'admin':
                    return redirect(url_for('login', next='admin'))
                return redirect(url_for('login'))
            if roles and g.user['role'] not in roles:
                abort(403)
            return fn(*args, **kwargs)
        return inner
    return deco

def course_access(course_id):
    c = query('SELECT * FROM courses WHERE id=%s',(course_id,),True)
    if not c: abort(404)
    if g.user['role']=='admin': return c
    if g.user['role']=='teacher' and (c['teacher_id']==g.user['id'] or query(
            'SELECT 1 FROM study_groups WHERE course_id=%s AND teacher_id=%s',
            (course_id,g.user['id']),True)): return c
    if g.user['role']=='student' and query('SELECT 1 FROM enrollments e JOIN study_groups s ON s.id=e.group_id WHERE e.user_id=%s AND s.course_id=%s',(g.user['id'],course_id),True): return c
    audit('access_denied','course',course_id);get_db().commit();abort(403)

def group_access(group_id):
    group=query('''SELECT s.*, COALESCE(s.teacher_id,c.teacher_id) AS instructor_id
                   FROM study_groups s JOIN courses c ON c.id=s.course_id WHERE s.id=%s''',(group_id,),True)
    if not group: abort(404)
    if g.user['role']=='admin': return group
    if g.user['role']=='teacher' and group['instructor_id']==g.user['id']: return group
    if g.user['role']=='student' and query('SELECT 1 FROM enrollments WHERE user_id=%s AND group_id=%s',
                                          (g.user['id'],group_id),True): return group
    audit('access_denied','group',group_id);get_db().commit();abort(403)

def visible_groups():
    sql='''SELECT s.id,s.title,s.course_id,c.title AS course,
                  COALESCE(s.teacher_id,c.teacher_id) AS teacher_id,u.name AS teacher
           FROM study_groups s JOIN courses c ON c.id=s.course_id
           JOIN users u ON u.id=COALESCE(s.teacher_id,c.teacher_id)'''
    if g.user['role']=='student': return query(sql+' WHERE s.id IN (SELECT group_id FROM enrollments WHERE user_id=%s) ORDER BY s.id',(g.user['id'],))
    if g.user['role']=='teacher': return query(sql+' WHERE COALESCE(s.teacher_id,c.teacher_id)=%s ORDER BY s.id',(g.user['id'],))
    return query(sql+' ORDER BY s.id')

def course_catalog():
    return query('SELECT id,title,language,level FROM courses ORDER BY title,id')

def submit_course_request(student_id, course_id):
    db = get_db()
    # The same lock serializes submission, review and manual enrollment.
    db.execute('SELECT pg_advisory_xact_lock(742903)')
    if not query('SELECT 1 FROM courses WHERE id=%s',(course_id,),True):
        abort(400,description='Выберите курс из списка.')
    if query('''SELECT 1 FROM enrollments e JOIN study_groups s ON s.id=e.group_id
                WHERE e.user_id=%s AND s.course_id=%s''',(student_id,course_id),True):
        abort(409,description='Вы уже зачислены на этот курс.')
    return db.execute('''INSERT INTO course_requests(student_id,course_id)
                         VALUES(%s,%s) ON CONFLICT DO NOTHING RETURNING id''',
                      (student_id,course_id)).fetchone()

def field(name, minimum=1, maximum=500):
    value=request.form.get(name,'').strip()
    if not minimum<=len(value)<=maximum: abort(400,description=f'Поле {name}: длина от {minimum} до {maximum}.')
    return value

def number(name, low=1, high=2147483647):
    try: n=int(request.form.get(name,''))
    except ValueError: abort(400,description=f'Поле {name} должно быть целым числом.')
    if not low<=n<=high: abort(400)
    return n

def date_field(name):
    value=field(name,16,16)
    try: datetime.strptime(value,'%Y-%m-%dT%H:%M')
    except ValueError: abort(400,description='Некорректная дата.')
    return value

def create_app(config=None):
    app=Flask(__name__)
    instance=Path(os.environ.get('LG_STATE_DIR', ROOT/'instance'));instance.mkdir(parents=True, exist_ok=True)
    keypath=instance/'secret.key'
    if not keypath.exists():
        try:
            fd=os.open(keypath,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,'w') as f:f.write(secrets.token_hex(32))
        except FileExistsError: pass
    app.config.update(SECRET_KEY=os.environ.get('SECRET_KEY') or keypath.read_text(), DATABASE=None,
                      MAX_CONTENT_LENGTH=128*1024,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',
                      SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE')=='1',PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
                      SESSION_REFRESH_EACH_REQUEST=False,TESTING=False)
    if config: app.config.update(config)
    # Used for an approximately uniform cost when a login name is unknown.
    dummy_hash=generate_password_hash('unmatchable-'+secrets.token_hex(16),method=HASH_METHOD)
    @app.teardown_appcontext
    def close_db(error):
        db=g.pop('db',None)
        if db: db.close()
    @app.before_request
    def security():
        g.user=None
        if session.get('uid'):
            u=query('SELECT * FROM users WHERE id=%s AND active=1',(session['uid'],),True)
            if u and u['session_version']==session.get('version') and time.time()-session.get('issued',0)<1800:g.user=u
            else:session.clear()
        if 'csrf' not in session:session['csrf']=secrets.token_urlsafe(32)
        if request.method=='POST':
            token=request.form.get('csrf','')
            if not token.isascii() or not hmac.compare_digest(token,session['csrf']):abort(400,description='Недействительный CSRF-токен. Обновите страницу.')
    @app.after_request
    def headers(r):
        r.headers['X-Content-Type-Options']='nosniff'
        r.headers['X-Frame-Options']='DENY'
        r.headers['Referrer-Policy']='same-origin'
        r.headers['Content-Security-Policy']="default-src 'self'; script-src 'none'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        r.headers['Cache-Control']='no-store'
        if app.config['SESSION_COOKIE_SECURE']:r.headers['Strict-Transport-Security']='max-age=31536000'
        return r
    @app.context_processor
    def context():return {'user':g.user,'csrf':session.get('csrf'),'roles':ROLES}
    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(409)
    @app.errorhandler(413)
    @app.errorhandler(429)
    def error(e):return render_template('error.html',code=e.code,message=e.description),e.code
    @app.errorhandler(500)
    def error500(e):return render_template('error.html',code=500,message='Внутренняя ошибка. Обратитесь к администратору.'),500

    def open_session(u):
        session.clear()
        session.update(uid=u['id'], version=u['session_version'], issued=time.time(), csrf=secrets.token_urlsafe(32))
        session.permanent = True
        g.user = u

    @app.route('/register', methods=['GET', 'POST'])
    def register():
        if g.user:
            return redirect(url_for('dashboard'))
        if request.method == 'GET':
            return render_template('register.html',catalog=course_catalog())

        def invalid(message, status=400):
            return render_template('register.html', error=message,catalog=course_catalog()), status

        # The public form never grants staff rights or access to a group.
        if request.form.get('role', 'student') != 'student':
            abort(403, description='Самостоятельно можно создать только аккаунт ученика.')
        name = request.form.get('name', '').strip()
        username = request.form.get('username', '').strip().lower()
        password = request.form.get('password', '')
        if not 2 <= len(name) <= 100:
            return invalid('Укажите имя длиной от 2 до 100 символов.')
        if any(char.isnumeric() for char in name):
            return invalid('Имя и фамилия не должны содержать цифры.')
        if not re.fullmatch(r'[a-z0-9_.-]{3,40}', username):
            return invalid('В логине нужно от 3 до 40 символов. Допустимы латинские буквы, цифры, точка, дефис и подчёркивание.')
        if not 9 <= len(password) <= 128 or password != password.strip():
            return invalid('Укажите от 9 до 128 символов без пробелов по краям.')
        if password != request.form.get('repeat'):
            return invalid('Введённые пароли не совпадают.')
        course_id = None
        if request.form.get('course_id'):
            course_id = request.form.get('course_id', type=int)
            if not course_id or not 1 <= course_id <= 2147483647 or not query(
                    'SELECT 1 FROM courses WHERE id=%s',(course_id,),True):
                return invalid('Выберите курс из списка.')
        db = get_db()
        try:
            uid = db.execute("INSERT INTO users(username,name,password_hash,role) VALUES(%s,%s,%s,'student') RETURNING id",
                             (username,name,generate_password_hash(password,method=HASH_METHOD))).fetchone()['id']
        except IntegrityError:
            db.rollback()
            return invalid('Логин уже занят. Выберите другой или войдите в существующий аккаунт.', 409)
        u = query('SELECT * FROM users WHERE id=%s', (uid,), True)
        g.user = u
        audit('user_registered', 'user', uid, 'Самостоятельная регистрация')
        if course_id:
            entry = submit_course_request(uid, course_id)
            audit('course_requested','course_request',entry['id'],f'course={course_id}')
        audit('login_ok', 'auth')
        db.commit()
        open_session(u)
        if course_id:
            flash('Аккаунт создан. Заявка на курс отправлена администратору.')
            return redirect(url_for('courses'))
        flash('Аккаунт создан. Вы можете подать заявку в разделе «Мои курсы».')
        return redirect(url_for('dashboard'))

    @app.route('/login',methods=['GET','POST'])
    def login():
        if request.method=='POST':
            username=field('username',1,80).lower(); password=field('password',1,128)
            ip=request.remote_addr or ''; cutoff=int(time.time())-300
            get_db().execute('DELETE FROM login_failures WHERE created<%s',(cutoff,))
            count=query('SELECT count(*) n FROM login_failures WHERE username=%s OR ip=%s',(username,ip),True)['n']
            if count>=10:get_db().commit();abort(429,description='Слишком много неудачных входов. Подождите 5 минут.')
            u=query('SELECT * FROM users WHERE username=%s',(username,),True)
            valid=check_password_hash(u['password_hash'] if u else dummy_hash,password)
            if not u or not valid or not u['active']:
                get_db().execute('INSERT INTO login_failures(username,ip,created) VALUES(%s,%s,%s)',(username,ip,int(time.time())))
                audit('login_failed','auth');get_db().commit();flash('Неверный логин или пароль.','error')
                return render_template('login.html'),401
            open_session(u)
            get_db().execute('DELETE FROM login_failures WHERE username=%s',(username,));audit('login_ok','auth');get_db().commit()
            return redirect(url_for('admin' if request.args.get('next') == 'admin' else 'dashboard'))
        return render_template('login.html')
    @app.post('/logout')
    @require()
    def logout():
        get_db().execute('UPDATE users SET session_version=session_version+1 WHERE id=%s',(g.user['id'],));audit('logout','auth');get_db().commit();session.clear();return redirect(url_for('login'))
    @app.route('/password',methods=['GET','POST'])
    @require()
    def password():
        if request.method=='POST':
            old=field('old',1,128);new=field('new',12,128)
            if not check_password_hash(g.user['password_hash'],old):abort(400,description='Текущий пароль неверен.')
            get_db().execute('UPDATE users SET password_hash=%s,session_version=session_version+1 WHERE id=%s',(generate_password_hash(new,method=HASH_METHOD),g.user['id']))
            audit('password_changed','user',g.user['id']);get_db().commit();session.clear();return redirect(url_for('login'))
        return render_template('password.html')
    @app.get('/')
    @require()
    def dashboard():
        groups=visible_groups()
        attempts=query('SELECT a.*,u.name FROM attempts a JOIN users u ON u.id=a.student_id WHERE a.student_id=%s ORDER BY a.id DESC LIMIT 5',(g.user['id'],)) if g.user['role']=='student' else []
        return render_template('dashboard.html',groups=groups,attempts=attempts)
    @app.get('/courses')
    @require()
    def courses():
        columns = 'SELECT c.*,u.name teacher FROM courses c JOIN users u ON u.id=c.teacher_id'
        if g.user['role']=='admin':
            cs=query(columns+' ORDER BY c.id')
        elif g.user['role']=='teacher':
            cs=query(columns+''' WHERE c.teacher_id=%s OR EXISTS
                                 (SELECT 1 FROM study_groups s WHERE s.course_id=c.id AND s.teacher_id=%s)
                                 ORDER BY c.id''',(g.user['id'],g.user['id']))
            for c in cs:
                c['teacher'] = g.user['name']
        else:
            cs=query('''SELECT c.*,string_agg(DISTINCT u.name, ', ' ORDER BY u.name) AS teacher
                        FROM courses c JOIN study_groups s ON s.course_id=c.id
                        JOIN enrollments e ON e.group_id=s.id
                        JOIN users u ON u.id=COALESCE(s.teacher_id,c.teacher_id)
                        WHERE e.user_id=%s GROUP BY c.id ORDER BY c.id''',(g.user['id'],))
            apps=query('''SELECT DISTINCT ON (r.course_id) r.*, c.title, u.name AS teacher
                          FROM course_requests r JOIN courses c ON c.id=r.course_id
                          LEFT JOIN users u ON u.id=r.teacher_id
                          WHERE r.student_id=%s ORDER BY r.course_id,r.id DESC''',(g.user['id'],))
            unavailable={c['id'] for c in cs} | {r['course_id'] for r in apps if r['status']=='pending'}
            return render_template('courses.html',courses=cs,applications=apps,
                                   catalog=[c for c in course_catalog() if c['id'] not in unavailable])
        return render_template('courses.html',courses=cs)

    @app.post('/courses/request')
    @require('student')
    def request_course():
        cid = number('course_id')
        entry = submit_course_request(g.user['id'], cid)
        if entry:
            audit('course_requested','course_request',entry['id'],f'course={cid}')
            flash('Заявка отправлена администратору.')
        else:
            flash('Заявка на этот курс уже ожидает решения.')
        get_db().commit()
        return redirect(url_for('courses'))

    @app.route('/courses/<int:cid>',methods=['GET','POST'])
    @require()
    def course(cid):
        c=course_access(cid)
        can_publish = g.user['role']=='admin' or (g.user['role']=='teacher' and c['teacher_id']==g.user['id'])
        if request.method=='POST':
            if not can_publish:abort(403)
            cur=get_db().execute('INSERT INTO materials(course_id,title,body) VALUES(%s,%s,%s) RETURNING id',(cid,field('title',1,120),field('body',1,30000)))
            audit('material_created','material',cur.fetchone()['id']);get_db().commit();flash('Материал добавлен.');return redirect(url_for('course',cid=cid))
        return render_template('course.html',course=c,can_publish=can_publish,materials=query('SELECT id,title FROM materials WHERE course_id=%s',(cid,)))
    @app.get('/materials/<int:mid>')
    @require()
    def material(mid):
        m=query('SELECT * FROM materials WHERE id=%s',(mid,),True)
        if not m:abort(404)
        course_access(m['course_id']);audit('material_view','material',mid);get_db().commit()
        return render_template('material.html',material=m,stamp=f"Копия для {g.user['name']} · ID {g.user['id']} · {now_text()}")
    @app.get('/materials/<int:mid>/download')
    @require()
    def download(mid):
        m=query('SELECT * FROM materials WHERE id=%s',(mid,),True)
        if not m:abort(404)
        course_access(m['course_id']);audit('material_download','material',mid);get_db().commit()
        content=f"LinguaGuard — учебный материал\n{m['title']}\nКопия для: {g.user['name']} (ID {g.user['id']})\n{now_text()}\nНе передавайте материал другим пользователям.\n\n{m['body']}"
        return Response(content,content_type='text/plain; charset=utf-8',headers={'Content-Disposition':f'attachment; filename="material-{mid}-user-{g.user["id"]}.txt"'})
    @app.get('/schedule')
    @require()
    def schedule():
        groups = visible_groups()
        ids = [group['id'] for group in groups]
        scope = request.args.get('scope', 'all')
        if scope not in ('all','next','past'):
            abort(400)
        page = request.args.get('page',1,type=int)
        if page < 1 or page > 1000000:
            abort(400)
        size = 20
        where = " WHERE l.group_id IN (" + (','.join('%s' for _ in ids) or 'NULL') + ")"
        params = list(ids)
        if scope != 'all':
            where += " AND l.ends " + ('>=%s' if scope=='next' else '<%s')
            params.append(datetime.now().isoformat(timespec='minutes'))
        total = query("SELECT count(*) n FROM lessons l"+where, params, True)['n']
        pages = max(1, (total+size-1)//size)
        page = min(page,pages)
        sql = """SELECT l.*,s.title AS group_title,c.title course,u.name teacher FROM lessons l
            JOIN study_groups s ON s.id=l.group_id JOIN courses c ON c.id=s.course_id
            JOIN users u ON u.id=COALESCE(s.teacher_id,c.teacher_id)"""
        order = ' ORDER BY l.starts ASC, l.id' if scope=='next' else ' ORDER BY l.starts DESC, l.id'
        lessons = query(sql+where+order+' LIMIT %s OFFSET %s', [*params,size,(page-1)*size])
        return render_template('schedule.html',groups=groups,lessons=lessons,total=total,scope=scope,page=page,pages=pages)
    @app.post('/lessons/save')
    @require('admin','teacher')
    def lesson_save():
        gid=number('group_id');group=group_access(gid);start=date_field('starts');end=date_field('ends');room=field('room',1,80);topic=field('topic',1,150)
        if end<=start:abort(400,description='Конец занятия должен быть позже начала.')
        lid=number('id',0) if request.form.get('id') else 0
        if lid:
            old=query('SELECT * FROM lessons WHERE id=%s',(lid,),True)
            if not old:abort(404)
            group_access(old['group_id'])
        teacher=group['instructor_id']
        get_db().execute('SELECT pg_advisory_xact_lock(742901)')
        clash=query('SELECT l.id FROM lessons l JOIN study_groups s ON s.id=l.group_id JOIN courses c ON c.id=s.course_id WHERE l.id<>%s AND l.starts<%s AND l.ends>%s AND (l.group_id=%s OR COALESCE(s.teacher_id,c.teacher_id)=%s OR l.room=%s)',(lid,end,start,gid,teacher,room),True)
        if clash:abort(409,description='Пересечение по группе, преподавателю или аудитории.')
        if lid:get_db().execute('UPDATE lessons SET group_id=%s,starts=%s,ends=%s,room=%s,topic=%s WHERE id=%s',(gid,start,end,room,topic,lid))
        else:lid=get_db().execute('INSERT INTO lessons(group_id,starts,ends,room,topic) VALUES(%s,%s,%s,%s,%s) RETURNING id',(gid,start,end,room,topic)).fetchone()['id']
        audit('lesson_saved','lesson',lid);get_db().commit();flash('Расписание обновлено.');return redirect(url_for('schedule'))
    @app.post('/lessons/<int:lid>/delete')
    @require('admin','teacher')
    def lesson_delete(lid):
        l=query('SELECT * FROM lessons WHERE id=%s',(lid,),True)
        if not l:abort(404)
        group_access(l['group_id']);get_db().execute('DELETE FROM lessons WHERE id=%s',(lid,));audit('lesson_deleted','lesson',lid);get_db().commit();return redirect(url_for('schedule'))
    @app.route('/homework',methods=['GET','POST'])
    @require()
    def homework():
        if request.method=='POST':
            if g.user['role']=='student':abort(403)
            gid=number('group_id');group_access(gid)
            cur=get_db().execute('INSERT INTO homework(group_id,title,body,due) VALUES(%s,%s,%s,%s) RETURNING id',(gid,field('title',1,150),field('body',1,10000),date_field('due')))
            audit('homework_created','homework',cur.fetchone()['id']);get_db().commit();flash('Задание опубликовано.');return redirect(url_for('homework'))
        groups = visible_groups()
        group_ids = [group['id'] for group in groups]
        if g.user['role'] == 'student':
            items = query('''SELECT h.*, g.title AS group_title, s.id AS submission_id,
                                    s.submitted, s.grade
                             FROM homework h JOIN study_groups g ON g.id=h.group_id
                             LEFT JOIN submissions s ON s.homework_id=h.id AND s.student_id=%s
                             WHERE h.group_id=ANY(%s) ORDER BY h.due, h.id''',
                          (g.user['id'], group_ids))
        else:
            items = query('''SELECT h.*, g.title AS group_title,
                                    count(s.id) AS submission_count,
                                    count(s.id) FILTER (WHERE s.grade IS NULL) AS pending_count
                             FROM homework h JOIN study_groups g ON g.id=h.group_id
                             LEFT JOIN submissions s ON s.homework_id=h.id
                             WHERE h.group_id=ANY(%s) GROUP BY h.id,g.title ORDER BY h.due,h.id''',
                          (group_ids,))
        return render_template('homework.html', items=items, groups=groups)
    @app.route('/homework/<int:hid>',methods=['GET','POST'])
    @require()
    def homework_detail(hid):
        h=query('SELECT * FROM homework WHERE id=%s',(hid,),True)
        if not h:abort(404)
        group_access(h['group_id'])
        if request.method=='POST':
            if g.user['role']!='student':abort(403)
            answer=field('answer',1,10000)
            # Saving and auditing are atomic. Show confirmation only after commit.
            db = get_db()
            submission = db.execute('''INSERT INTO submissions(homework_id,student_id,answer,submitted)
                VALUES(%s,%s,%s,%s)
                ON CONFLICT(homework_id,student_id) DO UPDATE SET
                    answer=excluded.answer, submitted=excluded.submitted, grade=NULL, feedback=''
                RETURNING id''', (hid, g.user['id'], answer, datetime.now())).fetchone()
            audit('homework_submitted', 'homework', hid, f"submission_id={submission['id']}")
            db.commit()
            flash(f"Работа №{submission['id']} сохранена и ожидает проверки.")
            return redirect(url_for('homework_detail', hid=hid))
        if g.user['role']=='student':subs=query('SELECT s.*,u.name FROM submissions s JOIN users u ON u.id=s.student_id WHERE s.homework_id=%s AND s.student_id=%s',(hid,g.user['id']))
        else:subs=query('SELECT s.*,u.name FROM submissions s JOIN users u ON u.id=s.student_id WHERE s.homework_id=%s',(hid,))
        return render_template('homework_detail.html',homework=h,submissions=subs)
    @app.post('/submissions/<int:sid>/grade')
    @require('admin','teacher')
    def grade(sid):
        s=query('SELECT s.*,h.group_id FROM submissions s JOIN homework h ON h.id=s.homework_id WHERE s.id=%s',(sid,),True)
        if not s:abort(404)
        group_access(s['group_id']);n=number('grade',0,100);feedback=field('feedback',0,3000)
        get_db().execute('UPDATE submissions SET grade=%s,feedback=%s WHERE id=%s',(n,feedback,sid));audit('homework_graded','submission',sid,f'grade={n}');get_db().commit();return redirect(url_for('homework_detail',hid=s['homework_id']))
    @app.get('/placement')
    @require('student')
    def placement():
        return render_template('placement.html',attempts=query('SELECT id,started,finished,score,total,level FROM attempts WHERE student_id=%s ORDER BY id DESC',(g.user['id'],)))
    @app.post('/placement/start')
    @require('student')
    def placement_start():
        db=get_db();db.execute('SELECT pg_advisory_xact_lock(742901)')
        old=query('SELECT * FROM attempts WHERE student_id=%s AND finished IS NULL',(g.user['id'],),True)
        if old and int(time.time())-old['started']<=900:db.commit();return redirect(url_for('attempt',aid=old['id']))
        if old:db.execute('UPDATE attempts SET finished=%s,level=%s WHERE id=%s',(int(time.time()),'Истекло',old['id']))
        questions=[dict(x) for x in query('SELECT id,prompt,choices,correct FROM questions WHERE active=1 ORDER BY id')]
        if not questions:abort(409,description='Банк вопросов пуст.')
        aid=db.execute('INSERT INTO attempts(student_id,started,total,snapshot) VALUES(%s,%s,%s,%s) RETURNING id',(g.user['id'],int(time.time()),len(questions),json.dumps(questions,ensure_ascii=False))).fetchone()['id']
        audit('test_started','attempt',aid);db.commit();return redirect(url_for('attempt',aid=aid))
    @app.route('/attempts/<int:aid>',methods=['GET','POST'])
    @require('student')
    def attempt(aid):
        a=query('SELECT * FROM attempts WHERE id=%s AND student_id=%s',(aid,g.user['id']),True)
        if not a:abort(404)
        if a['finished'] is not None:
            if request.method=='POST':abort(409,description='Попытка уже завершена.')
            return render_template('result.html',attempt=a)
        if int(time.time())-a['started']>900:
            get_db().execute('UPDATE attempts SET finished=%s,level=%s WHERE id=%s AND finished IS NULL',(int(time.time()),'Истекло',aid));audit('test_expired','attempt',aid);get_db().commit();return redirect(url_for('attempt',aid=aid))
        questions=json.loads(a['snapshot'])
        if request.method=='POST':
            answers={q['id']:number('q_'+str(q['id']),0,3) for q in questions}
            score=sum(answers[q['id']]==q['correct'] for q in questions)
            ratio=score/len(questions);level='A1' if ratio<.34 else 'A2' if ratio<.59 else 'B1' if ratio<.84 else 'B2'
            db=get_db();db.execute('SELECT pg_advisory_xact_lock(742901)')
            cur=db.execute('UPDATE attempts SET finished=%s,score=%s,level=%s WHERE id=%s AND finished IS NULL',(int(time.time()),score,level,aid))
            if cur.rowcount!=1:abort(409)
            db.executemany('INSERT INTO attempt_answers(attempt_id,question_id,chosen,is_correct) VALUES(%s,%s,%s,%s)',[(aid,q['id'],answers[q['id']],int(answers[q['id']]==q['correct'])) for q in questions])
            audit('test_completed','attempt',aid,f'score={score}/{len(questions)}');db.commit();return redirect(url_for('attempt',aid=aid))
        public=[{'id':q['id'],'prompt':q['prompt'],'choices':json.loads(q['choices'])} for q in questions]
        return render_template('attempt.html',questions=public,attempt=a,minutes=max(1,(900-int(time.time())+a['started'])//60))
    @app.get('/results')
    @require('admin','teacher')
    def results():
        sql='SELECT a.id,a.started,a.finished,a.score,a.total,a.level,u.name FROM attempts a JOIN users u ON u.id=a.student_id'
        if g.user['role']=='teacher':sql+=' WHERE a.student_id IN (SELECT e.user_id FROM enrollments e JOIN study_groups s ON s.id=e.group_id JOIN courses c ON c.id=s.course_id WHERE COALESCE(s.teacher_id,c.teacher_id)=%s)';rows=query(sql+' ORDER BY a.id DESC',(g.user['id'],))
        else:rows=query(sql+' ORDER BY a.id DESC')
        return render_template('results.html',attempts=rows)
    def validate_profile():
        username = field('username', 3, 40).lower()
        if not re.fullmatch(r'[a-z0-9_.-]+', username):
            abort(400, description='В логине допустимы латинские буквы, цифры, точка, дефис и подчёркивание.')
        role = field('role', 1, 20)
        if role not in ROLES:
            abort(400, description='Выберите роль из списка.')
        return username, field('name', 2, 100), role

    def start_admin_write():
        # Recheck the actor under the write lock, including for two simultaneous admins.
        db = get_db()
        db.execute('SELECT pg_advisory_xact_lock(742901)')
        if not query("SELECT 1 FROM users WHERE id=%s AND active=1 AND role='admin' AND session_version=%s",
                     (g.user['id'], g.user['session_version']), True):
            abort(403)
        return db

    def target_user(uid):
        if uid > 2147483647:
            abort(404)
        target = query('SELECT id,username,name,role,active,session_version FROM users WHERE id=%s', (uid,), True)
        if not target:
            abort(404)
        if request.method == 'POST' and 'version' in request.form and number('version') != target['session_version']:
            abort(409, description='Данные пользователя изменились. Заново откройте карточку.')
        return target

    @app.route('/admin', methods=['GET', 'POST'], strict_slashes=False)
    @require('admin')
    def admin():
        if request.method == 'POST':
            username, name, role = validate_profile()
            password = field('password', 12, 128)
            db = start_admin_write()
            try:
                uid = db.execute('INSERT INTO users(username,name,password_hash,role) VALUES(%s,%s,%s,%s) RETURNING id',
                                 (username, name, generate_password_hash(password, method=HASH_METHOD), role)).fetchone()['id']
            except IntegrityError:
                abort(409, description='Логин уже занят.')
            audit('user_created', 'user', uid, f'{username} · {ROLES[role]}')
            db.commit()
            flash('Пользователь создан.')
            return redirect(url_for('admin'))
        users = query('SELECT id,username,name,role,active,session_version FROM users ORDER BY id')
        enrollments = query('SELECT e.*,u.name,s.title FROM enrollments e JOIN users u ON u.id=e.user_id JOIN study_groups s ON s.id=e.group_id')
        pending = query('''SELECT r.id,r.status,r.created_at,c.title,
                                  student.name AS student,student.username, count(*) OVER () pending_count
                           FROM course_requests r JOIN courses c ON c.id=r.course_id
                           JOIN users student ON student.id=r.student_id
                           WHERE r.status='pending'
                           ORDER BY r.id LIMIT 5''')
        teachers = active_teachers() if pending else []
        return render_template('admin.html', users=users, groups=visible_groups(),
                               enrollments=enrollments, courses=query('SELECT * FROM courses'),
                               pending=pending, pending_count=pending[0]['pending_count'] if pending else 0,
                               teachers=teachers)

    @app.route('/admin/users/<int:uid>/edit', methods=['GET', 'POST'])
    @require('admin')
    def edit_user(uid):
        if request.method == 'GET':
            u = target_user(uid)
            return render_template('edit_user.html', target=u, demo=is_demo(u),
                courses=query('SELECT title FROM courses WHERE teacher_id=%s UNION SELECT title FROM study_groups WHERE teacher_id=%s',(uid,uid)),
                teachers=query("SELECT id,name FROM users WHERE role='teacher' AND active=1 AND id<>%s", (uid,)),
                groups=query('SELECT s.title FROM enrollments e JOIN study_groups s ON s.id=e.group_id WHERE e.user_id=%s', (uid,)))
        db = start_admin_write()
        u = target_user(uid)
        username, name, role = validate_profile()
        if uid == g.user['id'] and role != 'admin':
            abort(400, description='Нельзя изменять собственную роль.')
        changes = []
        if username != u['username']:
            changes.append(f"Логин: {u['username']} → {username}")
        if name != u['name']:
            changes.append('Изменено имя')
        if role != u['role']:
            changes.append(f"Роль: {ROLES[u['role']]} → {ROLES[role]}")
            if query('SELECT 1 FROM courses WHERE teacher_id=%s UNION ALL SELECT 1 FROM study_groups WHERE teacher_id=%s',(uid,uid),True):
                if not request.form.get('replacement'):
                    abort(409, description='Перед сменой роли выберите нового преподавателя для курсов.')
                replacement = number('replacement')
                if not query("SELECT 1 FROM users WHERE id=%s AND id<>%s AND active=1 AND role='teacher'",
                             (replacement, uid), True):
                    abort(400, description='Нужен другой действующий преподаватель.')
                db.execute('SELECT pg_advisory_xact_lock(742901)')
                if query("""SELECT 1 FROM lessons a
                          JOIN study_groups ga ON ga.id=a.group_id JOIN courses ca ON ca.id=ga.course_id
                          JOIN lessons b ON b.starts<a.ends AND b.ends>a.starts
                          JOIN study_groups gb ON gb.id=b.group_id JOIN courses cb ON cb.id=gb.course_id
                          WHERE COALESCE(ga.teacher_id,ca.teacher_id)=%s AND COALESCE(gb.teacher_id,cb.teacher_id)=%s LIMIT 1""", (uid, replacement), True):
                    abort(409, description='У выбранного преподавателя пересекаются занятия. Измените расписание или выберите другого.')
                db.execute('UPDATE courses SET teacher_id=%s WHERE teacher_id=%s', (replacement, uid))
                db.execute('UPDATE study_groups SET teacher_id=%s WHERE teacher_id=%s',(replacement,uid))
                changes.append(f'Курсы переданы преподавателю №{replacement}')
            groups = query('SELECT group_id FROM enrollments WHERE user_id=%s', (uid,))
            if groups:
                if request.form.get('withdraw') != '1':
                    abort(409, description='Подтвердите отчисление из групп перед сменой роли.')
                db.execute('DELETE FROM enrollments WHERE user_id=%s', (uid,))
                for group in groups:
                    audit('enrollment_removed', 'group', group['group_id'], f'user={uid}')
        if not changes:
            flash('Данные остались прежними.')
            return redirect(url_for('admin'))
        try:
            db.execute('UPDATE users SET username=%s,name=%s,role=%s,session_version=session_version+1 WHERE id=%s',
                       (username, name, role, uid))
        except IntegrityError:
            abort(409, description='Логин уже занят.')
        audit('user_updated', 'user', uid, ' · '.join(changes))
        db.commit()
        if uid == g.user['id']:
            session.clear()
            flash('Профиль обновлён. Войдите заново.')
            return redirect(url_for('login'))
        flash('Изменения сохранены. Прежние сеансы пользователя завершены.')
        return redirect(url_for('admin'))

    @app.post('/admin/users/<int:uid>/toggle')
    @require('admin')
    def toggle_user(uid):
        if uid == g.user['id']:
            abort(400, description='Нельзя отключить себя.')
        db = start_admin_write()
        u = target_user(uid)
        db.execute('UPDATE users SET active=1-active,session_version=session_version+1 WHERE id=%s', (uid,))
        audit('user_disabled' if u['active'] else 'user_enabled', 'user', uid)
        db.commit()
        flash('Доступ закрыт.' if u['active'] else 'Доступ восстановлен.')
        return redirect(url_for('admin'))

    @app.post('/admin/users/<int:uid>/password', defaults={'reset': False})
    @app.post('/admin/users/<int:uid>/reset-password', defaults={'reset': True})
    @require('admin')
    def admin_password(uid, reset):
        if uid == g.user['id']:
            abort(400, description='Для своей записи выберите «Сменить пароль» в личном кабинете.')
        db = start_admin_write()
        u = target_user(uid)
        if reset:
            if request.form.get('confirm') != 'yes':
                abort(400, description='Подтвердите сброс пароля.')
            new = DEMO_PASSWORD if is_demo(u) else secrets.token_urlsafe(15)
        else:
            new = field('new', 12, 128)
            if new != request.form.get('repeat'):
                abort(400, description='Введённые пароли не совпадают.')
        db.execute('UPDATE users SET password_hash=%s,session_version=session_version+1 WHERE id=%s',
                   (generate_password_hash(new, method=HASH_METHOD), uid))
        db.execute('DELETE FROM login_failures WHERE username=%s', (u['username'],))
        audit('password_reset' if reset else 'admin_password_set', 'user', uid)
        db.commit()
        if reset:
            # Only in this no-store response. Do not flash a password into Flask's signed cookie.
            return render_template('reset_done.html', target=u, password=new, demo=is_demo(u))
        flash('Пароль изменён. Прежние сеансы пользователя завершены.')
        return redirect(url_for('admin'))

    @app.get('/admin/journal')
    @require('admin')
    def user_journal():
        labels = {
            'user_registered': 'Регистрация ученика',
            'user_created': 'Создание записи', 'user_updated': 'Изменение профиля',
            'user_toggled': 'Смена статуса', 'user_enabled': 'Доступ открыт',
            'user_disabled': 'Доступ закрыт', 'password_reset': 'Сброс пароля',
            'admin_password_set': 'Назначение пароля', 'password_changed': 'Смена своего пароля',
            'enrollment_added': 'Зачисление', 'enrollment_removed': 'Отчисление',
            'demo_password_updated': 'Обновление демопароля',
        }
        uid = request.args.get('user_id', '')
        if uid and not re.fullmatch('[1-9][0-9]{0,9}', uid):
            abort(400)
        action = request.args.get('action', '')
        if action and action not in labels:
            abort(400)
        page = request.args.get('page', 1, type=int)
        if not 1 <= page <= 1000000:
            abort(400)
        sql = """SELECT a.*, op.username actor, target.username target, target.id target_id, s.title
                 FROM audit_log a LEFT JOIN users op ON op.id=a.actor_id
                 JOIN users target ON target.id=CASE
                   WHEN a.object_type='user' THEN CAST(a.object_id AS INTEGER)
                   WHEN a.object_type='group' AND left(a.detail,5)='user=' THEN CAST(substr(a.detail,6) AS INTEGER) END
                 LEFT JOIN study_groups s ON a.object_type='group' AND s.id::text=a.object_id
                 WHERE a.action IN (""" + ','.join('%s' for _ in labels) + ')'
        params = list(labels)
        if uid:
            sql += ' AND target.id=%s'
            params.append(int(uid))
        if action:
            sql += ' AND a.action=%s'
            params.append(action)
        rows = query(sql + ' ORDER BY a.id DESC LIMIT 26 OFFSET %s', [*params, (page - 1) * 25])
        return render_template('journal.html', events=rows[:25], more=len(rows)>25, page=page,
                               labels=labels, uid=uid, action=action,
                               users=query('SELECT id, username, name FROM users ORDER BY username'))

    def active_teachers():
        return query("SELECT id,name FROM users WHERE role='teacher' AND active=1 ORDER BY name,id")

    @app.get('/admin/course-requests')
    @require('admin')
    def admin_course_requests():
        entries=query('''SELECT r.*, c.title, student.name AS student, student.username,
                                teacher.name AS teacher, grp.title AS group_title
                         FROM course_requests r JOIN courses c ON c.id=r.course_id
                         JOIN users student ON student.id=r.student_id
                         LEFT JOIN users teacher ON teacher.id=r.teacher_id
                         LEFT JOIN study_groups grp ON grp.id=r.group_id
                         ORDER BY (r.status='pending') DESC, r.id DESC''')
        teachers=active_teachers()
        return render_template('course_requests.html', entries=entries,teachers=teachers)

    @app.post('/admin/course-requests/<int:rid>/decision')
    @require('admin')
    def review_course_request(rid):
        db = start_admin_write()
        db.execute('SELECT pg_advisory_xact_lock(742903)')
        entry = query('''SELECT r.*, u.role AS student_role, u.active AS student_active
                         FROM course_requests r JOIN users u ON u.id=r.student_id
                         WHERE r.id=%s FOR UPDATE OF r''',(rid,),True)
        if not entry: abort(404)
        if entry['status']!='pending':
            abort(409,description='По заявке уже принято решение.')
        action=request.form.get('decision')
        if action not in ('approved','rejected'): abort(400)
        note=field('note',0,500)
        teacher_id,group_id=None,None
        if action=='approved':
            if entry['student_role']!='student' or not entry['student_active']:
                abort(409,description='Аккаунт ученика должен быть активен.')
            teacher_id=number('teacher_id')
            teacher=query("SELECT name FROM users WHERE id=%s AND role='teacher' AND active=1",(teacher_id,),True)
            if not teacher:
                abort(400,description='Выберите действующего преподавателя.')
            cid=entry['course_id']
            if query('''SELECT 1 FROM enrollments e JOIN study_groups s ON s.id=e.group_id
                        WHERE e.user_id=%s AND s.course_id=%s''',(entry['student_id'],cid),True):
                abort(409,description='Ученик уже зачислен вручную. Закройте заявку отказом с пояснением.')
            group=query('''SELECT s.id FROM study_groups s JOIN courses c ON c.id=s.course_id
                           WHERE c.id=%s AND COALESCE(s.teacher_id,c.teacher_id)=%s
                           ORDER BY s.id LIMIT 1''',(cid,teacher_id),True)
            if group:
                group_id=group['id']
            else:
                group_id=db.execute('''INSERT INTO study_groups(title,course_id,teacher_id)
                                       VALUES(%s,%s,%s) RETURNING id''',
                                    (f"Группа · {teacher['name'][:64]}",cid,teacher_id)).fetchone()['id']
                audit('group_created','group',group_id,f'course={cid}')
            db.execute('INSERT INTO enrollments(user_id,group_id) VALUES(%s,%s)',(entry['student_id'],group_id))
            audit('enrollment_added','group',group_id,f"user={entry['student_id']}")
        db.execute('''UPDATE course_requests SET status=%s, decided_at=LOCALTIMESTAMP,
                      decided_by=%s,teacher_id=%s,group_id=%s,note=%s WHERE id=%s''',
                   (action,g.user['id'],teacher_id,group_id,note,rid))
        audit('course_request_'+action,'course_request',rid,f'course={entry["course_id"]}')
        db.commit()
        flash('Заявка одобрена, ученик зачислен.' if action=='approved' else 'Заявка отклонена.')
        return redirect(url_for('admin' if request.form.get('from_dashboard') == '1' else 'admin_course_requests'))

    @app.post('/admin/enroll')
    @require('admin')
    def enroll():
        db = start_admin_write()
        uid=number('user_id');gid=number('group_id')
        if request.form.get('remove') != '1' and not query("SELECT 1 FROM users WHERE id=%s AND role='student' AND active=1",(uid,),True):abort(400)
        db.execute('SELECT pg_advisory_xact_lock(742903)')
        group_access(gid)
        if request.form.get('remove')=='1':cur=db.execute('DELETE FROM enrollments WHERE user_id=%s AND group_id=%s',(uid,gid));action='enrollment_removed'
        else:cur=db.execute('INSERT INTO enrollments(user_id,group_id) VALUES(%s,%s) ON CONFLICT DO NOTHING',(uid,gid));action='enrollment_added'
        if cur.rowcount:
            audit(action,'group',gid,f'user={uid}')
        else:
            flash('Состав группы не изменился.')
        db.commit()
        return redirect(url_for('admin'))
    @app.post('/admin/courses')
    @require('admin')
    def add_course():
        tid=number('teacher_id')
        if not query("SELECT 1 FROM users WHERE id=%s AND role='teacher' AND active=1",(tid,),True):abort(400)
        cid=get_db().execute('INSERT INTO courses(title,language,level,description,teacher_id) VALUES(%s,%s,%s,%s,%s) RETURNING id',(field('title',2,120),field('language',2,40),field('level',1,20),field('description',1,2000),tid)).fetchone()['id']
        audit('course_created','course',cid);get_db().commit();return redirect(url_for('admin'))
    @app.post('/admin/groups')
    @require('admin')
    def add_group():
        cid=number('course_id');course_access(cid)
        gid=get_db().execute('INSERT INTO study_groups(title,course_id) VALUES(%s,%s) RETURNING id',(field('title',2,80),cid)).fetchone()['id']
        audit('group_created','group',gid);get_db().commit();return redirect(url_for('admin'))
    @app.route('/admin/questions',methods=['GET','POST'])
    @require('admin')
    def questions():
        if request.method=='POST':
            options=[field('choice'+str(i),1,200) for i in range(4)]
            qid=get_db().execute('INSERT INTO questions(prompt,choices,correct) VALUES(%s,%s,%s) RETURNING id',(field('prompt',3,500),json.dumps(options,ensure_ascii=False),number('correct',0,3))).fetchone()['id']
            audit('question_created','question',qid);get_db().commit();return redirect(url_for('questions'))
        return render_template('questions.html',questions=query('SELECT * FROM questions ORDER BY id'))
    @app.post('/admin/questions/<int:qid>/toggle')
    @require('admin')
    def toggle_question(qid):
        cur=get_db().execute('UPDATE questions SET active=1-active WHERE id=%s',(qid,))
        if cur.rowcount!=1:abort(404)
        audit('question_toggled','question',qid);get_db().commit();return redirect(url_for('questions'))
    @app.get('/audit')
    @require('admin')
    def audit_page():
        return render_template('audit.html',events=query('SELECT a.*,u.username FROM audit_log a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.id DESC LIMIT 300'))
    @app.get('/admin/database')
    @require('admin')
    def database_page():
        info = query("""SELECT current_database() AS dbname, current_setting('server_version') AS version,
                        inet_server_port() AS port, current_user AS dbuser""", one=True)
        breakdown = query("""SELECT c.language, count(*) AS n, count(DISTINCT g.id) AS groups
                             FROM lessons l JOIN study_groups g ON l.group_id=g.id
                             JOIN courses c ON g.course_id=c.id
                             GROUP BY c.language ORDER BY c.language""")
        submissions = query('''SELECT s.id, h.title, u.name, s.submitted, s.grade
                               FROM submissions s JOIN homework h ON h.id=s.homework_id
                               JOIN users u ON u.id=s.student_id
                               ORDER BY s.submitted DESC, s.id DESC LIMIT 15''')
        return render_template('database.html', info=info, counts=table_counts(get_db()),
                               breakdown=breakdown, submissions=submissions)
    return app

if __name__=='__main__':
    from portable import main
    main('run')
