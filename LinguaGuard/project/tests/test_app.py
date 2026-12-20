import json,re,sqlite3,time,shutil
from pathlib import Path
import pytest
from app import create_app,connect,ROOT
from seed import seed,DEMO_PASSWORD
from manage import backup

@pytest.fixture(scope='session')
def source(tmp_path_factory):
    p=tmp_path_factory.mktemp('seed')/'base.db';db=connect(p);db.executescript((ROOT/'schema.sql').read_text());seed(db);db.close();return p
@pytest.fixture
def app(tmp_path,source):
    db=tmp_path/'test.db';shutil.copy2(source,db)
    return create_app({'TESTING':True,'DATABASE':str(db),'SECRET_KEY':'test-key-not-used-in-delivery'})
@pytest.fixture
def client(app):return app.test_client()
def csrf(c,url='/login'):
    c.get(url)
    with c.session_transaction() as s:return s['csrf']
def post(c,url,data=None):
    with c.session_transaction() as s:token=s.get('csrf')
    return c.post(url,data={'csrf':token,**(data or {})})
def login(c,name='student'):
    csrf(c);return post(c,'/login',{'username':name,'password':DEMO_PASSWORD})
def db(app):return connect(app.config['DATABASE'])
def start(c):
    r=post(c,'/placement/start');return int(r.location.rsplit('/',1)[1])
def valid_answers(app,aid):
    with db(app) as d:qs=json.loads(d.execute('SELECT snapshot FROM attempts WHERE id=?',(aid,)).fetchone()[0])
    return {'q_'+str(q['id']):str(q['correct']) for q in qs}

def test_login_success(client):assert login(client).status_code==302

def test_login_invalid(client):
    csrf(client);assert post(client,'/login',{'username':'student','password':'wrong'}).status_code==401

def test_anonymous_redirect(client):assert client.get('/materials/1').status_code==302

def test_csrf_login(client):assert client.post('/login',data={'username':'student','password':DEMO_PASSWORD}).status_code==400

def test_csrf_homework(client):
    login(client);assert client.post('/homework/1',data={'answer':'text'}).status_code==400

def test_student_cannot_admin(client):
    login(client);assert client.get('/admin').status_code==403

def test_teacher_cannot_admin(client):
    login(client,'teacher');assert client.get('/admin').status_code==403

def test_own_material(client):
    login(client);assert client.get('/materials/1').status_code==200

def test_foreign_material(client):
    login(client,'outsider');assert client.get('/materials/1').status_code==403

def test_foreign_download(client):
    login(client,'outsider');assert client.get('/materials/1/download').status_code==403

def test_teacher_foreign_course(client):
    login(client,'teacher2');assert client.get('/courses/1').status_code==403

def test_watermark_download(client):
    login(client);r=client.get('/materials/1/download');assert 'Алексей Волков' in r.get_data(as_text=True);assert 'attachment;' in r.headers['Content-Disposition']

def test_instance_not_public(client):
    login(client);assert client.get('/instance/school.sqlite3').status_code==404

def test_sql_injection_login(client,app):
    csrf(client);assert post(client,'/login',{'username':"' OR 1=1 --",'password':'x'}).status_code==401
    with db(app) as d:assert d.execute('SELECT count(*) FROM users').fetchone()[0]==6

def test_sql_injection_answer(client,app):
    login(client);aid=start(client);data=valid_answers(app,aid);data['q_1']="0); DROP TABLE users;--";assert post(client,f'/attempts/{aid}',data).status_code==400
    with db(app) as d:assert d.execute('SELECT count(*) FROM users').fetchone()[0]==6

def test_sql_payload_stored_as_text(client,app):
    login(client);payload="x'); DROP TABLE users;--";assert post(client,'/homework/1',{'answer':payload}).status_code==302
    with db(app) as d:assert d.execute('SELECT answer FROM submissions').fetchone()[0]==payload;assert d.execute('SELECT count(*) FROM users').fetchone()[0]==6

def test_xss_escaped(client):
    login(client);post(client,'/homework/1',{'answer':'<script>alert(1)</script>'});s=client.get('/homework/1').get_data(as_text=True);assert '<script>' not in s;assert '&lt;script&gt;' in s

def test_security_headers(client):
    r=client.get('/login');assert r.headers['X-Frame-Options']=='DENY';assert "script-src 'none'" in r.headers['Content-Security-Policy'];assert r.headers['Cache-Control']=='no-store'

def test_cookie_flags(client):
    r=client.get('/login');cookie=r.headers['Set-Cookie'];assert 'HttpOnly' in cookie and 'SameSite=Lax' in cookie

def test_test_answers_not_disclosed(client):
    login(client);aid=start(client);s=client.get(f'/attempts/{aid}').get_data(as_text=True);assert 'correct' not in s and 'snapshot' not in s

def test_server_scoring(client,app):
    login(client);aid=start(client);data=valid_answers(app,aid);data['score']='999';assert post(client,f'/attempts/{aid}',data).status_code==302
    with db(app) as d:a=d.execute('SELECT * FROM attempts WHERE id=?',(aid,)).fetchone();assert a['score']==12 and a['level']=='B2'

def test_replay_rejected(client,app):
    login(client);aid=start(client);data=valid_answers(app,aid);post(client,f'/attempts/{aid}',data);assert post(client,f'/attempts/{aid}',data).status_code==409
    with db(app) as d:assert d.execute('SELECT count(*) FROM attempt_answers').fetchone()[0]==12

def test_foreign_attempt(client,app):
    login(client);aid=start(client);other=app.test_client();login(other,'student2');assert other.get(f'/attempts/{aid}').status_code==404

def test_single_open_attempt(client):
    login(client);a=start(client);assert start(client)==a

def test_expired_attempt(client,app):
    login(client);a=start(client)
    with db(app) as d:d.execute('UPDATE attempts SET started=? WHERE id=?',(int(time.time())-901,a));d.commit()
    r=post(client,f'/attempts/{a}',valid_answers(app,a));assert r.status_code==302
    with db(app) as d:assert d.execute('SELECT level FROM attempts WHERE id=?',(a,)).fetchone()[0]=='Истекло'

def test_snapshot_survives_bank_edit(client,app):
    login(client);a=start(client)
    with db(app) as d:d.execute('UPDATE questions SET correct=0 WHERE id=1');d.commit()
    post(client,f'/attempts/{a}',valid_answers(app,a))
    with db(app) as d:assert d.execute('SELECT score FROM attempts WHERE id=?',(a,)).fetchone()[0]==12

def test_homework_submit(client,app):
    login(client);assert post(client,'/homework/1',{'answer':'I visited my friend.'}).status_code==302
    with db(app) as d:assert d.execute('SELECT student_id FROM submissions').fetchone()[0]==4

def test_foreign_homework(client):
    login(client,'outsider');assert post(client,'/homework/1',{'answer':'x'}).status_code==403

def test_teacher_grading(client,app):
    login(client);post(client,'/homework/1',{'answer':'My work'});teacher=app.test_client();login(teacher,'teacher');assert post(teacher,'/submissions/1/grade',{'grade':'90','feedback':'Good'}).status_code==302
    with db(app) as d:assert d.execute('SELECT grade FROM submissions').fetchone()[0]==90

def test_student_cannot_grade(client):
    login(client);post(client,'/homework/1',{'answer':'My work'});assert post(client,'/submissions/1/grade',{'grade':100}).status_code==403

def test_foreign_teacher_cannot_grade(client,app):
    login(client);post(client,'/homework/1',{'answer':'My work'});t=app.test_client();login(t,'teacher2');assert post(t,'/submissions/1/grade',{'grade':100}).status_code==403

def test_grade_bounds(client,app):
    login(client);post(client,'/homework/1',{'answer':'work'});t=app.test_client();login(t,'teacher');assert post(t,'/submissions/1/grade',{'grade':101}).status_code==400

def test_resubmission_clears_grade(client,app):
    login(client);post(client,'/homework/1',{'answer':'old'});t=app.test_client();login(t,'teacher');post(t,'/submissions/1/grade',{'grade':90});post(client,'/homework/1',{'answer':'new'})
    with db(app) as d:assert d.execute('SELECT grade FROM submissions').fetchone()[0] is None

def lesson_data(**changes):return dict(group_id=1,starts='2030-01-01T18:00',ends='2030-01-01T19:00',room='101',topic='Speaking',**changes)

def test_schedule_creation(client):
    login(client,'teacher');assert post(client,'/lessons/save',lesson_data()).status_code==302

def test_schedule_conflict(client):
    login(client,'teacher');post(client,'/lessons/save',lesson_data());assert post(client,'/lessons/save',lesson_data()).status_code==409

def test_schedule_adjacent(client):
    login(client,'teacher');post(client,'/lessons/save',lesson_data());data=lesson_data();data.update(starts='2030-01-01T19:00',ends='2030-01-01T20:00');assert post(client,'/lessons/save',data).status_code==302

def test_student_cannot_schedule(client):
    login(client);assert post(client,'/lessons/save',lesson_data()).status_code==403

def test_invalid_dates(client):
    login(client,'teacher');data=lesson_data();data['ends']='2030-01-01T17:00';assert post(client,'/lessons/save',data).status_code==400

def test_revoked_enrollment(client,app):
    login(client);admin=app.test_client();login(admin,'admin');post(admin,'/admin/enroll',{'user_id':4,'group_id':1,'remove':1});assert client.get('/materials/1').status_code==403

def test_disabled_session(client,app):
    login(client);a=app.test_client();login(a,'admin');post(a,'/admin/users/4/toggle');assert client.get('/courses').status_code==302

def test_password_change(client,app):
    login(client);other=app.test_client();login(other);assert post(client,'/password',{'old':DEMO_PASSWORD,'new':'New-Demo-Pass-2027!'}).status_code==302;assert other.get('/courses').status_code==302

def test_expired_session(client):
    login(client)
    with client.session_transaction() as s:s['issued']=time.time()-1801
    assert client.get('/courses').status_code==302

def test_rate_limit(client):
    csrf(client)
    for _ in range(10):assert post(client,'/login',{'username':'nobody','password':'wrong'}).status_code==401
    assert post(client,'/login',{'username':'nobody','password':'wrong'}).status_code==429

def test_audit_no_password(client,app):
    login(client)
    with db(app) as d:events=d.execute('SELECT * FROM audit_log').fetchall();assert len(events)>0;assert DEMO_PASSWORD not in str([tuple(x) for x in events])

def test_backup(app,tmp_path):
    target=tmp_path/'backup.db';backup(app.config['DATABASE'],target)
    with connect(target) as d:assert d.execute('PRAGMA integrity_check').fetchone()[0]=='ok';assert d.execute('SELECT count(*) FROM users').fetchone()[0]==6

@pytest.mark.parametrize('page',['/','/courses','/schedule','/homework','/results','/admin','/admin/questions','/audit','/password'])
def test_admin_pages(client,page):
    login(client,'admin');assert client.get(page).status_code==200
    if page=='/schedule':
        first=client.get('/schedule').text
        assert 'Занятий в выборке: 5200' in first and first.count('class="card lesson"')==20
        assert 'Страница 260 из 260' in client.get('/schedule?page=260').text
        assert 'Занятий в выборке: 4<' in client.get('/schedule?scope=next').text

def test_logout_revokes_other_sessions(client,app):
    login(client);other=app.test_client();login(other);assert post(client,'/logout').status_code==302;assert other.get('/courses').status_code==302

# Управление учётными записями
@pytest.mark.parametrize('name', ['admin','student','student2','teacher','teacher2','outsider'])
def test_demo_login(client, name):
    csrf(client)
    assert post(client, '/login', {'username': name, 'password':'12345678Q'}).status_code == 302
    assert client.get('/').status_code == 200


@pytest.mark.parametrize('name', ['teacher','student'])
def test_admin_area_isolated(client, app, name):
    login(client, name)
    for url in ['/admin','/admin/','/admin/journal','/admin/users/4/edit','/audit','/admin/questions']:
        assert client.get(url).status_code == 403
    for url in ['/admin','/admin/users/4/edit','/admin/users/4/toggle','/admin/users/4/password',
                '/admin/users/4/reset-password','/admin/enroll','/admin/groups','/admin/courses',
                '/admin/questions','/admin/questions/1/toggle']:
        assert post(client, url, {'confirm':'yes'}).status_code == 403
    with db(app) as d:
        assert d.execute('SELECT session_version FROM users WHERE id=4').fetchone()[0] == 1


def test_direct_admin_entry(client):
    r = client.get('/admin')
    assert r.status_code == 302 and r.location == '/login?next=admin'
    assert post(client, r.location, {'username':'admin','password':DEMO_PASSWORD}).location == '/admin'
    assert client.get('/admin/').status_code == 200


def test_admin_csrf(client):
    login(client,'admin')
    for path in ['password','edit','reset-password','toggle']:
        assert client.post('/admin/users/4/'+path, data={'confirm':'yes'}).status_code == 400


def test_admin_password_flow(client,app):
    login(client, 'admin')
    student=app.test_client()
    login(student)
    pw='Practice-2026-pass!'
    url='/admin/users/4/'
    assert post(client,url+'password',{'new':pw,'repeat':'other'}).status_code == 400
    assert post(client,url+'password',{'new':pw,'repeat':pw}).status_code == 302
    assert student.get('/').status_code == 302
    assert login(student).status_code == 401
    assert post(student,'/login',{'username':'student','password':pw}).status_code == 302
    assert post(client,url+'reset-password').status_code == 400
    response=post(client,url+'reset-password',{'confirm':'yes'})
    assert response.status_code == 200 and DEMO_PASSWORD in response.text
    assert response.headers['Cache-Control']=='no-store'
    assert student.get('/').status_code == 302
    assert post(student,'/login',{'username':'student','password':pw}).status_code == 401
    assert login(student).status_code == 302
    journal=client.get('/admin/journal?user_id=4')
    assert 'Сброс пароля' in journal.text and 'Назначение пароля' in journal.text
    with db(app) as d:
        log=[tuple(r) for r in d.execute("SELECT actor_id,object_id,action,detail FROM audit_log")]
        assert (1,'4','password_reset','') in log and (1,'4','admin_password_set','') in log
        for password in [pw,DEMO_PASSWORD]:
            assert password not in str(log) and password not in journal.text
            assert password not in d.execute('SELECT password_hash FROM users WHERE id=4').fetchone()[0]


def test_new_user_password(client,app):
    login(client,'admin')
    data=dict(username='newperson',name='Новый ученик',role='student',password='first-person-pass')
    assert post(client,'/admin',data).status_code == 302
    r=post(client,'/admin/users/7/reset-password',{'confirm':'yes'})
    pwd=re.search('<code>([^<]+)</code>',r.text).group(1)
    assert pwd != DEMO_PASSWORD and len(pwd)>=16
    with client.session_transaction() as s:
        assert pwd not in str(dict(s))
    assert pwd not in client.get('/audit').text
    assert pwd not in client.get('/admin/journal').text
    other=app.test_client()
    csrf(other)
    assert post(other,'/login',dict(username='newperson',password=pwd)).status_code==302


def test_change_role_and_name(client,app):
    login(client,'admin')
    student=app.test_client()
    login(student)
    url='/admin/users/4/edit'
    data=dict(username='alex',name='Александр Волков',role='teacher')
    assert post(client,url,data).status_code == 409
    assert post(client,url,dict(data,withdraw='1',username='teacher')).status_code == 409
    with db(app) as d:
        assert d.execute('SELECT COUNT(*) FROM enrollments WHERE user_id=4').fetchone()[0]==1
    assert post(client,url,dict(data,withdraw='1')).status_code == 302
    assert student.get('/').status_code == 302
    assert post(student,'/login',dict(username='alex',password=DEMO_PASSWORD)).status_code == 302
    assert student.get('/results').status_code==200
    assert student.get('/admin').status_code==403
    assert 'student → alex' in client.get('/admin/journal?user_id=4').text
    assert 'student → alex' not in client.get('/admin/journal?user_id=2').text
    assert 'student → alex' not in client.get('/admin/journal?action=user_disabled').text


def test_handover(client,app):
    login(client,'admin')
    u='/admin/users/2/edit'
    data=dict(username='teacher',name='Анна Смирнова',role='student')
    assert post(client,u,data).status_code==409
    assert post(client,u,dict(data,replacement=4)).status_code==400
    assert post(client,u,dict(data,replacement=3)).status_code==302
    with db(app) as d:
        assert d.execute('SELECT teacher_id FROM courses WHERE id=1').fetchone()[0]==3


def test_no_self_lockout(client):
    login(client,'admin')
    assert post(client,'/admin/users/1/toggle').status_code==400
    assert post(client,'/admin/users/1/edit',dict(name='Админ',username='admin',role='teacher')).status_code==400
    assert post(client,'/admin/users/1/reset-password',{'confirm':'yes'}).status_code==400
    assert client.get('/admin').status_code == 200


def test_stale_form_and_disabled_reset(client,app):
    login(client,'admin')
    post(client,'/admin/users/4/toggle')
    assert post(client,'/admin/users/4/reset-password',{'confirm':'yes','version':'1'}).status_code==409
    assert post(client,'/admin/users/4/reset-password',{'confirm':'yes','version':'2'}).status_code==200
    assert login(app.test_client()).status_code==401
    assert post(client,'/admin/users/4/toggle').status_code==302
    assert login(app.test_client()).status_code==302


def test_demo_migration(app):
    from manage import upgrade_demo
    from werkzeug.security import generate_password_hash
    with db(app) as d:
        d.execute("UPDATE users SET password_hash=? WHERE id=2",(generate_password_hash('Demo-School-2026!'),))
        chosen=generate_password_hash('IndividualSecret2026')
        d.execute("UPDATE users SET password_hash=? WHERE id=3",(chosen,))
        d.commit()
        initial_lessons=d.execute('SELECT COUNT(*) FROM lessons').fetchone()[0]
        assert initial_lessons>=5000
        assert upgrade_demo(d)==1
        assert upgrade_demo(d)==0
        assert d.execute('SELECT password_hash FROM users WHERE id=3').fetchone()[0]==chosen
        assert d.execute('SELECT COUNT(*) FROM lessons').fetchone()[0]==initial_lessons
    assert login(app.test_client(),'teacher').status_code==302


def signup(**overrides):
    return dict({'name':'Мария Соколова','username':'Masha-7','password':'MyOwnPass-253','repeat':'MyOwnPass-253'},**overrides)


def test_registration_lifecycle(client,app):
    assert '/register' in client.get('/login').text
    token = csrf(client,'/register')
    assert post(client,'/register',signup()).location=='/'
    with client.session_transaction() as s:
        assert s['csrf']!=token
    assert client.get('/placement').status_code==200
    assert client.get('/admin').status_code==403
    assert client.get('/materials/1').status_code==403
    assert client.get('/courses').status_code==200
    with db(app) as d:
        u=d.execute("SELECT * FROM users WHERE username='masha-7'").fetchone()
        assert u['role']=='student' and u['password_hash']!=signup()['password']
        assert d.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        assert not d.execute('PRAGMA foreign_key_check').fetchall()
    post(client,'/logout')
    restarted=create_app({'TESTING':True,'DATABASE':app.config['DATABASE']})
    c=restarted.test_client()
    csrf(c)
    assert post(c,'/login',signup()).status_code==302
    a=restarted.test_client()
    login(a,'admin')
    page=a.get('/admin/journal?action=user_registered')
    assert 'masha-7' in page.text and signup()['password'] not in page.text
    assert post(a,'/admin/enroll',dict(group_id=1,user_id=u['id'])).status_code==302
    assert c.get('/materials/1').status_code==200


@pytest.mark.parametrize('role',['admin','teacher'])
def test_registration_role_forbidden(client,app,role):
    csrf(client,'/register')
    assert post(client,'/register',signup(role=role)).status_code==403
    with db(app) as d:
        assert d.execute('SELECT COUNT(*) FROM users').fetchone()[0]==6


def test_invalid_registration(client,app):
    assert client.post('/register',data=signup()).status_code==400
    csrf(client,'/register')
    for fields in [dict(repeat='mismatch'),dict(password='short',repeat='short'),dict(username='bad name'),dict(name=' ')]:
        assert post(client,'/register',signup(**fields)).status_code==400
    assert post(client,'/register',signup(username='AdMiN')).status_code==409
    with db(app) as d:
        assert d.execute('SELECT COUNT(*) FROM users').fetchone()[0]==6


def test_portable_initialize_twice(tmp_path):
    from portable import initialize, check_database
    from contextlib import closing
    path=tmp_path/'Школа языков с флешки'/'instance'/'school.sqlite3'
    assert initialize(path)
    assert len(check_database(path))==13
    with closing(connect(path)) as c:
        c.execute("UPDATE users SET name='Новое имя' WHERE id=4")
        c.commit()
    assert not initialize(path)
    counts=check_database(path)
    assert counts['audit_log']==0 and counts['users']==6
    copy=backup(path,tmp_path/'Архив'/'copy.sqlite3')
    assert check_database(copy)==counts
    with closing(connect(copy)) as c:
        assert c.execute('SELECT name FROM users WHERE id=4').fetchone()[0]=='Новое имя'


def test_db_check_rejects_orphan(tmp_path,source):
    from portable import check_database
    path=tmp_path/'orphan.db'
    shutil.copy2(source,path)
    with sqlite3.connect(path) as c:
        c.execute('INSERT INTO enrollments VALUES (999,1)')
    with pytest.raises(ValueError,match='foreign key'):
        check_database(path)
