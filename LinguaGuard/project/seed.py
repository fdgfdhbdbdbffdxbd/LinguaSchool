import json
from datetime import datetime,timedelta
from app import HASH_METHOD
from werkzeug.security import generate_password_hash

from lesson_data import add_history
from demo_accounts import DEMO_PASSWORD, PEOPLE
def seed(db):
    if db.execute('SELECT count(*) FROM users').fetchone()[0]:raise ValueError('База уже содержит пользователей. Данные не перезаписаны.')
    for login,name,role in PEOPLE:db.execute('INSERT INTO users(username,name,password_hash,role) VALUES(?,?,?,?)',(login,name,generate_password_hash(DEMO_PASSWORD,method=HASH_METHOD),role))
    db.executemany('INSERT INTO courses(title,language,level,description,teacher_id) VALUES(?,?,?,?,?)',[
        ('English for everyday life','Английский','A2','Общение в поездках, повседневные ситуации и уверенное использование базовой грамматики.',2),
        ('Deutsch zum Start','Немецкий','A1','Знакомство с немецким языком: приветствия, семья, учёба и город.',3)])
    db.executemany('INSERT INTO study_groups(title,course_id) VALUES(?,?)',[('English A2 · вечер',1),('Deutsch A1 · утро',2)])
    db.executemany('INSERT INTO enrollments(user_id,group_id) VALUES(?,?)',[(4,1),(5,1),(6,2)])
    for i in range(4):
        start=(datetime.now()+timedelta(days=i+1)).replace(hour=18,minute=0,second=0,microsecond=0)
        db.execute('INSERT INTO lessons(group_id,starts,ends,room,topic) VALUES(?,?,?,?,?)',(1,start.isoformat(timespec='minutes'),(start+timedelta(minutes=80)).isoformat(timespec='minutes'),'Кабинет 204',['Travel vocabulary','Past Simple practice','At the café','Speaking workshop'][i]))
    add_history(db)
    due=(datetime.now()+timedelta(days=7)).replace(hour=20,minute=0).isoformat(timespec='minutes')
    db.executemany('INSERT INTO homework(group_id,title,body,due) VALUES(?,?,?,?)',[(1,'My last weekend','Напишите 6–8 предложений на английском о прошлых выходных. Используйте Past Simple. Опишите место, действия и впечатления.',due),(2,'Meine Familie','Напишите пять предложений о семье на немецком языке.',due)])
    db.executemany('INSERT INTO materials(course_id,title,body) VALUES(?,?,?)',[
        (1,'Past Simple — учебная памятка','Past Simple описывает завершённые действия в прошлом.\n\nУтверждение: I visited a museum yesterday.\nОтрицание: I did not visit a museum.\nВопрос: Did you visit a museum?\n\nУ правильных глаголов добавляется -ed. Неправильные формы нужно запоминать: go — went, see — saw, take — took.\n\nПрактика: составьте три предложения о вчерашнем дне. Затем преобразуйте каждое в вопрос.\n\nМатериал составлен специально для учебного проекта LinguaGuard.'),
        (2,'Begrüßung — знакомство','Guten Tag! — Добрый день!\nIch heiße Anna. — Меня зовут Анна.\nWie heißt du? — Как тебя зовут?\n\nПрактика: составьте диалог знакомства из четырёх реплик.\nМатериал составлен специально для учебного проекта LinguaGuard.')])
    bank=[('She ___ a student.',['am','is','are','be'],1),('I have ___ apple.',['a','an','the a','some an'],1),('They ___ football every Sunday.',['plays','playing','play','is play'],2),('Yesterday we ___ to the park.',['go','goes','went','going'],2),('There is not ___ milk left.',['many','some','any','a'],2),('This book is ___ than that one.',['interesting','most interesting','more interesting','interest'],2),('I have lived here ___ 2020.',['for','since','during','from to'],1),('If it rains, we ___ at home.',['will stay','stayed','stays','staying'],0),('She asked me where I ___.',['live','living','lived','am live'],2),('The letter ___ yesterday.',['sent','was sent','has send','is sending'],1),('If I had known, I ___ you.',['would tell','will tell','would have told','tell'],2),('Despite ___ tired, he finished the work.',['be','was','being','is'],2)]
    for prompt,choices,correct in bank:db.execute('INSERT INTO questions(prompt,choices,correct) VALUES(?,?,?)',(prompt,json.dumps(choices),correct))
    db.commit()
