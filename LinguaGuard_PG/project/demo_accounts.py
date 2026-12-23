"""Public fixtures for the offline coursework demonstration only."""
import secrets
from database import STATE


def initial_password():
    STATE.mkdir(parents=True, exist_ok=True)
    file = STATE / 'demo-password.txt'
    if not file.exists():
        with file.open('x', encoding='ascii') as out:
            file.chmod(0o600)
            out.write(secrets.token_urlsafe(18))
    return file.read_text(encoding='ascii').strip()


DEMO_PASSWORD = initial_password()
PEOPLE = [
    ('admin', 'Администратор школы', 'admin'),
    ('teacher', 'Анна Смирнова', 'teacher'),
    ('teacher2', 'Марк Орлов', 'teacher'),
    ('student', 'Алексей Волков', 'student'),
    ('student2', 'Елена Миронова', 'student'),
    ('outsider', 'Павел Соколов', 'student'),
]


def is_demo(user):
    uid = user['id']
    return 1 <= uid <= len(PEOPLE) and user['username'] == PEOPLE[uid - 1][0]
