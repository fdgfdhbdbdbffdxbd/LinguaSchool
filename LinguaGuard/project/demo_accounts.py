"""Public fixtures for the offline coursework demonstration only."""
DEMO_PASSWORD = '12345678Q'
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
