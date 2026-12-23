# LinguaGuard · Школа иностранных языков

Итоговая учебная версия на Flask и PostgreSQL. Ученик проходит тест, подаёт заявку на курс и сдаёт задания. Администратор распределяет заявки по группам, назначает преподавателей и управляет пользователями. Преподаватель проверяет работы. В демонстрационном расписании 5 200 занятий.

## Запуск в Windows

1. Установите Python 3.12 или 3.13 с командой `py` и PostgreSQL 17 с утилитами командной строки. Если путь нестандартный, укажите папку `bin` в переменной `LG_PG_BIN`.
2. Скачайте репозиторий целиком. Извлеките эту папку, например в `C:\LinguaGuard_PG`. Запустите `START.bat` от обычного пользователя. При первом запуске нужен интернет для установки зависимостей.
3. Откройте адрес из строки `School`, обычно http://127.0.0.1:5000/login. Оставьте окно открытым. Для завершения нажмите Ctrl+C.

Программа создаёт отдельную учебную базу в `project/instance`. Логины для показа — `admin`, `teacher`, `student`. Начальный пароль создаётся локально в `project/instance/demo-password.txt`. Не публикуйте содержимое папки instance. Используйте только вымышленные данные.

## Проверка и запуск из терминала

В Linux укажите в `LG_PG_BIN` каталог программ PostgreSQL 17 и работайте без прав root. Из этой папки в активированном виртуальном окружении выполните команды

```sh
python -m pip install -r project/requirements-dev.txt
cd project
python -m pytest -q
python portable.py run
```

Команда `python portable.py check` выводит число строк по таблицам, `python portable.py demo` запускает [запросы для показа](DATABASE/03_show_queries.sql), а `python portable.py backup` создаёт резервную копию. [Коллекция Postman](verification/LinguaGuard_2_Functional_Checks.postman_collection.json) содержит две проверки.

## База данных

[Основная схема](project/schema.sql) и [миграция заявок](project/migrations/001_course_requests.sql) вместе создают 14 таблиц. Программа применяет их автоматически. Основные связи учебного процесса показаны ниже.

```mermaid
erDiagram
    users ||--o{ courses : teaches
    users ||--o{ course_requests : submits
    courses ||--o{ course_requests : receives
    study_groups o|--o{ course_requests : assigned
    courses ||--o{ study_groups : contains
    courses ||--o{ materials : provides
    study_groups ||--o{ enrollments : includes
    users ||--o{ enrollments : joins
    study_groups ||--o{ lessons : schedules
    study_groups ||--o{ homework : sets
    homework ||--o{ submissions : receives
    users ||--o{ submissions : sends
    users ||--o{ attempts : takes
    attempts ||--o{ attempt_answers : contains
```
