-- Read-only demonstration; works from the database client as well.
SELECT current_database() AS database, current_setting('server_version') AS postgres_version;
SELECT count(*) AS total_lessons FROM public.lessons;
SELECT id, group_id, starts, ends, room, topic
FROM public.lessons ORDER BY id LIMIT 10;
SELECT s.id, h.title AS homework, u.name AS student, s.submitted, s.grade
FROM public.submissions s
JOIN public.homework h ON h.id=s.homework_id
JOIN public.users u ON u.id=s.student_id
ORDER BY s.submitted DESC, s.id DESC LIMIT 15;
SELECT r.id, c.title AS course, u.name AS student, r.status,
       t.name AS assigned_teacher, r.decided_at
FROM public.course_requests r
JOIN public.courses c ON c.id=r.course_id
JOIN public.users u ON u.id=r.student_id
LEFT JOIN public.users t ON t.id=r.teacher_id
ORDER BY r.id DESC LIMIT 15;
