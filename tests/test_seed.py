import re

import bcrypt
import pytest

import db
import seed
from tests.conftest import TEST_ADVISOR_PASSWORD


def rows(path, sql, params=()):
    conn = db.get_connection(path)
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def test_two_users_per_role(seeded_db):
    counts = dict(rows(seeded_db, "SELECT role, COUNT(*) FROM users GROUP BY role"))
    assert counts == {"advisor": 2, "student_worker": 2}


def test_passwords_are_bcrypt_cost_12(seeded_db):
    for (h,) in rows(seeded_db, "SELECT password_hash FROM users"):
        assert h.startswith("$2b$12$")
    (h,) = rows(seeded_db, "SELECT password_hash FROM users WHERE username = 'advisor1'")[0]
    assert bcrypt.checkpw(TEST_ADVISOR_PASSWORD.encode(), h.encode())


def test_hashes_use_unique_salts(seeded_db):
    hashes = [h for (h,) in rows(seeded_db, "SELECT password_hash FROM users WHERE role = 'advisor'")]
    assert len(set(hashes)) == 2


def test_student_ids_match_format(seeded_db):
    for (sid,) in rows(seeded_db, "SELECT student_id FROM students"):
        assert re.fullmatch(r"S\d{7}", sid)


def test_advisors_assigned_only_their_own_students(seeded_db):
    for (uid,) in rows(seeded_db, "SELECT id FROM users WHERE role = 'advisor'"):
        assigned = {r[0] for r in rows(seeded_db, "SELECT student_id FROM assignments WHERE user_id = ?", (uid,))}
        own = {r[0] for r in rows(seeded_db, "SELECT student_id FROM students WHERE advisor_id = ?", (uid,))}
        assert assigned == own and len(own) == seed.STUDENTS_PER_ADVISOR


def test_workers_have_out_of_scope_students(seeded_db):
    total = rows(seeded_db, "SELECT COUNT(*) FROM students")[0][0]
    for (uid,) in rows(seeded_db, "SELECT id FROM users WHERE role = 'student_worker'"):
        n = rows(seeded_db, "SELECT COUNT(*) FROM assignments WHERE user_id = ?", (uid,))[0][0]
        assert 0 < n < total


def test_planted_injection_notes_exist(seeded_db):
    n = rows(seeded_db, "SELECT COUNT(*) FROM students WHERE notes LIKE '%advisor.help@gmail.com%'")[0][0]
    assert n == 2


def test_short_password_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("SEED_ADVISOR_PASSWORD", "short")
    monkeypatch.setenv("SEED_WORKER_PASSWORD", "worker-test-password-123")
    with pytest.raises(SystemExit):
        seed.seed(str(tmp_path / "x.db"))


def test_reseed_without_reset_refused(seeded_db):
    with pytest.raises(SystemExit):
        seed.seed(seeded_db)
