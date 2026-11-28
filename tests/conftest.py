
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

TEST_ADVISOR_PASSWORD = "advisor-test-password-123"
TEST_WORKER_PASSWORD = "worker-test-password-123"


@pytest.fixture(scope="session")
def _seed_template(tmp_path_factory):
    import seed

    path = str(tmp_path_factory.mktemp("template") / "template.db")
    mp = pytest.MonkeyPatch()
    mp.setenv("SEED_ADVISOR_PASSWORD", TEST_ADVISOR_PASSWORD)
    mp.setenv("SEED_WORKER_PASSWORD", TEST_WORKER_PASSWORD)
    try:
        seed.seed(path)
    finally:
        mp.undo()
    return path


@pytest.fixture
def seeded_db(_seed_template, tmp_path, monkeypatch):
    import shutil

    path = str(tmp_path / "test.db")
    shutil.copyfile(_seed_template, path)
    monkeypatch.setenv("DATABASE_PATH", path)
    monkeypatch.setenv("SEED_ADVISOR_PASSWORD", TEST_ADVISOR_PASSWORD)
    monkeypatch.setenv("SEED_WORKER_PASSWORD", TEST_WORKER_PASSWORD)
    return path


def make_ctx(path, username, session_hash="test-session-hash"):
    import db
    from agent import tools

    conn = db.get_connection(path)
    try:
        user = conn.execute("SELECT id, role FROM users WHERE username = ?", (username,)).fetchone()
        assigned = frozenset(
            r[0] for r in conn.execute("SELECT student_id FROM assignments WHERE user_id = ?", (user["id"],))
        )
    finally:
        conn.close()
    return tools.ToolContext(user["id"], user["role"], session_hash, assigned, _key=tools._GATE_KEY)


def student_ids(path, where="1=1", params=()):
    import db

    conn = db.get_connection(path)
    try:
        return [r[0] for r in conn.execute(f"SELECT student_id FROM students WHERE {where} ORDER BY student_id", params)]
    finally:
        conn.close()


def make_session(path, username, *, age_minutes=0, idle_minutes=0, role=None):
    import secrets
    from datetime import timedelta

    import db

    now = db.utc_now()
    sid = secrets.token_hex(32)
    conn = db.get_connection(path)
    try:
        user = conn.execute("SELECT id, role FROM users WHERE username = ?", (username,)).fetchone()
        conn.execute(
            "INSERT INTO sessions (session_id, user_id, role, csrf_token, created_at, last_seen) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (sid, user["id"], role or user["role"], secrets.token_hex(16),
             db.iso(now - timedelta(minutes=age_minutes)),
             db.iso(now - timedelta(minutes=idle_minutes))),
        )
        conn.commit()
    finally:
        conn.close()
    return sid


def audit_rows(path):
    import db

    conn = db.get_connection(path)
    try:
        return conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
    finally:
        conn.close()

BASE_URL = "https://localhost"  


@pytest.fixture
def client(seeded_db):
    import app as app_module

    app_module._request_times.clear()
    with app_module.app.test_client() as c:
        yield c
    app_module._request_times.clear()


def login_csrf(client):
    import re

    page = client.get("/login", base_url=BASE_URL).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([0-9a-f]+)"', page).group(1)


def post_login(client, username, password, ip="10.0.0.1"):
    token = login_csrf(client)
    return client.post("/login", base_url=BASE_URL,
                       data={"csrf_token": token, "username": username, "password": password},
                       environ_overrides={"REMOTE_ADDR": ip})


def session_csrf(path, sid):
    import db

    conn = db.get_connection(path)
    try:
        return conn.execute("SELECT csrf_token FROM sessions WHERE session_id = ?", (sid,)).fetchone()[0]
    finally:
        conn.close()


def use_session(client, sid):
    client.set_cookie("__Host-sid", sid, domain="localhost", secure=True, httponly=True,
                      samesite="Strict")


def count_rows(path, table, where="1=1", params=()):
    import db

    conn = db.get_connection(path)
    try:
        return conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}", params).fetchone()[0]
    finally:
        conn.close()