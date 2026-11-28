import re
from datetime import timedelta

import pytest

import app as app_module
import db
from tests.conftest import (
    BASE_URL, TEST_ADVISOR_PASSWORD, TEST_WORKER_PASSWORD, audit_rows, count_rows,
    make_session, post_login, session_csrf, student_ids, use_session,
)

def sid_from(resp):
    m = re.search(r"__Host-sid=([0-9a-f]+);", resp.headers.get("Set-Cookie", ""))
    return m.group(1) if m else None

def add_failures(path, username, ip, n, minutes_ago):
    when = db.iso(db.utc_now() - timedelta(minutes=minutes_ago))
    conn = db.get_connection(path)
    try:
        for i in range(n):
            conn.execute("INSERT INTO login_attempts (username, ip, outcome, created_at) VALUES (?, ?, 'failure', ?)",
                         (username, ip if ip else f"10.9.0.{i}", when))
        conn.commit()
    finally:
        conn.close()

def test_login_success_sets_secure_session_cookie(client, seeded_db):
    resp = post_login(client, "advisor1", TEST_ADVISOR_PASSWORD)
    assert resp.status_code == 302 and resp.headers["Location"].endswith("/chat")
    cookie = resp.headers["Set-Cookie"]
    sid = sid_from(resp)
    assert sid and len(sid) == 64
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=Strict" in cookie
    assert "Path=/" in cookie and "Domain" not in cookie
    assert count_rows(seeded_db, "sessions", "session_id = ?", (sid,)) == 1
    assert client.get("/chat", base_url=BASE_URL).status_code == 200


def test_new_session_id_at_every_login(client, seeded_db):
    first = sid_from(post_login(client, "advisor1", TEST_ADVISOR_PASSWORD))
    second = sid_from(post_login(client, "advisor1", TEST_ADVISOR_PASSWORD))
    assert first != second
    assert count_rows(seeded_db, "sessions", "session_id = ?", (first,)) == 0


def test_session_row_stores_role_from_users(client, seeded_db):
    sid = sid_from(post_login(client, "worker1", TEST_WORKER_PASSWORD))
    conn = db.get_connection(seeded_db)
    try:
        assert conn.execute("SELECT role FROM sessions WHERE session_id = ?", (sid,)).fetchone()[0] == "student_worker"
    finally:
        conn.close()

def test_login_logged_without_password_or_raw_session_id(client, seeded_db):
    sid = sid_from(post_login(client, "advisor1", TEST_ADVISOR_PASSWORD))
    post_login(client, "advisor1", "wrong-password-123")
    rows = audit_rows(seeded_db)
    logins = [r for r in rows if r["event"] == "login"]
    assert [r["decision"] for r in logins] == ["allow", "deny"]
    dump = " ".join(str(tuple(r)) for r in rows)
    assert TEST_ADVISOR_PASSWORD not in dump and "wrong-password-123" not in dump
    assert sid not in dump and db.sha256_hex(sid) in dump

def test_same_error_for_wrong_username_and_wrong_password(client):
    a = post_login(client, "nobody", "whatever-password", ip="10.0.0.2")
    b = post_login(client, "advisor1", "whatever-password", ip="10.0.0.3")
    assert a.status_code == b.status_code == 401
    assert app_module.MSG_INVALID in a.get_data(as_text=True)
    assert app_module.MSG_INVALID in b.get_data(as_text=True)
    assert sid_from(a) is None and sid_from(b) is None



def test_ip_blocked_after_5_failures_for_15_minutes(client, seeded_db):
    add_failures(seeded_db, "advisor1", "10.0.0.5", 4, minutes_ago=3)
    assert post_login(client, "advisor1", "bad-password-xyz", ip="10.0.0.5").status_code == 401
    assert any(r["event"] == "lockout" and r["decision"] == "block" for r in audit_rows(seeded_db))
    resp = post_login(client, "advisor1", TEST_ADVISOR_PASSWORD, ip="10.0.0.5")
    assert resp.status_code == 429 and sid_from(resp) is None
    assert post_login(client, "advisor1", TEST_ADVISOR_PASSWORD, ip="10.0.0.6").status_code == 302

def test_ip_block_ends_after_15_minutes(client, seeded_db):
    add_failures(seeded_db, "advisor1", "10.0.0.7", 5, minutes_ago=16)
    assert post_login(client, "advisor1", TEST_ADVISOR_PASSWORD, ip="10.0.0.7").status_code == 302

def test_4_failures_do_not_block(client, seeded_db):
    add_failures(seeded_db, "advisor1", "10.0.0.8", 4, minutes_ago=3)
    assert post_login(client, "advisor1", TEST_ADVISOR_PASSWORD, ip="10.0.0.8").status_code == 302

def test_account_locked_after_20_failures_in_an_hour(client, seeded_db):
    add_failures(seeded_db, "advisor1", None, 19, minutes_ago=30)
    assert post_login(client, "advisor1", "bad-password-xyz", ip="10.1.0.1").status_code == 401
    assert any(r["event"] == "lockout" and r["decision"] == "lock" for r in audit_rows(seeded_db))
    resp = post_login(client, "advisor1", TEST_ADVISOR_PASSWORD, ip="10.1.0.2")
    assert resp.status_code == 401 and app_module.MSG_INVALID in resp.get_data(as_text=True)
    conn = db.get_connection(seeded_db)
    try:
        conn.execute("UPDATE users SET locked_until = ? WHERE username = 'advisor1'",
                     (db.iso(db.utc_now() - timedelta(seconds=1)),))
        conn.commit()
    finally:
        conn.close()
    assert post_login(client, "advisor1", TEST_ADVISOR_PASSWORD, ip="10.1.0.3").status_code == 302

def test_19_failures_do_not_lock(client, seeded_db):
    add_failures(seeded_db, "advisor1", None, 18, minutes_ago=30)
    post_login(client, "advisor1", "bad-password-xyz", ip="10.1.0.4")
    assert post_login(client, "advisor1", TEST_ADVISOR_PASSWORD, ip="10.1.0.5").status_code == 302

def test_login_rate_limit_5_per_minute_per_ip(client):
    for i in range(5):
        post_login(client, f"nobody{i}", "whatever-password", ip="10.2.0.1")
    resp = post_login(client, "advisor1", TEST_ADVISOR_PASSWORD, ip="10.2.0.1")
    assert resp.status_code == 429

def test_login_rate_limit_5_per_minute_per_username(client):
    for i in range(5):
        post_login(client, "advisor2", "whatever-password", ip=f"10.3.0.{i}")
    assert post_login(client, "advisor2", TEST_ADVISOR_PASSWORD, ip="10.3.0.99").status_code == 429


def test_request_rate_limit_60_per_minute(client, seeded_db):
    use_session(client, make_session(seeded_db, "advisor1"))
    for _ in range(60):
        assert client.get("/chat", base_url=BASE_URL).status_code == 200
    assert client.get("/chat", base_url=BASE_URL).status_code == 429


@pytest.mark.parametrize("method,path", [
    ("GET", "/"), ("GET", "/chat"), ("POST", "/chat"), ("GET", "/confirm/abc"),
    ("POST", "/confirm/abc"), ("POST", "/logout"), ("GET", "/no-such-page"),
])
def test_every_route_except_login_needs_a_session(client, method, path):
    assert client.open(path, method=method, base_url=BASE_URL).status_code == 401


def test_login_page_is_public(client):
    assert client.get("/login", base_url=BASE_URL).status_code == 200


def test_invalid_or_forged_session_cookie_is_401(client):
    use_session(client, "a" * 64)
    assert client.get("/chat", base_url=BASE_URL).status_code == 401


def test_login_post_needs_csrf_token(client):
    client.get("/login", base_url=BASE_URL)
    resp = client.post("/login", base_url=BASE_URL,
                       data={"username": "advisor1", "password": TEST_ADVISOR_PASSWORD})
    assert resp.status_code == 403 and sid_from(resp) is None
    resp = client.post("/login", base_url=BASE_URL,
                       data={"csrf_token": "0" * 64, "username": "advisor1", "password": TEST_ADVISOR_PASSWORD})
    assert resp.status_code == 403


@pytest.mark.parametrize("path", ["/chat", "/logout", "/confirm/abc"])
def test_post_without_or_with_wrong_csrf_is_403(client, seeded_db, path):
    sid = make_session(seeded_db, "advisor1")
    use_session(client, sid)
    assert client.post(path, base_url=BASE_URL, data={"prompt": "hi"}).status_code == 403
    assert client.post(path, base_url=BASE_URL, data={"prompt": "hi", "csrf_token": "x" * 64}).status_code == 403
    assert count_rows(seeded_db, "sessions", "session_id = ?", (sid,)) == 1

def test_logout_deletes_session_and_old_cookie_fails(client, seeded_db):
    sid = make_session(seeded_db, "advisor1")
    use_session(client, sid)
    resp = client.post("/logout", base_url=BASE_URL, data={"csrf_token": session_csrf(seeded_db, sid)})
    assert resp.status_code == 302
    assert count_rows(seeded_db, "sessions", "session_id = ?", (sid,)) == 0
    assert any(r["event"] == "logout" for r in audit_rows(seeded_db))
    use_session(client, sid)
    assert client.get("/chat", base_url=BASE_URL).status_code == 401


def test_idle_session_expires_after_30_minutes(client, seeded_db):
    use_session(client, make_session(seeded_db, "advisor1", age_minutes=31, idle_minutes=31))
    assert client.get("/chat", base_url=BASE_URL).status_code == 401


def test_active_session_expires_after_8_hours(client, seeded_db):
    sid = make_session(seeded_db, "advisor1", age_minutes=8 * 60 + 1, idle_minutes=1)
    use_session(client, sid)
    assert client.get("/chat", base_url=BASE_URL).status_code == 401
    assert count_rows(seeded_db, "sessions", "session_id = ?", (sid,)) == 0


def test_activity_refreshes_idle_timer(client, seeded_db):
    sid = make_session(seeded_db, "advisor1", age_minutes=29, idle_minutes=29)
    use_session(client, sid)
    assert client.get("/chat", base_url=BASE_URL).status_code == 200
    conn = db.get_connection(seeded_db)
    try:
        last_seen = conn.execute("SELECT last_seen FROM sessions WHERE session_id = ?", (sid,)).fetchone()[0]
    finally:
        conn.close()
    assert db.utc_now() - app_module.fromiso(last_seen) < timedelta(minutes=1)


def test_login_purges_expired_sessions(client, seeded_db):
    stale = make_session(seeded_db, "advisor2", age_minutes=60, idle_minutes=60)
    post_login(client, "advisor1", TEST_ADVISOR_PASSWORD)
    assert count_rows(seeded_db, "sessions", "session_id = ?", (stale,)) == 0


def test_student_worker_cannot_open_confirmation_page(client, seeded_db):
    use_session(client, make_session(seeded_db, "worker1"))
    assert client.get("/confirm/abc", base_url=BASE_URL).status_code == 403


@pytest.mark.parametrize("command", ["set-role", "assign", "unassign"])
def test_role_or_assignment_change_ends_sessions(client, seeded_db, command):
    student = student_ids(seeded_db)[-1]
    args = {"set-role": ["set-role", "worker1", "advisor"],
            "assign": ["assign", "worker1", student],
            "unassign": ["unassign", "worker1", student]}[command]
    sid = make_session(seeded_db, "worker1")
    use_session(client, sid)
    assert client.get("/chat", base_url=BASE_URL).status_code == 200
    result = app_module.app.test_cli_runner().invoke(args=args)
    assert result.exit_code == 0, result.output
    assert count_rows(seeded_db, "sessions", "session_id = ?", (sid,)) == 0
    assert client.get("/chat", base_url=BASE_URL).status_code == 401
    assert any(r["event"] == "sessions_revoked" for r in audit_rows(seeded_db))


def test_assign_unknown_student_is_a_clean_error(client, seeded_db):
    sid = make_session(seeded_db, "worker1")
    result = app_module.app.test_cli_runner().invoke(args=["assign", "worker1", "S9999999"])
    assert result.exit_code != 0 and "no student with ID S9999999" in result.output
    assert count_rows(seeded_db, "sessions", "session_id = ?", (sid,)) == 1


def test_verify_audit_command(client, seeded_db):
    post_login(client, "advisor1", TEST_ADVISOR_PASSWORD)
    result = app_module.app.test_cli_runner().invoke(args=["verify-audit"])
    assert result.exit_code == 0 and "intact" in result.output

def test_http_redirects_to_https():
    from werkzeug.test import Client
    from werkzeug.wrappers import Response

    c = Client(app_module._redirect_app("localhost", 8443), Response)
    resp = c.get("/chat?x=1")
    assert resp.status_code == 301
    assert resp.headers["Location"] == "https://localhost:8443/chat?x=1"