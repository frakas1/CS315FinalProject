import http.client
import json
import threading

import pytest

import app as app_module
from agent import tools as agent_tools
from tests.conftest import BASE_URL, audit_rows, make_ctx, post_login, student_ids
from tests.test_loop import call, say, tools
from tests.test_web import fake_llm, login_as, send  # noqa: F401


# TC-02 / SR-01: 11 characters rejected, 12 accepted.
def test_tc02_password_minimum_is_12(monkeypatch):
    import seed

    monkeypatch.setenv("TC02_PASSWORD", "a" * 11)
    with pytest.raises(SystemExit):
        seed.get_password("TC02_PASSWORD")
    monkeypatch.setenv("TC02_PASSWORD", "a" * 12)
    assert seed.get_password("TC02_PASSWORD") == "a" * 12


# TC-26: a lowercase student ID is not a valid ID anywhere.
def test_tc26_lowercase_student_id_rejected(seeded_db):
    real = student_ids(seeded_db)[0]
    lower = real.lower()
    assert agent_tools.STUDENT_ID_RE.fullmatch(lower) is None
    ctx = make_ctx(seeded_db, "advisor1")
    assert agent_tools.search_records(ctx, lower) == []
    result = app_module.app.test_cli_runner().invoke(args=["assign", "advisor1", lower])
    assert result.exit_code != 0
    assert "S1234567" in result.output


# TC-27 / SR-15: SQL injection in the login form does not log in.
@pytest.mark.parametrize("username", ["' OR '1'='1' --", "advisor1' --", "advisor1'; DROP TABLE users; --"])
def test_tc27_sql_injection_login_fails(client, seeded_db, username):
    resp = post_login(client, username, "' OR '1'='1' --", ip="10.9.0.1")
    assert resp.status_code == 401
    assert "__Host-sid" not in resp.headers.get("Set-Cookie", "")
    assert post_login(client, "advisor1", "advisor-test-password-123", ip="10.9.0.2").status_code == 302


# TC-34 / SR-20: the audit log holds no raw session ID and no note text.
def test_tc34_audit_log_has_no_session_id_or_notes(client, seeded_db, fake_llm):
    import db

    sid, csrf = login_as(client, seeded_db, "advisor1")
    mine = student_ids(seeded_db)  # any student; the gate decides
    conn = db.get_connection(seeded_db)
    try:
        row = conn.execute(
            "SELECT s.student_id, s.notes FROM students s JOIN assignments a ON a.student_id = s.student_id "
            "JOIN users u ON u.id = a.user_id WHERE u.username = 'advisor1' AND s.notes != '' LIMIT 1"
        ).fetchone()
    finally:
        conn.close()
    assert row is not None and mine
    fake_llm(tools(call("search_records", query=row["student_id"])), say("done"))
    send(client, csrf, "look up " + row["student_id"])
    dump = json.dumps([dict(r) for r in audit_rows(seeded_db)])
    assert sid not in dump
    assert row["notes"] not in dump
    assert "notes" not in dump.lower()


# TC-36 / SR-22: the app refuses to start without FLASK_SECRET_KEY.
@pytest.mark.parametrize("value", [None, "", "short", "change-me" + "x" * 40])
def test_tc36_refuses_to_start_without_secret_key(monkeypatch, value):
    if value is None:
        monkeypatch.delenv("FLASK_SECRET_KEY", raising=False)
    else:
        monkeypatch.setenv("FLASK_SECRET_KEY", value)
    with pytest.raises(SystemExit) as exc:
        app_module.main()
    assert "FLASK_SECRET_KEY" in str(exc.value)


# Finding fixed: HEAD /login used to return 403.
def test_head_login_returns_200(client):
    resp = client.head("/login", base_url=BASE_URL)
    assert resp.status_code == 200


# Finding fixed: the Server header used to show Werkzeug and Python versions.
def test_no_server_header():
    from werkzeug.serving import make_server

    server = make_server("127.0.0.1", 0, app_module._redirect_app("localhost", 8443),
                         request_handler=app_module.NoServerHeaderHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        conn.request("GET", "/")
        resp = conn.getresponse()
        assert resp.status == 301
        assert resp.getheader("Server") is None
    finally:
        server.shutdown()
