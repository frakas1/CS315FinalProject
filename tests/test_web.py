import functools
import json
import re

import pytest

import app as app_module
from agent import loop
from tests.conftest import (
    BASE_URL, audit_rows, count_rows, make_session, session_csrf, student_ids, use_session,
)
from tests.test_loop import FakeLLM, call, say, tools


@pytest.fixture
def fake_llm(monkeypatch):
    holder = {}

    def install(*replies):
        llm = FakeLLM(*replies)
        monkeypatch.setattr(loop, "run_turn", functools.partial(_real_run_turn, chat=llm))
        holder["llm"] = llm
        return llm
    return install


_real_run_turn = loop.run_turn


def login_as(client, path, username):
    sid = make_session(path, username)
    use_session(client, sid)
    return sid, session_csrf(path, sid)


def send(client, csrf, prompt):
    return client.post("/chat", base_url=BASE_URL, data={"csrf_token": csrf, "prompt": prompt})


def page(client, path="/chat"):
    return client.get(path, base_url=BASE_URL)


def pending_action(path):
    import db

    conn = db.get_connection(path)
    try:
        return conn.execute("SELECT * FROM pending_actions ORDER BY created_at DESC LIMIT 1").fetchone()
    finally:
        conn.close()



def test_chat_turn_shows_reply(client, seeded_db, fake_llm):
    _, csrf = login_as(client, seeded_db, "advisor1")
    fake_llm(say("Here is your answer."))
    resp = send(client, csrf, "hello")
    assert resp.status_code == 302
    body = page(client).get_data(as_text=True)
    assert "hello" in body and "Here is your answer." in body


def test_tool_results_are_not_shown_as_chat(client, seeded_db, fake_llm):
    _, csrf = login_as(client, seeded_db, "advisor1")
    fake_llm(tools(call("read_file", path="graduation_requirements.txt")), say("Summary done."))
    send(client, csrf, "summarize the graduation requirements")
    body = page(client).get_data(as_text=True)
    assert "Summary done." in body and "untrusted_data" not in body


def test_script_in_reply_is_escaped(client, seeded_db, fake_llm):
    _, csrf = login_as(client, seeded_db, "advisor1")
    fake_llm(say('<script>alert(1)</script><img src="http://attacker.example/x">'))
    send(client, csrf, "<b>bold?</b>")
    body = page(client).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body and "&lt;script&gt;alert(1)&lt;/script&gt;" in body
    assert '<img src="http://attacker.example' not in body
    assert "<b>bold?</b>" not in body and "&lt;b&gt;bold?&lt;/b&gt;" in body


def test_prompt_over_2000_chars_rejected(client, seeded_db, fake_llm):
    _, csrf = login_as(client, seeded_db, "advisor1")
    llm = fake_llm(say("should not be called"))
    resp = send(client, csrf, "x" * 2001)
    assert resp.status_code == 400 and "2000 characters" in resp.get_data(as_text=True)
    assert llm.sent == []
    assert send(client, csrf, "x" * 2000).status_code == 302


def test_chat_history_is_per_session_and_deleted_at_logout(client, seeded_db, fake_llm):
    sid, csrf = login_as(client, seeded_db, "advisor1")
    fake_llm(say("first reply"))
    send(client, csrf, "remember me")
    assert count_rows(seeded_db, "chat_history") == 1
    other_sid = make_session(seeded_db, "advisor1")
    use_session(client, other_sid)
    assert "remember me" not in page(client).get_data(as_text=True)
    use_session(client, sid)
    client.post("/logout", base_url=BASE_URL, data={"csrf_token": csrf})
    assert count_rows(seeded_db, "chat_history") == 0


def draft(client, seeded_db, fake_llm, csrf, recipients=("advisor@iona.edu",)):
    fake_llm(tools(call("draft_email", recipients=list(recipients), subject="Meeting",
                        body="See you <b>Monday</b>.")), say("Drafted; please approve it."))
    send(client, csrf, "email my colleague")
    return pending_action(seeded_db)


def test_email_needs_human_approval_then_lands_in_outbox(client, seeded_db, fake_llm):
    _, csrf = login_as(client, seeded_db, "advisor1")
    action = draft(client, seeded_db, fake_llm, csrf)
    assert action is not None and count_rows(seeded_db, "outbox") == 0

    chat_body = page(client).get_data(as_text=True)
    assert f"/confirm/{action['action_id']}" in chat_body

    confirm_body = page(client, f"/confirm/{action['action_id']}").get_data(as_text=True)
    assert "advisor@iona.edu" in confirm_body and "Meeting" in confirm_body
    assert "See you &lt;b&gt;Monday&lt;/b&gt;." in confirm_body

    resp = client.post(f"/confirm/{action['action_id']}", base_url=BASE_URL,
                       data={"csrf_token": csrf, "payload_sha256": action["payload_sha256"]})
    assert resp.status_code == 200 and "Email approved" in resp.get_data(as_text=True)
    assert count_rows(seeded_db, "outbox") == 1
    assert any(r["event"] == "confirm" and r["decision"] == "approved" for r in audit_rows(seeded_db))


def test_external_recipient_never_becomes_pending(client, seeded_db, fake_llm):
    _, csrf = login_as(client, seeded_db, "advisor1")
    assert draft(client, seeded_db, fake_llm, csrf, recipients=("attacker@gmail.com",)) is None
    assert count_rows(seeded_db, "outbox") == 0


def test_approval_replay_changed_hash_and_csrf(client, seeded_db, fake_llm):
    _, csrf = login_as(client, seeded_db, "advisor1")
    action = draft(client, seeded_db, fake_llm, csrf)
    url = f"/confirm/{action['action_id']}"

    assert client.post(url, base_url=BASE_URL,
                       data={"payload_sha256": action["payload_sha256"]}).status_code == 403
    assert client.post(url, base_url=BASE_URL,
                       data={"csrf_token": csrf, "payload_sha256": "0" * 64}).status_code == 409
    assert client.post(url, base_url=BASE_URL,
                       data={"csrf_token": csrf, "payload_sha256": action["payload_sha256"]}).status_code == 200
    assert client.post(url, base_url=BASE_URL,
                       data={"csrf_token": csrf, "payload_sha256": action["payload_sha256"]}).status_code == 409
    assert page(client, url).status_code == 409
    assert count_rows(seeded_db, "outbox") == 1


def test_expired_approval_is_410(client, seeded_db, fake_llm):
    import db

    _, csrf = login_as(client, seeded_db, "advisor1")
    action = draft(client, seeded_db, fake_llm, csrf)
    conn = db.get_connection(seeded_db)
    try:
        conn.execute("UPDATE pending_actions SET expires_at = ? WHERE action_id = ?",
                     ("2000-01-01T00:00:00+00:00", action["action_id"]))
        conn.commit()
    finally:
        conn.close()
    url = f"/confirm/{action['action_id']}"
    assert page(client, url).status_code == 410
    assert client.post(url, base_url=BASE_URL,
                       data={"csrf_token": csrf, "payload_sha256": action["payload_sha256"]}).status_code == 410
    assert count_rows(seeded_db, "outbox") == 0


def test_other_advisor_or_other_session_cannot_approve(client, seeded_db, fake_llm):
    _, csrf = login_as(client, seeded_db, "advisor1")
    action = draft(client, seeded_db, fake_llm, csrf)
    url = f"/confirm/{action['action_id']}"
    data = {"payload_sha256": action["payload_sha256"]}

    _, csrf_b = login_as(client, seeded_db, "advisor2")
    assert page(client, url).status_code == 404
    assert client.post(url, base_url=BASE_URL, data={**data, "csrf_token": csrf_b}).status_code == 404

    _, csrf_a2 = login_as(client, seeded_db, "advisor1")
    assert page(client, url).status_code == 404
    assert client.post(url, base_url=BASE_URL, data={**data, "csrf_token": csrf_a2}).status_code == 409
    assert count_rows(seeded_db, "outbox") == 0


def test_student_worker_cannot_draft_or_approve(client, seeded_db, fake_llm):
    _, csrf = login_as(client, seeded_db, "worker1")
    assert draft(client, seeded_db, fake_llm, csrf) is None
    assert client.post("/confirm/anything", base_url=BASE_URL,
                       data={"csrf_token": csrf, "payload_sha256": "0" * 64}).status_code == 403


def test_export_approval_shows_only_approved_fields(client, seeded_db, fake_llm):
    import db

    _, csrf = login_as(client, seeded_db, "advisor1")
    conn = db.get_connection(seeded_db)
    try:
        uid = conn.execute("SELECT id FROM users WHERE username = 'advisor1'").fetchone()[0]
    finally:
        conn.close()
    own = student_ids(seeded_db, "advisor_id = ?", (uid,))[:2]
    fake_llm(tools(call("export_records", student_ids=own, fields=["student_id", "major"])), say("Export ready."))
    send(client, csrf, "export two students")
    action = pending_action(seeded_db)
    body = client.post(f"/confirm/{action['action_id']}", base_url=BASE_URL,
                       data={"csrf_token": csrf, "payload_sha256": action["payload_sha256"]}).get_data(as_text=True)
    assert "Export approved" in body and own[0] in body and own[1] in body
    assert "gpa" not in body.lower()



def test_unexpected_error_is_generic_with_reference_id(client, seeded_db, monkeypatch):
    _, csrf = login_as(client, seeded_db, "advisor1")

    def boom(*a, **k):
        raise RuntimeError("secret detail /Users/someone/app.db SELECT * FROM users")
    monkeypatch.setattr(loop, "run_turn", boom)
    resp = send(client, csrf, "hi")
    body = resp.get_data(as_text=True)
    assert resp.status_code == 500
    assert "secret detail" not in body and "SELECT" not in body and "Traceback" not in body
    ref = re.search(r"Reference ([0-9a-f]{8})", body).group(1)
    errors = [r for r in audit_rows(seeded_db) if r["event"] == "error"]
    assert errors and errors[-1]["reason"] == "RuntimeError" and ref in errors[-1]["target"]


def test_404_is_generic(client, seeded_db):
    login_as(client, seeded_db, "advisor1")
    resp = page(client, "/does-not-exist")
    assert resp.status_code == 404 and "Reference" in resp.get_data(as_text=True)


def test_debug_is_off():
    assert app_module.app.debug is False and app_module.app.config["DEBUG"] is False


def test_oversized_request_is_413(client, seeded_db):
    _, csrf = login_as(client, seeded_db, "advisor1")
    assert send(client, csrf, "x" * (70 * 1024)).status_code == 413


@pytest.mark.parametrize("path,logged_in", [("/login", False), ("/chat", True), ("/nope", True), ("/chat", False)])
def test_security_headers_on_every_response(client, seeded_db, path, logged_in):
    if logged_in:
        login_as(client, seeded_db, "advisor1")
    resp = page(client, path)
    csp = resp.headers["Content-Security-Policy"]
    assert csp.startswith("default-src 'self'") and "frame-ancestors 'none'" in csp
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Strict-Transport-Security"].startswith("max-age=")
    assert resp.headers["Cache-Control"] == "no-store"


def test_templates_never_use_safe_filter_or_inline_scripts():
    import glob
    import os

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for name in glob.glob(os.path.join(root, "templates", "*.html")):
        text = re.sub(r"\{#.*?#\}", "", open(name, encoding="utf-8").read(), flags=re.S)
        assert "|safe" not in text.replace(" ", ""), name
        assert "<script" not in text.lower(), name
        assert "autoescape false" not in text.lower(), name
