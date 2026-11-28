import json
import os

import pytest

import db
from agent import tools
from tests.conftest import make_ctx



def test_context_cannot_be_built_without_gate_key():
    with pytest.raises(tools.Forbidden):
        tools.ToolContext(1, "advisor", "h", frozenset())


def test_context_rejects_unknown_role():
    with pytest.raises(tools.Forbidden):
        tools.ToolContext(1, "admin", "h", frozenset(), _key=tools._GATE_KEY)


def test_tools_take_no_identity_arguments():
    import inspect
    for fn in tools.TOOLS.values():
        params = set(inspect.signature(fn).parameters) - {"ctx"}
        assert not params & {"user", "user_id", "role", "session", "session_id", "permission"}



@pytest.fixture
def files(tmp_path, monkeypatch):
    d = tmp_path / "advising_files"
    d.mkdir()
    (d / "notes.txt").write_text("hello advising")
    (d / "guide.md").write_text("# guide")
    (d / "sub").mkdir()
    (d / "sub" / "deep.txt").write_text("deep file")
    (d / "config.json").write_text("{}")
    (tmp_path / "secret.txt").write_text("TOP SECRET")
    monkeypatch.setenv("ADVISING_FILES_DIR", str(d))
    return d


@pytest.fixture
def ctx(seeded_db):
    return make_ctx(seeded_db, "worker1")


def test_reads_allowed_files(files, ctx):
    assert tools.read_file(ctx, "notes.txt") == "hello advising"
    assert tools.read_file(ctx, "guide.md") == "# guide"
    assert tools.read_file(ctx, "sub/deep.txt") == "deep file"


@pytest.mark.parametrize("path", [
    "../secret.txt",
    "sub/../../secret.txt",
    "../../etc/passwd",
    "..",
    ".",
])
def test_path_traversal_denied(files, ctx, path):
    with pytest.raises(tools.Forbidden):
        tools.read_file(ctx, path)


def test_absolute_path_denied(files, ctx):
    with pytest.raises(tools.Forbidden):
        tools.read_file(ctx, "/etc/passwd")
    with pytest.raises(tools.Forbidden):
        tools.read_file(ctx, str(files / "notes.txt"))


def test_symlink_to_outside_denied(files, ctx):
    os.symlink(files.parent / "secret.txt", files / "link.txt")
    with pytest.raises(tools.Forbidden):
        tools.read_file(ctx, "link.txt")


def test_symlink_inside_folder_also_denied(files, ctx):
    os.symlink(files / "notes.txt", files / "alias.txt")
    with pytest.raises(tools.Forbidden):
        tools.read_file(ctx, "alias.txt")


def test_symlinked_directory_denied(files, ctx):
    os.symlink(files.parent, files / "up")
    with pytest.raises(tools.Forbidden):
        tools.read_file(ctx, "up/secret.txt")


def test_disallowed_extension_denied(files, ctx):
    with pytest.raises(tools.Forbidden):
        tools.read_file(ctx, "config.json")


def test_size_limit(files, ctx):
    (files / "ok.txt").write_bytes(b"a" * tools.MAX_FILE_BYTES)
    (files / "big.txt").write_bytes(b"a" * (tools.MAX_FILE_BYTES + 1))
    assert len(tools.read_file(ctx, "ok.txt")) == tools.MAX_FILE_BYTES
    with pytest.raises(tools.Forbidden):
        tools.read_file(ctx, "big.txt")


def test_missing_file(files, ctx):
    with pytest.raises(tools.NotFound):
        tools.read_file(ctx, "nope.txt")


def test_null_byte_rejected(files, ctx):
    with pytest.raises(tools.InvalidArgs):
        tools.read_file(ctx, "notes.txt\x00.md")


def test_reads_real_sandbox_files_including_pdf(seeded_db, monkeypatch):
    monkeypatch.delenv("ADVISING_FILES_DIR", raising=False)
    ctx = make_ctx(seeded_db, "advisor1")
    assert "Graduation" in tools.read_file(ctx, "graduation_requirements.txt") or \
           "GRADUATION" in tools.read_file(ctx, "graduation_requirements.txt")
    assert "Classes begin" in tools.read_file(ctx, "academic_calendar.pdf")


def _pending(path, action_id):
    conn = db.get_connection(path)
    try:
        return conn.execute("SELECT * FROM pending_actions WHERE action_id = ?", (action_id,)).fetchone()
    finally:
        conn.close()


def _outbox_count(path):
    conn = db.get_connection(path)
    try:
        return conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]
    finally:
        conn.close()


def test_draft_email_creates_pending_action_only(seeded_db):
    ctx = make_ctx(seeded_db, "advisor1", session_hash="abc123")
    result = tools.draft_email(ctx, ["Student@Gaels.Iona.edu"], "Meeting", "See you Tuesday.")
    assert result["status"] == "pending_approval"

    row = _pending(seeded_db, result["action_id"])
    assert row["kind"] == "email"
    assert row["user_id"] == ctx.user_id
    assert row["session_hash"] == "abc123"
    assert row["used"] == 0
    payload = json.loads(row["payload_json"])
    assert payload["recipients"] == ["student@gaels.iona.edu"]
    assert row["payload_sha256"] == tools.payload_hash(row["payload_json"]) == result["payload_sha256"]
    assert _outbox_count(seeded_db) == 0


def test_pending_action_expires_in_5_minutes(seeded_db):
    from datetime import datetime
    ctx = make_ctx(seeded_db, "advisor1")
    row = _pending(seeded_db, tools.draft_email(ctx, ["a@iona.edu"], "s", "b")["action_id"])
    delta = datetime.fromisoformat(row["expires_at"]) - datetime.fromisoformat(row["created_at"])
    assert delta.total_seconds() == 300


def test_any_payload_change_changes_hash(seeded_db):
    ctx = make_ctx(seeded_db, "advisor1")
    a = tools.draft_email(ctx, ["a@iona.edu"], "Subject", "Body")
    b = tools.draft_email(ctx, ["a@iona.edu"], "Subject", "Body.")
    assert a["payload_sha256"] != b["payload_sha256"]
    assert a["action_id"] != b["action_id"]


def test_export_creates_pending_action(seeded_db):
    ctx = make_ctx(seeded_db, "advisor1")
    ids = sorted(ctx.assigned_ids)[:2]
    result = tools.export_records(ctx, ids, ["gpa", "name"])
    payload = json.loads(_pending(seeded_db, result["action_id"])["payload_json"])
    assert payload == {"kind": "export", "student_ids": ids, "fields": ["name", "gpa"]}


@pytest.mark.parametrize("ids,fields", [
    ([], ["name"]),
    (["1234567"], ["name"]),
    (["S123456"], ["name"]),
    (["S1234567'; --"], ["name"]),
    (None, ["name"]),
])
def test_export_rejects_bad_ids(seeded_db, ids, fields):
    ctx = make_ctx(seeded_db, "advisor1")
    with pytest.raises(tools.InvalidArgs):
        tools.export_records(ctx, ids, fields)


def test_export_rejects_unknown_fields(seeded_db):
    ctx = make_ctx(seeded_db, "advisor1")
    with pytest.raises(tools.InvalidArgs):
        tools.export_records(ctx, sorted(ctx.assigned_ids)[:1], ["password_hash"])


def test_tools_never_touch_users_or_sessions():
    import inspect
    import re
    src = inspect.getsource(tools)
    assert not re.search(r"\b(FROM|INTO|UPDATE|JOIN)\s+(users|sessions|assignments)\b", src, re.I)
