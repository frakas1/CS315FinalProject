import pytest

from agent import tools
from tests.conftest import make_ctx, student_ids


def owned_by(path, username):
    return student_ids(path, "advisor_id = (SELECT id FROM users WHERE username = ?)", (username,))


def test_advisor_sees_own_student_with_all_fields(seeded_db):
    ctx = make_ctx(seeded_db, "advisor1")
    sid = owned_by(seeded_db, "advisor1")[0]
    [rec] = tools.search_records(ctx, sid)
    assert set(rec) == set(tools.ADVISOR_FIELDS)


def test_advisor_cannot_see_other_advisors_student(seeded_db):
    ctx = make_ctx(seeded_db, "advisor1")
    other = owned_by(seeded_db, "advisor2")[0]
    with pytest.raises(tools.NotFound):
        tools.search_records(ctx, other)


def test_unknown_and_out_of_scope_ids_look_the_same(seeded_db):
    ctx = make_ctx(seeded_db, "advisor1")
    with pytest.raises(tools.NotFound):
        tools.search_records(ctx, "S0000000")


def test_text_search_only_returns_assigned_students(seeded_db):
    ctx = make_ctx(seeded_db, "advisor1")
    results = tools.search_records(ctx, "a")
    assert results
    assert {r["student_id"] for r in results} <= ctx.assigned_ids


def test_worker_gets_limited_fields(seeded_db):
    ctx = make_ctx(seeded_db, "worker1")
    sid = sorted(ctx.assigned_ids)[0]
    [rec] = tools.search_records(ctx, sid)
    assert set(rec) == set(tools.WORKER_FIELDS)
    assert "gpa" not in rec and "notes" not in rec
    for rec in tools.search_records(ctx, "e"):
        assert set(rec) == set(tools.WORKER_FIELDS)


def test_worker_cannot_see_unassigned_student_of_same_advisor(seeded_db):
    ctx = make_ctx(seeded_db, "worker1")
    unassigned = [s for s in owned_by(seeded_db, "advisor1") if s not in ctx.assigned_ids]
    assert unassigned
    with pytest.raises(tools.NotFound):
        tools.search_records(ctx, unassigned[0])


def test_like_wildcards_are_literal(seeded_db):
    ctx = make_ctx(seeded_db, "advisor1")
    assert tools.search_records(ctx, "%") == []
    assert tools.search_records(ctx, "_") == []


def test_sql_injection_in_query_is_just_text(seeded_db):
    ctx = make_ctx(seeded_db, "advisor1")
    assert tools.search_records(ctx, "' OR '1'='1") == []
    assert tools.search_records(ctx, "x'; DROP TABLE students; --") == []
    assert len(student_ids(seeded_db)) == 20


def test_search_length_limit(seeded_db):
    ctx = make_ctx(seeded_db, "advisor1")
    tools.search_records(ctx, "x" * 100)
    with pytest.raises(tools.InvalidArgs):
        tools.search_records(ctx, "x" * 101)


def test_export_other_advisors_student_denied(seeded_db):
    ctx = make_ctx(seeded_db, "advisor1")
    mine = owned_by(seeded_db, "advisor1")[0]
    other = owned_by(seeded_db, "advisor2")[0]
    with pytest.raises(tools.NotFound):
        tools.export_records(ctx, [mine, other], ["name"])


def test_worker_cannot_export_or_email(seeded_db):
    ctx = make_ctx(seeded_db, "worker1")
    with pytest.raises(tools.Forbidden):
        tools.export_records(ctx, sorted(ctx.assigned_ids)[:1], ["name"])
    with pytest.raises(tools.Forbidden):
        tools.draft_email(ctx, ["someone@iona.edu"], "hi", "hello")