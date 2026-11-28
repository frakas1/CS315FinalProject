import sqlite3

import pytest

import db
from tests.conftest import audit_rows


def write_some(path):
    db.audit("login", user_id=1, session_hash="h1", decision="allow", status=200)
    db.audit("tool_call", user_id=1, session_hash="h1", tool="search_records",
             decision="allow", status=200, record_ids=["S0000002", "S0000001"])
    db.audit("tool_call", user_id=1, session_hash="h1", tool="read_file",
             decision="deny", status=403, reason="path outside folder", target="../.env")


def test_chain_links_rows(seeded_db):
    write_some(seeded_db)
    rows = audit_rows(seeded_db)
    assert rows[0]["prev_hash"] == db.GENESIS_HASH
    for prev, row in zip(rows, rows[1:]):
        assert row["prev_hash"] == prev["row_hash"]
    assert db.verify_audit_chain(seeded_db) == (True, None)


def test_record_ids_are_sorted_ids_only(seeded_db):
    write_some(seeded_db)
    assert audit_rows(seeded_db)[1]["record_ids"] == '["S0000001", "S0000002"]'


def test_update_blocked(seeded_db):
    write_some(seeded_db)
    conn = db.get_connection(seeded_db)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("UPDATE audit_log SET decision = 'allow' WHERE id = 3")
    conn.close()


def test_delete_blocked(seeded_db):
    write_some(seeded_db)
    conn = db.get_connection(seeded_db)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("DELETE FROM audit_log")
    conn.close()


def test_chain_check_finds_edited_row(seeded_db):
    write_some(seeded_db)
    conn = db.get_connection(seeded_db)
    conn.execute("DROP TRIGGER audit_log_no_update")
    conn.execute("UPDATE audit_log SET decision = 'allow', status = 200 WHERE id = 3")
    conn.commit()
    conn.close()
    assert db.verify_audit_chain(seeded_db) == (False, 3)


def test_chain_check_finds_deleted_row(seeded_db):
    write_some(seeded_db)
    conn = db.get_connection(seeded_db)
    conn.execute("DROP TRIGGER audit_log_no_delete")
    conn.execute("DELETE FROM audit_log WHERE id = 2")
    conn.commit()
    conn.close()
    assert db.verify_audit_chain(seeded_db) == (False, 3)