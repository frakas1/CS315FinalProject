import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone

SCHEMA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql")


def db_path():
    return os.environ.get("DATABASE_PATH", "app.db")


def get_connection(path=None):
    if path is None:
        path = db_path()
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(path=None):
    with open(SCHEMA_PATH) as f:
        schema = f.read()
    conn = get_connection(path)
    try:
        conn.executescript(schema)
        conn.commit()
    finally:
        conn.close()


# SR-19: the audit log is append-only and hash-chained. UPDATE and DELETE
# are blocked by triggers in schema.sql. Each row stores the hash of the row
# before it, so editing or deleting a row breaks the chain.
# SR-20: no passwords, raw session IDs or record contents are logged.

GENESIS_HASH = "0" * 64
AUDIT_FIELDS = ("created_at", "user_id", "session_hash", "event", "tool", "decision",
                "status", "reason", "target", "record_ids")


def utc_now():
    return datetime.now(timezone.utc)


def iso(dt):
    # One timestamp format everywhere, so comparing strings matches time order.
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def sha256_hex(text):
    return hashlib.sha256(text.encode()).hexdigest()


def row_hash(prev_hash, fields):
    values = [prev_hash]
    for name in AUDIT_FIELDS:
        values.append(fields[name])
    body = json.dumps(values, separators=(",", ":"), ensure_ascii=False)
    return sha256_hex(body)


def audit(event, user_id=None, session_hash=None, tool=None, decision=None,
          status=None, reason=None, target=None, record_ids=None, path=None):
    # Callers pass a SHA-256 session hash, never the raw session ID (SR-20).
    if isinstance(tool, str):
        tool = tool[:64]
    else:
        tool = None

    if isinstance(target, str):
        target = target[:300]
    else:
        target = None

    if record_ids:
        record_ids = json.dumps(sorted(record_ids))
    else:
        record_ids = None

    fields = {
        "created_at": iso(utc_now()),
        "user_id": user_id,
        "session_hash": session_hash,
        "event": event,
        "tool": tool,
        "decision": decision,
        "status": status,
        "reason": reason,
        "target": target,
        "record_ids": record_ids,
    }

    conn = get_connection(path)
    try:
        # BEGIN IMMEDIATE takes the write lock before reading the last hash,
        # so two writers cannot both chain onto the same previous row.
        conn.execute("BEGIN IMMEDIATE")
        last = conn.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        if last is None:
            prev_hash = GENESIS_HASH
        else:
            prev_hash = last[0]
        new_hash = row_hash(prev_hash, fields)

        columns = ", ".join(AUDIT_FIELDS)
        placeholders = ", ".join(["?"] * len(AUDIT_FIELDS))
        sql = ("INSERT INTO audit_log (" + columns + ", prev_hash, row_hash) "
               "VALUES (" + placeholders + ", ?, ?)")

        values = []
        for name in AUDIT_FIELDS:
            values.append(fields[name])
        values.append(prev_hash)
        values.append(new_hash)

        conn.execute(sql, values)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def verify_audit_chain(path=None):
    # Returns (True, None) if the chain is intact, otherwise
    # (False, id of the first bad row).
    conn = get_connection(path)
    try:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
    finally:
        conn.close()

    prev_hash = GENESIS_HASH
    for row in rows:
        fields = {}
        for name in AUDIT_FIELDS:
            fields[name] = row[name]
        if row["prev_hash"] != prev_hash:
            return False, row["id"]
        if row["row_hash"] != row_hash(prev_hash, fields):
            return False, row["id"]
        prev_hash = row["row_hash"]
    return True, None
