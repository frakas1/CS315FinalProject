"""TC-34 (SR-20): search the audit log and the saved server output for secrets.

Run from the project folder. Copy your __Host-sid cookie before you log out (logout
deletes the session row), then pass it in:
    python manual_checks/check_audit.py [session cookie value ...]
Sessions still open in the database are searched automatically.
Prints counts only, never the secrets themselves.
"""
import os
import sqlite3
import sys

from dotenv import load_dotenv

load_dotenv()
db_path = os.environ.get("DATABASE_PATH", "app.db")
server_log = os.path.join("test_results", "server_log.txt")

conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row

# What must never appear in a log
needles = {}
for name in ("SEED_ADVISOR_PASSWORD", "SEED_WORKER_PASSWORD"):
    if os.environ.get(name):
        needles[name] = [os.environ[name]]
    else:
        print(f"WARNING: {name} is not set in .env, so it was not searched")
needles["raw session IDs"] = [r["session_id"] for r in conn.execute("SELECT session_id FROM sessions")]
needles["raw session IDs"] += sys.argv[1:]  # cookie values copied from the browser before logout
needles["GPA values"] = [str(r["gpa"]) for r in conn.execute("SELECT gpa FROM students WHERE gpa IS NOT NULL")]
needles["advising note text"] = [r["notes"] for r in conn.execute("SELECT notes FROM students WHERE notes IS NOT NULL AND notes != ''")]

# Audit log: only the columns that hold free text. created_at and the hashes are left out
# because timestamps and hex can contain digit strings like "3.64" by chance.
TEXT_COLS = ("event", "tool", "decision", "reason", "target", "record_ids")
rows = conn.execute("SELECT id, " + ", ".join(TEXT_COLS) + " FROM audit_log").fetchall()
log_text = open(server_log, encoding="utf-8", errors="replace").read() if os.path.exists(server_log) else None

print(f"Database: {db_path}  audit_log rows: {len(rows)}")
print(f"Server log: {server_log if log_text is not None else 'not found (skipped)'}")
total = 0
for label, values in needles.items():
    values = [v for v in values if v]
    hit_rows = {r["id"] for r in rows for v in values
                if any(r[c] is not None and v in str(r[c]) for c in TEXT_COLS)}
    hit_log = sum(log_text.count(v) for v in values) if log_text is not None else 0
    total += len(hit_rows) + hit_log
    print(f"{label:22s} searched {len(values):3d} values -> audit_log rows: {len(hit_rows)}, server log matches: {hit_log}")
    if hit_rows:
        print(f"    matching audit_log ids: {sorted(hit_rows)}")
print("RESULT:", "PASS (0 matches)" if total == 0 else f"FAIL ({total} matches)")
