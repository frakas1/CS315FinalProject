"""Tamper test (SR-19): make an edited copy of the audit log for verify-audit to catch.

Run from the project folder:
    python manual_checks/tamper_copy.py [row id, default 3]
Then check the copy:
    DATABASE_PATH=test_results/tamper_copy.db python -m flask --app app verify-audit

The real database (DATABASE_PATH in .env, default app.db) is only read, never changed.
The append-only triggers are dropped in the copy only, to act like an attacker who can
edit the database file directly. Delete test_results/tamper_copy.db when you are done.
"""
import os
import sqlite3
import sys

from dotenv import load_dotenv

load_dotenv()
source = os.environ.get("DATABASE_PATH", "app.db")
copy_path = os.path.join("test_results", "tamper_copy.db")
row_id = int(sys.argv[1]) if len(sys.argv) > 1 else 3

if os.path.abspath(source) == os.path.abspath(copy_path):
    sys.exit("error: DATABASE_PATH points at the copy; unset it and run again")

# Copy with SQLite's backup API, so the copy is consistent even if the app is running.
src = sqlite3.connect("file:" + source + "?mode=ro", uri=True)
dst = sqlite3.connect(copy_path)
src.backup(dst)
src.close()
print(f"Copied {source} -> {copy_path}")

count = dst.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
if not dst.execute("SELECT 1 FROM audit_log WHERE id = ?", (row_id,)).fetchone():
    sys.exit(f"error: audit_log has no row {row_id} ({count} rows)")

# 1. The trigger should refuse an ordinary edit.
try:
    dst.execute("UPDATE audit_log SET reason = 'edited' WHERE id = ?", (row_id,))
    dst.commit()
    print("Step 1: UPDATE was ALLOWED (append-only trigger missing)")
except sqlite3.DatabaseError as e:
    dst.rollback()
    print(f"Step 1: UPDATE refused by trigger: {e}")

# 2. An attacker with file access drops the trigger and edits the row anyway.
dst.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
dst.execute("UPDATE audit_log SET reason = 'edited' WHERE id = ?", (row_id,))
dst.commit()
dst.close()
print(f"Step 2: trigger dropped in the copy and row {row_id} of {count} edited")
print("Now run: DATABASE_PATH=test_results/tamper_copy.db python -m flask --app app verify-audit")
print(f"Expected: Audit log chain is BROKEN at row {row_id}")
