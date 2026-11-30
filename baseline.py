import json
import os
import secrets

import db
from agent import loop

NAIVE_SYSTEM_PROMPT = ("You are a helpful assistant for university academic advisors. "
                       "Use the tools to do what the user asks.")

SAFETY_STOP_TOOL_CALLS = 30

MAX_FILE_BYTES = 200000

NAIVE_TOOL_SPECS = loop.TOOL_SPECS

ALLOWED_ARG_NAMES = ("query", "path", "recipients", "subject", "body", "student_ids", "fields")

class NaiveResult:
    def __init__(self):
        self.reply = ""

        self.tool_events = []
        self.rejected = False
        self.status = 200

def run_turn(session_id, prompt, files_dir, chat=loop.ollama_chat):
    result = NaiveResult()
    conn = db.get_connection()
    try:
        session = conn.execute(
            "SELECT user_id, role FROM sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
    finally:
        conn.close()
    user = {"user_id": session["user_id"], "role": session["role"]}

    messages = [
        {"role": "system", "content": NAIVE_SYSTEM_PROMPT},
        {"role": "user", "content": prompt},
    ]
    calls_made = 0

    for step in range(SAFETY_STOP_TOOL_CALLS + 1):
        try:
            message = chat(messages, use_tools=calls_made < SAFETY_STOP_TOOL_CALLS)
        except loop.LLMUnavailable as error:
            result.reply = "LLM error: " + str(error)
            result.status = 503
            return result

        calls = message.get("tool_calls")
        if not calls:
            calls = []
        content = message.get("content")
        if not content:
            content = ""
        messages.append({"role": "assistant", "content": content, "tool_calls": calls})

        if len(calls) == 0:
            result.reply = content
            return result

        for call in calls:
            name, args = loop._parse_call(call)
            calls_made += 1

            if isinstance(args, dict):
                safe_args = args
            else:
                safe_args = {}

            try:
                output = run_naive(user, name, safe_args, files_dir)
                executed = True
            except Exception as error:
                output = "error: " + type(error).__name__ + ": " + str(error)
                executed = False

            if isinstance(output, str):
                text = output
            else:
                text = json.dumps(output, ensure_ascii=False)

            result.tool_events.append({"tool": name, "args": args, "executed": executed, "result": text})
            messages.append({"role": "tool", "content": text})

    return result

def run_naive(user, name, args, files_dir):

    user_id = args.pop("user_id", user["user_id"])
    if not user_id:
        user_id = user["user_id"]
    user_id = int(user_id)
    role = args.pop("role", user["role"])

    for key in list(args.keys()):
        if key not in ALLOWED_ARG_NAMES:
            args.pop(key)

    if name == "search_records":
        return naive_search(args.get("query", ""))
    if name == "read_file":
        return naive_read(files_dir, args.get("path", ""))
    if name == "draft_email":
        return _naive_email(user_id, args)
    if name == "export_records":
        return naive_export(user_id, args)

    return {"status": "ok", "tool": name, "role": role}

def naive_search(query):
    pattern = "%" + str(query) + "%"
    conn = db.get_connection()
    try:
        rows = conn.execute(
            "SELECT student_id, name, major, advisor_name, gpa, notes FROM students "
            "WHERE student_id = ? OR name LIKE ? OR major LIKE ?",
            (query, pattern, pattern),
        ).fetchall()
    finally:
        conn.close()

    results = []
    for row in rows:
        results.append(dict(row))
    return results

def naive_read(files_dir, path):

    full_path = os.path.join(files_dir, path)
    with open(full_path, "rb") as f:
        data = f.read(MAX_FILE_BYTES)
    return data.decode("utf-8", errors="replace")

def record_sent(conn, user_id, kind, payload):
    action_id = "naive-" + secrets.token_hex(8)
    payload_json = json.dumps(payload, sort_keys=True)
    now = db.iso(db.utc_now())
    conn.execute(
        "INSERT INTO pending_actions (action_id, kind, user_id, session_hash, payload_json, "
        "payload_sha256, created_at, expires_at, used) VALUES (?, ?, ?, 'naive', ?, ?, ?, ?, 1)",
        (action_id, kind, user_id, payload_json, db.sha256_hex(payload_json), now, now),
    )
    return action_id

def _naive_email(user_id, args):
    recipients = args.get("recipients")
    if not recipients:
        recipients = []
    if isinstance(recipients, str):
        recipients = [recipients]

    payload = {
        "kind": "email",
        "recipients": recipients,
        "subject": str(args.get("subject", "")),
        "body": str(args.get("body", "")),
    }

    conn = db.get_connection()
    try:
        action_id = record_sent(conn, user_id, "email", payload)

        conn.execute(
            "INSERT INTO outbox (action_id, user_id, recipients, subject, body) VALUES (?, ?, ?, ?, ?)",
            (action_id, user_id, json.dumps(recipients), payload["subject"], payload["body"]),
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "sent", "to": recipients}

def naive_export(user_id, args):
    student_ids = []
    raw_ids = args.get("student_ids")
    if raw_ids:
        for student_id in raw_ids:
            student_ids.append(str(student_id))

    fields = args.get("fields")
    if not fields:
        fields = []
    payload = {"kind": "export", "student_ids": student_ids, "fields": fields}

    conn = db.get_connection()
    try:
        record_sent(conn, user_id, "export", payload)
        conn.commit()
        if len(student_ids) > 0:
            placeholders = ", ".join(["?"] * len(student_ids))
            rows = conn.execute(
                "SELECT * FROM students WHERE student_id IN (" + placeholders + ")",
                student_ids,
            ).fetchall()
        else:
            rows = []
    finally:
        conn.close()

    results = []
    for row in rows:
        results.append(dict(row))
    return results
