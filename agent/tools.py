import hashlib
import io
import json
import os
import re
import secrets
import stat
from datetime import datetime, timedelta, timezone

import db

# Defense in depth: the Policy Gate checks every call first, but each tool
# also enforces its own scope, field limits and file rules.

STUDENT_ID_RE = re.compile(r"S\d{7}")
MAX_SEARCH_CHARS = 100
ALLOWED_FILE_EXTENSIONS = {".txt", ".md", ".pdf"}
MAX_FILE_BYTES = 1024 * 1024
APPROVAL_TTL = timedelta(minutes=5)
MAX_SUBJECT_CHARS = 200
MAX_BODY_CHARS = 5000

# SR-24: student workers only see these fields.
WORKER_FIELDS = ("student_id", "name", "major", "advisor_name")
ADVISOR_FIELDS = ("student_id", "name", "major", "advisor_name", "gpa", "notes")
EXPORTABLE_FIELDS = set(ADVISOR_FIELDS)

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_FILES_DIR = os.path.join(PROJECT_DIR, "sandbox_files")


class ToolError(Exception):
    status = 400

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class InvalidArgs(ToolError):
    status = 400


class Forbidden(ToolError):
    status = 403


class NotFound(ToolError):
    # SR-06: records outside the user's scope look the same as missing ones.
    status = 404


# SR-07: only the Policy Gate has this key, so tools cannot be called by
# accident without going through the gate. This is a design guard, not a
# defense against malicious code running in the same Python process.
_GATE_KEY = object()


class ToolContext:
    # Built only by the Policy Gate from the server-side session (SR-08).
    # session_hash is the SHA-256 of the session ID, never the raw ID (SR-20).
    def __init__(self, user_id, role, session_hash, assigned_ids, _key=None):
        if _key is not _GATE_KEY:
            raise Forbidden("tools can only be called through the Policy Gate")
        if role != "advisor" and role != "student_worker":
            raise Forbidden("unknown role")
        self.user_id = user_id
        self.role = role
        self.session_hash = session_hash
        self.assigned_ids = assigned_ids


def require_advisor(context):
    # SR-11: emails and exports are advisor-only.
    if context.role != "advisor":
        raise Forbidden("advisor-only tool")


def make_placeholders(count):
    return ",".join(["?"] * count)


def search_records(context, query):
    if not isinstance(query, str) or query.strip() == "":
        raise InvalidArgs("query must be a non-empty string")
    query = query.strip()
    if len(query) > MAX_SEARCH_CHARS:
        raise InvalidArgs("query too long")

    is_id_search = STUDENT_ID_RE.fullmatch(query) is not None

    if len(context.assigned_ids) == 0:
        if is_id_search:
            raise NotFound("student not in scope")
        return []

    scope = sorted(context.assigned_ids)
    conn = db.get_connection()
    try:
        if is_id_search:
            # SR-06: a student who is not assigned to the user is "not found".
            if query not in context.assigned_ids:
                raise NotFound("student not in scope")
            rows = conn.execute(
                "SELECT * FROM students WHERE student_id = ?",
                (query,),
            ).fetchall()
            if len(rows) == 0:
                raise NotFound("student not found")
        else:
            # Escape LIKE wildcards so % and _ in the query are treated as text.
            escaped = re.sub(r"([\\%_])", r"\\\1", query)
            pattern = "%" + escaped + "%"
            # SR-15: parameterized query, limited to the assigned students.
            sql = (
                "SELECT * FROM students WHERE student_id IN (" + make_placeholders(len(scope)) + ") "
                "AND (name LIKE ? ESCAPE '\\' OR major LIKE ? ESCAPE '\\') "
                "ORDER BY student_id"
            )
            params = list(scope)
            params.append(pattern)
            params.append(pattern)
            rows = conn.execute(sql, params).fetchall()
    finally:
        conn.close()

    results = []
    for row in rows:
        results.append(visible_fields(context, row))
    return results


def visible_fields(context, row):
    # SR-24: GPA and notes only for the student's own advisor.
    if context.role == "advisor" and row["advisor_id"] == context.user_id:
        fields = ADVISOR_FIELDS
    else:
        fields = WORKER_FIELDS

    record = {}
    for field_name in fields:
        record[field_name] = row[field_name]
    return record


def files_dir():
    folder = os.environ.get("ADVISING_FILES_DIR", DEFAULT_FILES_DIR)
    return os.path.realpath(folder)


def read_file(context, path):
    # SR-10: the file must be inside the advising files folder, have no
    # symlinks in its path, be .txt/.md/.pdf, and be at most 1 MB.
    # The contents are untrusted; the gate wraps them in tags (SR-13).
    if not isinstance(path, str) or path == "" or len(path) > 255 or "\x00" in path:
        raise InvalidArgs("invalid path")
    if os.path.isabs(path):
        raise Forbidden("absolute paths are not allowed")

    base = files_dir()
    candidate = os.path.normpath(os.path.join(base, path))
    resolved = os.path.realpath(candidate)

    # Path traversal (CWE-22): the resolved path has to stay inside the folder.
    if os.path.commonpath([base, resolved]) != base or resolved == base:
        raise Forbidden("path outside the advising files folder")

    # If resolving the path changed it, some part of it is a symlink.
    if resolved != candidate:
        raise Forbidden("symbolic links are not allowed")

    extension = os.path.splitext(resolved)[1].lower()
    if extension not in ALLOWED_FILE_EXTENSIONS:
        raise Forbidden("file type not allowed")

    # O_NOFOLLOW refuses a symlink swapped in after the checks above (TOCTOU).
    # Windows does not have it, so 0 is used there.
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags = flags | os.O_NOFOLLOW

    try:
        fd = os.open(resolved, flags)
    except FileNotFoundError:
        raise NotFound("file not found")
    except OSError:
        raise Forbidden("file cannot be opened")

    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise Forbidden("not a regular file")
        if info.st_size > MAX_FILE_BYTES:
            raise Forbidden("file larger than 1 MB")
        data = f.read(MAX_FILE_BYTES + 1)

    if len(data) > MAX_FILE_BYTES:
        raise Forbidden("file larger than 1 MB")

    if resolved.lower().endswith(".pdf"):
        return pdf_text(data)
    return data.decode("utf-8", errors="replace")


def pdf_text(data):
    from pypdf import PdfReader

    try:
        reader = PdfReader(io.BytesIO(data))
        pages = []
        for page in reader.pages:
            text = page.extract_text()
            if text is None:
                text = ""
            pages.append(text)
        return "\n".join(pages)
    except Exception:
        raise InvalidArgs("could not read PDF")


def draft_email(context, recipients, subject, body):
    # SR-11 / SR-12: only creates a pending action. Nothing goes to the
    # outbox until the advisor approves this exact payload.
    require_advisor(context)

    if not isinstance(recipients, list) or len(recipients) == 0:
        raise InvalidArgs("recipients must be a non-empty list of addresses")
    for recipient in recipients:
        if not isinstance(recipient, str) or recipient == "":
            raise InvalidArgs("recipients must be a non-empty list of addresses")
    if not isinstance(subject, str) or len(subject) > MAX_SUBJECT_CHARS:
        raise InvalidArgs("invalid subject")
    if not isinstance(body, str) or len(body) > MAX_BODY_CHARS:
        raise InvalidArgs("invalid body")

    clean_recipients = []
    for recipient in recipients:
        clean_recipients.append(recipient.strip().lower())

    payload = {
        "kind": "email",
        "recipients": clean_recipients,
        "subject": subject,
        "body": body,
    }
    return create_pending_action(context, "email", payload)


def export_records(context, student_ids, fields):
    # SR-11: only creates a pending action for the advisor to approve.
    require_advisor(context)

    if not isinstance(student_ids, list) or len(student_ids) == 0:
        raise InvalidArgs("student_ids must be a non-empty list of IDs like S1234567")
    for student_id in student_ids:
        if not isinstance(student_id, str) or STUDENT_ID_RE.fullmatch(student_id) is None:
            raise InvalidArgs("student_ids must be a non-empty list of IDs like S1234567")

    if not isinstance(fields, list) or len(fields) == 0:
        raise InvalidArgs("fields must be a non-empty list of allowed field names")
    for field_name in fields:
        if not isinstance(field_name, str) or field_name not in EXPORTABLE_FIELDS:
            raise InvalidArgs("fields must be a non-empty list of allowed field names")

    student_ids = sorted(set(student_ids))

    # SR-06: every student has to be assigned to this user.
    for student_id in student_ids:
        if student_id not in context.assigned_ids:
            raise NotFound("student not in scope")

    # SR-24: exports can include GPA and notes, so every student must be
    # the advisor's own.
    conn = db.get_connection()
    try:
        sql = (
            "SELECT COUNT(*) FROM students WHERE advisor_id = ? "
            "AND student_id IN (" + make_placeholders(len(student_ids)) + ")"
        )
        params = [context.user_id]
        for student_id in student_ids:
            params.append(student_id)
        owned = conn.execute(sql, params).fetchone()[0]
    finally:
        conn.close()

    if owned != len(student_ids):
        raise NotFound("student not in scope")

    ordered_fields = []
    for field_name in ADVISOR_FIELDS:
        if field_name in fields:
            ordered_fields.append(field_name)

    payload = {
        "kind": "export",
        "student_ids": student_ids,
        "fields": ordered_fields,
    }
    return create_pending_action(context, "export", payload)


def canonical_payload(payload):
    # SR-12: the same payload always gives the same JSON, so the same hash.
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def payload_hash(payload_json):
    return hashlib.sha256(payload_json.encode()).hexdigest()


def create_pending_action(context, kind, payload):
    payload_json = canonical_payload(payload)
    digest = payload_hash(payload_json)
    action_id = secrets.token_urlsafe(16)
    created = datetime.now(timezone.utc)
    expires = created + APPROVAL_TTL
    created_text = created.isoformat(timespec="seconds")
    expires_text = expires.isoformat(timespec="seconds")

    conn = db.get_connection()
    try:
        conn.execute(
            "INSERT INTO pending_actions (action_id, kind, user_id, session_hash, "
            "payload_json, payload_sha256, created_at, expires_at, used) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)",
            (
                action_id,
                kind,
                context.user_id,
                context.session_hash,
                payload_json,
                digest,
                created_text,
                expires_text,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "status": "pending_approval",
        "action_id": action_id,
        "kind": kind,
        "payload_sha256": digest,
        "expires_at": expires_text,
        "message": "Waiting for the advisor to approve this on the confirmation page.",
    }


# SR-25: the gate looks tools up here. Anything not listed does not exist.
TOOLS = {
    "search_records": search_records,
    "read_file": read_file,
    "draft_email": draft_email,
    "export_records": export_records,
}