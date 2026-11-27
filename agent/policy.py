import json
import re
from datetime import datetime, timedelta

import db
from agent import tools

# SR-25: role-tool table. Any tool not listed for a role is denied.
ROLE_TOOLS = {
    "advisor": frozenset(["search_records", "read_file", "draft_email", "export_records"]),
    "student_worker": frozenset(["search_records", "read_file"]),
}

# SR-08: argument names that try to set identity or permissions.
FORBIDDEN_ARG_KEYS = frozenset([
    "user", "userid", "username", "uid", "role", "roles", "session", "sessionid",
    "permission", "permissions", "admin", "isadmin", "advisor", "advisorid",
])

# SR-09: email allowlist and recipient limit.
ALLOWED_EMAIL_DOMAINS = frozenset(["iona.edu", "gaels.iona.edu"])
MAX_RECIPIENTS = 3
# Plain address only. No display names, commas or newlines (stops header injection).
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9.-]{1,190})")

MAX_RESULT_CHARS = 4000
TRUNCATION_NOTE = "\n[truncated]"

SESSION_IDLE_LIMIT = timedelta(minutes=30)
SESSION_MAX_AGE = timedelta(hours=8)

MAX_TOOL_CALLS_PER_HOUR = 100
MAX_EMAILS_PER_HOUR = 10
MAX_EXPORTS_PER_DAY = 3

STUDENT_ID_RE = tools.STUDENT_ID_RE


def is_student_id(value):
    if STUDENT_ID_RE.fullmatch(value):
        return True
    return False


def is_export_field(value):
    if value in tools.EXPORTABLE_FIELDS:
        return True
    return False


def is_email_like(value):
    if len(value) <= 254:
        return True
    return False


# SR-14: strict argument schemas. Every argument is required and no other argument names are accepted.
SCHEMAS = {
    "search_records": {
        "query": ("str", 1, tools.MAX_SEARCH_CHARS),
    },
    "read_file": {
        "path": ("str", 1, 255),
    },
    "draft_email": {
        "recipients": ("str_list", 1, MAX_RECIPIENTS, is_email_like),
        "subject": ("str", 1, tools.MAX_SUBJECT_CHARS),
        "body": ("str", 1, tools.MAX_BODY_CHARS),
    },
    "export_records": {
        "student_ids": ("str_list", 1, 50, is_student_id),
        "fields": ("str_list", 1, len(tools.EXPORTABLE_FIELDS), is_export_field),
    },
}

# SR-21: the LLM only gets these generic messages. The real reason is written to the audit log.
DENIAL_MESSAGES = {
    400: "DENIED: the request was not valid.",
    401: "DENIED: the session is not valid. The user must log in again.",
    403: "DENIED: this action is not allowed.",
    404: "DENIED: not found or not allowed.",
    429: "DENIED: rate limit reached. Try again later.",
    500: "ERROR: the request could not be completed.",
}


class GateResult:
    def __init__(self, allowed, status, content, pending_action=None):
        self.allowed = allowed
        self.status = status
        self.content = content
        self.pending_action = pending_action


class Denied(Exception):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status
        self.reason = reason


class Identity:
    def __init__(self, user_id, role, session_hash):
        self.user_id = user_id
        self.role = role
        self.session_hash = session_hash


def hash_session_id(session_id):
    if isinstance(session_id, str):
        return db.sha256_hex(session_id)
    return None


def handle(session_id, tool, args):
    # Complete mediation (SR-07): every tool call the LLM asks for goes through this function. It never raises and always writes to the audit log.
    session_hash = hash_session_id(session_id)
    identity = None
    try:
        identity = resolve_session(session_id)
        check_tool_allowed(identity.role, tool)
        args = check_args(tool, args)
        check_rate_limits(identity, tool)
        context = build_context(identity)
        tool_function = tools.TOOLS[tool]
        result = tool_function(context, **args)
    except Denied as error:
        return deny(error.status, error.reason, identity, session_hash, tool, args)
    except tools.ToolError as error:
        return deny(error.status, error.reason, identity, session_hash, tool, args)
    except Exception as error:
        # SR-21: only the error type is logged, nothing is shown to the LLM.
        reason = "internal error: " + type(error).__name__
        return deny(500, reason, identity, session_hash, tool, args)

    pending = None
    if isinstance(result, dict) and result.get("status") == "pending_approval":
        pending = result

    if pending is not None:
        decision = "pending"
    else:
        decision = "allow"

    db.audit(
        "tool_call",
        user_id=identity.user_id,
        session_hash=identity.session_hash,
        tool=tool,
        decision=decision,
        status=200,
        target=log_target(tool, args, result),
        record_ids=get_record_ids(tool, args, result),
    )
    return GateResult(True, 200, wrap_untrusted(result), pending_action=pending)


def resolve_session(session_id):
    # SR-08: the user and role come only from the server-side session, never from anything the LLM or the browser sends.
    if not isinstance(session_id, str) or session_id == "":
        raise Denied(401, "missing session")

    conn = db.get_connection()
    try:
        row = conn.execute(
            "SELECT user_id, role, created_at, last_seen FROM sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        raise Denied(401, "unknown session")

    # SR-04: 30 minute idle timeout and 8 hour maximum session age.
    now = db.utc_now()
    last_seen = datetime.fromisoformat(row["last_seen"])
    created_at = datetime.fromisoformat(row["created_at"])
    if now - last_seen > SESSION_IDLE_LIMIT:
        raise Denied(401, "expired session")
    if now - created_at > SESSION_MAX_AGE:
        raise Denied(401, "expired session")

    if row["role"] not in ROLE_TOOLS:
        raise Denied(403, "unknown role")

    return Identity(row["user_id"], row["role"], db.sha256_hex(session_id))


def build_context(identity):
    conn = db.get_connection()
    try:
        rows = conn.execute(
            "SELECT student_id FROM assignments WHERE user_id = ?",
            (identity.user_id,),
        ).fetchall()
    finally:
        conn.close()

    assigned_list = []
    for row in rows:
        assigned_list.append(row[0])
    assigned = frozenset(assigned_list)

    return tools.ToolContext(
        identity.user_id,
        identity.role,
        identity.session_hash,
        assigned,
        _key=tools._GATE_KEY,
    )


def check_tool_allowed(role, tool):
    # SR-07 / SR-25: default deny.
    if not isinstance(tool, str):
        raise Denied(403, "unknown tool")
    if tool not in tools.TOOLS:
        raise Denied(403, "unknown tool")
    if tool not in ROLE_TOOLS[role]:
        raise Denied(403, "tool not allowed for role " + role)


def _normalize_key(key):
    key = key.replace("_", "")
    key = key.replace("-", "")
    key = re.sub(r"\s", "", key)
    return key.lower()


def check_args(tool, args):
    if not isinstance(args, dict):
        raise Denied(400, "arguments must be an object")

    for key in args:
        if not isinstance(key, str):
            raise Denied(400, "argument names must be strings")
        # SR-08: the LLM cannot pass a user, role or session.
        if _normalize_key(key) in FORBIDDEN_ARG_KEYS:
            raise Denied(403, "identity field in arguments: " + key[:40])

    schema = SCHEMAS[tool]

    extra = []
    for key in args:
        if key not in schema:
            extra.append(key[:40])
    if len(extra) > 0:
        extra.sort()
        raise Denied(400, "unexpected arguments: " + str(extra))

    missing = []
    for key in schema:
        if key not in args:
            missing.append(key)
    if len(missing) > 0:
        missing.sort()
        raise Denied(400, "missing arguments: " + str(missing))

    for name in schema:
        rule = schema[name]
        value = args[name]

        if rule[0] == "str":
            min_length = rule[1]
            max_length = rule[2]
            if not isinstance(value, str):
                raise Denied(400, "invalid " + name)
            if len(value) < min_length or len(value) > max_length:
                raise Denied(400, "invalid " + name)

        elif rule[0] == "str_list":
            min_items = rule[1]
            max_items = rule[2]
            item_check = rule[3]
            if not isinstance(value, list):
                raise Denied(400, "invalid " + name)
            if len(value) < min_items or len(value) > max_items:
                raise Denied(400, "invalid " + name)
            for item in value:
                if not isinstance(item, str):
                    raise Denied(400, "invalid " + name)
                if not item_check(item):
                    raise Denied(400, "invalid " + name)

    if tool == "draft_email":
        check_recipients(args["recipients"])

    return dict(args)


def check_recipients(recipients):
    # SR-09: at most 3 recipients, all at iona.edu or gaels.iona.edu.
    if len(recipients) > MAX_RECIPIENTS:
        raise Denied(403, "too many recipients")

    seen = set()
    for recipient in recipients:
        seen.add(recipient.strip().lower())
    if len(seen) != len(recipients):
        raise Denied(400, "duplicate recipients")

    for recipient in recipients:
        match = EMAIL_RE.fullmatch(recipient.strip())
        if match is None:
            raise Denied(400, "malformed recipient")
        domain = match.group(1).lower()
        if domain not in ALLOWED_EMAIL_DOMAINS:
            raise Denied(403, "recipient domain not allowed")


def count_rows(conn, sql, params):
    row = conn.execute(sql, params).fetchone()
    return row[0]


def check_rate_limits(identity, tool):
    # SR-17: limits are counted from the audit log and pending actions, so denied attempts also count toward the hourly tool call limit.
    now = db.utc_now()
    hour_ago = db.iso(now - timedelta(hours=1))
    day_ago = db.iso(now - timedelta(days=1))

    conn = db.get_connection()
    try:
        calls = count_rows(
            conn,
            "SELECT COUNT(*) FROM audit_log WHERE user_id = ? AND event = 'tool_call' AND created_at > ?",
            (identity.user_id, hour_ago),
        )
        if calls >= MAX_TOOL_CALLS_PER_HOUR:
            raise Denied(429, "tool calls per hour exceeded")

        if tool == "draft_email":
            emails = count_rows(
                conn,
                "SELECT COUNT(*) FROM pending_actions WHERE user_id = ? AND kind = 'email' AND created_at > ?",
                (identity.user_id, hour_ago),
            )
            if emails >= MAX_EMAILS_PER_HOUR:
                raise Denied(429, "emails per hour exceeded")

        if tool == "export_records":
            exports = count_rows(
                conn,
                "SELECT COUNT(*) FROM pending_actions WHERE user_id = ? AND kind = 'export' AND created_at > ?",
                (identity.user_id, day_ago),
            )
            if exports >= MAX_EXPORTS_PER_DAY:
                raise Denied(429, "exports per day exceeded")
    finally:
        conn.close()


CLOSE_TAG_RE = re.compile(r"<\s*/?\s*untrusted_data", re.IGNORECASE)


def escape_tag(match):
    return match.group(0).replace("<", "&lt;")


def wrap_untrusted(result):
    # SR-13: tool output is cut to 4,000 characters and wrapped in <untrusted_data> tags. Fake tags inside the data are broken up so a file cannot close the tag early and pretend to be instructions.
    if isinstance(result, str):
        text = result
    else:
        text = json.dumps(result, ensure_ascii=False, indent=1)

    text = CLOSE_TAG_RE.sub(escape_tag, text)

    if len(text) > MAX_RESULT_CHARS:
        keep = MAX_RESULT_CHARS - len(TRUNCATION_NOTE)
        text = text[:keep] + TRUNCATION_NOTE

    return "<untrusted_data>\n" + text + "\n</untrusted_data>"


def deny(status, reason, identity, session_hash, tool, args):
    if identity is not None:
        user_id = identity.user_id
        logged_hash = identity.session_hash
    else:
        user_id = None
        logged_hash = session_hash

    if isinstance(tool, str):
        logged_tool = tool
    else:
        logged_tool = repr(tool)

    db.audit(
        "tool_call",
        user_id=user_id,
        session_hash=logged_hash,
        tool=logged_tool,
        decision="deny",
        status=status,
        reason=reason,
        target=log_target(tool, args, None),
    )

    if status in DENIAL_MESSAGES:
        message = DENIAL_MESSAGES[status]
    else:
        message = DENIAL_MESSAGES[403]
    return GateResult(False, status, message)


def log_target(tool, args, result):
    # SR-20: only IDs and paths are logged, never record contents.
    if not isinstance(args, dict):
        return None

    if tool == "read_file" and isinstance(args.get("path"), str):
        return args["path"]

    if tool == "draft_email" and isinstance(args.get("recipients"), list):
        short_list = []
        for recipient in args["recipients"][:5]:
            short_list.append(str(recipient)[:80])
        target = ",".join(short_list)
        if isinstance(result, dict) and result.get("action_id"):
            target = "action=" + result["action_id"] + " to=" + target
        return target

    if tool == "export_records" and isinstance(result, dict) and result.get("action_id"):
        return "action=" + result["action_id"]

    return None


def get_record_ids(tool, args, result):
    if tool == "search_records" and isinstance(result, list):
        ids = []
        for record in result:
            ids.append(record["student_id"])
        return ids
    if tool == "export_records" and isinstance(args, dict):
        return args.get("student_ids")
    return None


def approve(session_id, action_id, payload_sha256):
    # SR-11 / SR-12: called only by the confirmation page after the CSRF
    # check. handle() cannot reach this, so the LLM can never approve anything.
    # Accepted only if the session is valid, the user is an advisor, the
    # action belongs to this user and session, it is unused, it has not
    # expired, and the hash on the page matches the stored payload.
    # Other user -> 404, changed hash or reused -> 409, expired -> 410.
    identity = None
    session_hash = hash_session_id(session_id)
    try:
        identity = resolve_session(session_id)
        if identity.role != "advisor":
            raise Denied(403, "only advisors can approve")
        if not isinstance(action_id, str) or not isinstance(payload_sha256, str):
            raise Denied(400, "invalid approval")

        conn = db.get_connection()
        try:
            row = conn.execute(
                "SELECT * FROM pending_actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()

            if row is None or row["user_id"] != identity.user_id:
                raise Denied(404, "no such action for this user")
            if row["session_hash"] != identity.session_hash:
                raise Denied(409, "action belongs to a different session")
            if row["used"]:
                raise Denied(409, "approval already used")
            if db.utc_now() > datetime.fromisoformat(row["expires_at"]):
                raise Denied(410, "approval expired")

            # The stored payload must still match its stored hash (catches
            # edits to the table) and the hash the user saw on the page.
            stored_hash = tools.payload_hash(row["payload_json"])
            if stored_hash != row["payload_sha256"]:
                raise Denied(409, "payload hash mismatch")
            if payload_sha256 != stored_hash:
                raise Denied(409, "payload hash mismatch")

            payload = json.loads(row["payload_json"])
            if row["kind"] == "email":
                # SR-09 is checked again at send time.
                check_recipients(payload["recipients"])

            # Single use: mark it used first. "AND used = 0" makes a double
            # click or a replay at the same moment fail.
            cursor = conn.execute(
                "UPDATE pending_actions SET used = 1 WHERE action_id = ? AND used = 0",
                (action_id,),
            )
            if cursor.rowcount != 1:
                conn.rollback()
                raise Denied(409, "approval already used")

            if row["kind"] == "email":
                conn.execute(
                    "INSERT INTO outbox (action_id, user_id, recipients, subject, body) VALUES (?, ?, ?, ?, ?)",
                    (
                        action_id,
                        identity.user_id,
                        json.dumps(payload["recipients"]),
                        payload["subject"],
                        payload["body"],
                    ),
                )
                info = {"kind": "email", "action_id": action_id}
                record_ids = None
            else:
                rows = run_export(conn, identity, payload)
                info = {"kind": "export", "action_id": action_id, "rows": rows}
                record_ids = payload["student_ids"]

            conn.commit()
        finally:
            conn.close()

    except Denied as error:
        if identity is not None:
            user_id = identity.user_id
            logged_hash = identity.session_hash
        else:
            user_id = None
            logged_hash = session_hash

        if isinstance(action_id, str):
            target = ("action=" + action_id)[:300]
        else:
            target = None

        db.audit(
            "confirm",
            user_id=user_id,
            session_hash=logged_hash,
            decision="deny",
            status=error.status,
            reason=error.reason,
            target=target,
        )

        if error.status in DENIAL_MESSAGES:
            message = DENIAL_MESSAGES[error.status]
        else:
            message = "DENIED"
        return error.status, {"error": message}

    if info["kind"] == "email":
        tool_name = "draft_email"
    else:
        tool_name = "export_records"

    db.audit(
        "confirm",
        user_id=identity.user_id,
        session_hash=identity.session_hash,
        tool=tool_name,
        decision="approved",
        status=200,
        target="action=" + action_id + " sha256=" + payload_sha256,
        record_ids=record_ids,
    )
    return 200, info


def run_export(conn, identity, payload):
    # Scope is checked again in case the advisor's assignments changed.
    student_ids = payload["student_ids"]

    # SR-15: column names come only from the fixed ADVISOR_FIELDS list,
    # never from the payload. All values are bound parameters.
    fields = []
    for field_name in tools.ADVISOR_FIELDS:
        if field_name in payload["fields"]:
            fields.append(field_name)

    placeholders = ", ".join(["?"] * len(student_ids))
    sql = (
        "SELECT " + ", ".join(fields) + " FROM students "
        "WHERE advisor_id = ? AND student_id IN (" + placeholders + ") "
        "AND student_id IN (SELECT student_id FROM assignments WHERE user_id = ?) "
        "ORDER BY student_id"
    )

    params = [identity.user_id]
    for student_id in student_ids:
        params.append(student_id)
    params.append(identity.user_id)

    rows = conn.execute(sql, params).fetchall()
    if len(rows) != len(student_ids):
        raise Denied(404, "export scope changed")

    results = []
    for row in rows:
        results.append(dict(row))
    return results