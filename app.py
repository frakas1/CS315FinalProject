import hmac
import json
import os
import secrets
import ssl
import sys
import threading
import time
from datetime import datetime, timedelta
from urllib.parse import quote

import bcrypt
import click
from dotenv import load_dotenv
from flask import Flask, abort, g, make_response, redirect, render_template, request, url_for
from werkzeug.exceptions import HTTPException
from werkzeug.serving import WSGIRequestHandler, make_server

load_dotenv()

import db
from agent import loop, policy

app = Flask(__name__)
# SR-22: secret key comes from the environment (checked in main()).
# SR-21: debug is always off.
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY")
app.config["DEBUG"] = False
app.config["PROPAGATE_EXCEPTIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

# __Host- cookies must be Secure, Path=/ and have no Domain, so they cannot
# be set over HTTP or by a subdomain.
SESSION_COOKIE = "__Host-sid"
LOGIN_CSRF_COOKIE = "__Host-login-csrf"
PUBLIC_ENDPOINTS = {"login", "static"}

LOGIN_PER_MINUTE = 5
IP_BLOCK_FAILURES = 5
IP_BLOCK_WINDOW = timedelta(minutes=15)
IP_BLOCK_DURATION = timedelta(minutes=15)
ACCOUNT_LOCK_FAILURES = 20
ACCOUNT_LOCK_WINDOW = timedelta(hours=1)
ACCOUNT_LOCK_DURATION = timedelta(minutes=15)
REQUESTS_PER_MINUTE = 60

# SR-03: same message for a wrong username or a wrong password.
MSG_INVALID = "Invalid username or password."
MSG_TOO_MANY = "Too many login attempts. Please try again later."

ERROR_MESSAGES = {
    400: "The request was not valid.",
    401: "Please log in.",
    403: "You are not allowed to do that.",
    404: "Not found.",
    405: "That method is not allowed here.",
    409: "This action was already used or has changed. Ask the assistant to draft it again.",
    410: "This action has expired. Ask the assistant to draft it again.",
    413: "The request was too large.",
    429: "Too many requests. Please wait a minute and try again.",
}


def fromiso(text):
    return datetime.fromisoformat(text)


def get_session(session_id):
    # SR-04: returns the logged-in user, or None. Expired sessions are
    # deleted, and each valid request updates last_seen.
    if not session_id or len(session_id) != 64:
        return None

    now = db.utc_now()
    conn = db.get_connection()
    try:
        row = conn.execute(
            "SELECT s.session_id, s.user_id, s.role, s.csrf_token, s.created_at, s.last_seen, u.username "
            "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.session_id = ?",
            (session_id,),
        ).fetchone()
        if row is None:
            return None

        idle_time = now - fromiso(row["last_seen"])
        session_age = now - fromiso(row["created_at"])
        if idle_time > policy.SESSION_IDLE_LIMIT or session_age > policy.SESSION_MAX_AGE:
            delete_sessions(conn, [session_id])
            conn.commit()
            return None

        conn.execute(
            "UPDATE sessions SET last_seen = ? WHERE session_id = ?",
            (db.iso(now), session_id),
        )
        conn.commit()
    finally:
        conn.close()

    # SR-05: the role is taken from the session only.
    user = {
        "session_id": session_id,
        "session_hash": db.sha256_hex(session_id),
        "user_id": row["user_id"],
        "role": row["role"],
        "username": row["username"],
        "csrf_token": row["csrf_token"],
    }
    return user


def delete_sessions(conn, session_ids):
    for session_id in session_ids:
        conn.execute("DELETE FROM chat_history WHERE session_hash = ?", (db.sha256_hex(session_id),))
        conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))


def purge_expired_sessions():
    # SR-04: delete expired sessions and their chat history so old
    # student data does not pile up.
    now = db.utc_now()
    idle_cutoff = db.iso(now - policy.SESSION_IDLE_LIMIT)
    age_cutoff = db.iso(now - policy.SESSION_MAX_AGE)

    conn = db.get_connection()
    try:
        rows = conn.execute(
            "SELECT session_id FROM sessions WHERE last_seen < ? OR created_at < ?",
            (idle_cutoff, age_cutoff),
        ).fetchall()
        session_ids = []
        for row in rows:
            session_ids.append(row[0])
        delete_sessions(conn, session_ids)
        conn.commit()
    finally:
        conn.close()


def create_session(user_id, role):
    purge_expired_sessions()
    # SR-04: random 256-bit session ID.
    session_id = secrets.token_hex(32)
    csrf_token = secrets.token_hex(32)
    now = db.iso(db.utc_now())

    conn = db.get_connection()
    try:
        conn.execute(
            "INSERT INTO sessions (session_id, user_id, role, csrf_token, created_at, last_seen) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (session_id, user_id, role, csrf_token, now, now),
        )
        conn.commit()
    finally:
        conn.close()
    return session_id


def revoke_user_sessions(user_id, reason):
    # SR-05: end every session of a user, for example after a role change.
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT session_id FROM sessions WHERE user_id = ?", (user_id,)).fetchall()
        session_ids = []
        for row in rows:
            session_ids.append(row[0])
        delete_sessions(conn, session_ids)
        conn.commit()
    finally:
        conn.close()

    db.audit(
        "sessions_revoked",
        user_id=user_id,
        decision="revoke",
        status=200,
        reason=reason,
        target="count=" + str(len(session_ids)),
    )


def set_session_cookie(response, session_id):
    # SR-04: HttpOnly, Secure, SameSite=Strict cookie.
    max_age = int(policy.SESSION_MAX_AGE.total_seconds())
    response.set_cookie(SESSION_COOKIE, session_id, max_age=max_age, path="/",
                        secure=True, httponly=True, samesite="Strict")


def clear_session_cookie(response):
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="Strict")


# SR-17: request times per user, kept in memory (reset on restart).
_request_times = {}
_request_lock = threading.Lock()


def allow_request(user_id):
    now = time.monotonic()
    with _request_lock:
        if user_id not in _request_times:
            _request_times[user_id] = []
        times = _request_times[user_id]

        recent = []
        for t in times:
            if now - t <= 60:
                recent.append(t)

        if len(recent) >= REQUESTS_PER_MINUTE:
            _request_times[user_id] = recent
            return False

        recent.append(now)
        _request_times[user_id] = recent
        return True


def check_csrf(expected):
    # SR-02: every POST must carry the session's CSRF token.
    sent = request.form.get("csrf_token")
    if not sent:
        sent = request.headers.get("X-CSRF-Token")
    if not sent:
        sent = ""
    if not expected or not hmac.compare_digest(sent, expected):
        abort(403)


@app.before_request
def require_login():
    # SR-02: login required on every route except /login.
    g.user = None
    if request.endpoint in PUBLIC_ENDPOINTS:
        return None

    user = get_session(request.cookies.get(SESSION_COOKIE))
    if user is None:
        abort(401)
    g.user = user

    if not allow_request(user["user_id"]):
        abort(429)

    if request.method not in ("GET", "HEAD", "OPTIONS"):
        check_csrf(user["csrf_token"])
    return None


@app.after_request
def security_headers(response):
    # SR-16: CSP blocks inline scripts. SR-26: HSTS.
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.endpoint != "static":
        # Pages can show student data, so the browser should not cache them.
        response.headers["Cache-Control"] = "no-store"
    return response


@app.context_processor
def inject_user():
    return {"user": g.get("user")}


_dummy_hash_value = None


def dummy_hash():
    # SR-01: checked for unknown usernames so the response takes the same time.
    global _dummy_hash_value
    if _dummy_hash_value is None:
        _dummy_hash_value = bcrypt.hashpw(secrets.token_bytes(16), bcrypt.gensalt(rounds=12))
    return _dummy_hash_value


def check_password(password, stored_hash):
    try:
        return bcrypt.checkpw(password.encode(), stored_hash)
    except ValueError:
        # For example a password longer than bcrypt allows.
        return False


def record_attempt(username, ip, outcome):
    conn = db.get_connection()
    try:
        conn.execute(
            "INSERT INTO login_attempts (username, ip, outcome, created_at) VALUES (?, ?, ?, ?)",
            (username, ip, outcome, db.iso(db.utc_now())),
        )
        conn.commit()
    finally:
        conn.close()


def count_rows(conn, sql, params):
    return conn.execute(sql, params).fetchone()[0]


def ip_blocked(conn, ip, username, now):
    # SR-03: blocked for 15 minutes after 5 failures from this IP for this
    # username within 15 minutes.
    since = db.iso(now - IP_BLOCK_WINDOW - IP_BLOCK_DURATION)
    rows = conn.execute(
        "SELECT created_at FROM login_attempts WHERE ip = ? AND username = ? AND outcome = 'failure' "
        "AND created_at > ? ORDER BY created_at",
        (ip, username, since),
    ).fetchall()

    times = []
    for row in rows:
        times.append(fromiso(row[0]))

    for i in range(IP_BLOCK_FAILURES - 1, len(times)):
        first = times[i - IP_BLOCK_FAILURES + 1]
        last = times[i]
        if last - first <= IP_BLOCK_WINDOW and now < last + IP_BLOCK_DURATION:
            return True
    return False


def attempt_login(username, password, ip):
    # Returns ("success", user_row) or (reason, None).
    # Reasons: rate_limited, ip_blocked, locked, failure.
    now = db.utc_now()
    minute_ago = db.iso(now - timedelta(minutes=1))

    conn = db.get_connection()
    try:
        # SR-17: 5 attempts per minute per IP and per username.
        ip_count = count_rows(
            conn,
            "SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND created_at > ?",
            (ip, minute_ago),
        )
        user_count = count_rows(
            conn,
            "SELECT COUNT(*) FROM login_attempts WHERE username = ? AND created_at > ?",
            (username, minute_ago),
        )

        reason = None
        if ip_count >= LOGIN_PER_MINUTE or user_count >= LOGIN_PER_MINUTE:
            reason = "rate_limited"
        elif ip_blocked(conn, ip, username, now):
            reason = "ip_blocked"

        user = conn.execute(
            "SELECT id, username, password_hash, role, locked_until FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    finally:
        conn.close()

    if user is not None:
        user_id = user["id"]
    else:
        user_id = None
    target = "user=" + username + " ip=" + ip

    if reason is not None:
        record_attempt(username, ip, "blocked")
        db.audit("login", user_id=user_id, decision="deny", status=429, reason=reason, target=target)
        return reason, None

    # SR-01 / SR-03: always run bcrypt, even for unknown users, so the
    # timing does not show whether the username exists.
    if user is not None:
        stored_hash = user["password_hash"].encode()
    else:
        stored_hash = dummy_hash()
    password_ok = check_password(password, stored_hash)

    if user is not None and user["locked_until"] and fromiso(user["locked_until"]) > now:
        record_attempt(username, ip, "blocked")
        db.audit("login", user_id=user_id, decision="deny", status=401,
                 reason="account locked", target=target)
        return "locked", None

    if user is None or not password_ok:
        record_attempt(username, ip, "failure")
        db.audit("login", user_id=user_id, decision="deny", status=401,
                 reason="bad credentials", target=target)
        apply_lockouts(username, ip, user)
        return "failure", None

    record_attempt(username, ip, "success")
    return "success", user


def apply_lockouts(username, ip, user):
    # SR-03 / SR-19: after a failure, start the IP block or the account
    # lock if a limit was just reached, and log it.
    now = db.utc_now()
    conn = db.get_connection()
    try:
        blocked = ip_blocked(conn, ip, username, now)
        hour_failures = count_rows(
            conn,
            "SELECT COUNT(*) FROM login_attempts WHERE username = ? "
            "AND outcome = 'failure' AND created_at > ?",
            (username, db.iso(now - ACCOUNT_LOCK_WINDOW)),
        )
        lock = False
        if user is not None and hour_failures >= ACCOUNT_LOCK_FAILURES:
            lock = True
            conn.execute(
                "UPDATE users SET locked_until = ? WHERE id = ?",
                (db.iso(now + ACCOUNT_LOCK_DURATION), user["id"]),
            )
            conn.commit()
    finally:
        conn.close()

    if user is not None:
        user_id = user["id"]
    else:
        user_id = None

    if blocked:
        db.audit("lockout", user_id=user_id, decision="block", status=429,
                 reason="ip blocked for 15 minutes", target="user=" + username + " ip=" + ip)
    if lock:
        db.audit("lockout", user_id=user_id, decision="lock", status=401,
                 reason="account locked for 15 minutes", target="user=" + username)


def render_login(error=None, status=200):
    token = secrets.token_hex(32)
    page = render_template("login.html", csrf_token=token, error=error)
    response = make_response(page, status)
    # SR-02: double-submit CSRF token for the login form, since there is
    # no session yet.
    response.set_cookie(LOGIN_CSRF_COOKIE, token, max_age=600, path="/", secure=True,
                        httponly=True, samesite="Strict")
    return response


@app.route("/login", methods=["GET", "POST"])
def login():
    # HEAD is answered like GET (Flask adds HEAD to GET routes).
    if request.method in ("GET", "HEAD"):
        return render_login()

    cookie_token = request.cookies.get(LOGIN_CSRF_COOKIE, "")
    form_token = request.form.get("csrf_token", "")
    if not cookie_token or not hmac.compare_digest(cookie_token, form_token):
        abort(403)

    username = request.form.get("username")
    if username is None:
        username = ""
    username = username.strip()[:64]

    password = request.form.get("password")
    if password is None:
        password = ""

    ip = request.remote_addr
    if not ip:
        ip = "unknown"

    outcome, user = attempt_login(username, password, ip)
    if outcome == "rate_limited" or outcome == "ip_blocked":
        return render_login(MSG_TOO_MANY, 429)
    if outcome != "success":
        return render_login(MSG_INVALID, 401)

    # SR-04: new session ID at every login; drop any old session.
    old_session = request.cookies.get(SESSION_COOKIE)
    if old_session:
        conn = db.get_connection()
        try:
            delete_sessions(conn, [old_session])
            conn.commit()
        finally:
            conn.close()

    session_id = create_session(user["id"], user["role"])
    db.audit("login", user_id=user["id"], session_hash=db.sha256_hex(session_id),
             decision="allow", status=200, target="user=" + username + " ip=" + ip)

    response = redirect(url_for("chat"))
    set_session_cookie(response, session_id)
    response.delete_cookie(LOGIN_CSRF_COOKIE, path="/", secure=True, httponly=True, samesite="Strict")
    return response


@app.route("/logout", methods=["POST"])
def logout():
    conn = db.get_connection()
    try:
        delete_sessions(conn, [g.user["session_id"]])
        conn.commit()
    finally:
        conn.close()

    db.audit("logout", user_id=g.user["user_id"], session_hash=g.user["session_hash"],
             decision="allow", status=200)
    response = redirect(url_for("login"))
    clear_session_cookie(response)
    return response


def load_history(session_hash):
    conn = db.get_connection()
    try:
        row = conn.execute(
            "SELECT history_json FROM chat_history WHERE session_hash = ?",
            (session_hash,),
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        return []
    return json.loads(row[0])


def save_history(session_hash, history):
    history = loop._trim_history(list(history))
    conn = db.get_connection()
    try:
        conn.execute(
            "INSERT INTO chat_history (session_hash, history_json, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(session_hash) DO UPDATE SET history_json = excluded.history_json, "
            "updated_at = excluded.updated_at",
            (session_hash, json.dumps(history), db.iso(db.utc_now())),
        )
        conn.commit()
    finally:
        conn.close()


def visible_messages(history):
    # Tool results are untrusted data for the model, so they are not
    # shown as chat messages.
    messages = []
    for message in history:
        role = message.get("role")
        content = message.get("content")
        if content is None:
            content = ""

        if role == "user":
            messages.append({"role": "user", "content": content})
        elif role == "assistant" and content.strip() != "":
            messages.append({"role": "assistant", "content": content})
    return messages


def get_pending_actions(user):
    conn = db.get_connection()
    try:
        rows = conn.execute(
            "SELECT action_id, kind, expires_at FROM pending_actions WHERE user_id = ? AND session_hash = ? "
            "AND used = 0 AND expires_at > ? ORDER BY created_at DESC",
            (user["user_id"], user["session_hash"], db.iso(db.utc_now())),
        ).fetchall()
    finally:
        conn.close()

    actions = []
    for row in rows:
        actions.append(dict(row))
    return actions


@app.route("/")
def index():
    return redirect(url_for("chat"))


@app.route("/chat", methods=["GET", "POST"])
def chat():
    user = g.user
    history = load_history(user["session_hash"])
    error = None
    status = 200

    if request.method == "POST":
        prompt = request.form.get("prompt", "")
        try:
            result = loop.run_turn(user["session_id"], prompt, history)
        except loop.PromptRejected as rejected:
            error = rejected.message
            status = rejected.status
        else:
            save_history(user["session_hash"], result.history)
            if result.status == 200:
                return redirect(url_for("chat"))
            history = result.history
            error = result.reply
            status = result.status

    page = render_template(
        "chat.html",
        messages=visible_messages(history),
        pending=get_pending_actions(user),
        error=error,
        max_prompt=loop.MAX_PROMPT_CHARS,
    )
    return page, status


@app.route("/confirm/<action_id>", methods=["GET", "POST"])
def confirm(action_id):
    user = g.user
    # SR-11: only advisors can approve emails and exports.
    if user["role"] != "advisor":
        abort(403)
    if len(action_id) > 64:
        abort(404)

    if request.method == "POST":
        # SR-11: only a human POST from this page reaches approve().
        payload_sha256 = request.form.get("payload_sha256", "")
        status, info = policy.approve(user["session_id"], action_id, payload_sha256)
        return render_template("confirm_result.html", status=status, info=info), status

    conn = db.get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM pending_actions WHERE action_id = ? AND user_id = ?",
            (action_id, user["user_id"]),
        ).fetchone()
    finally:
        conn.close()

    if row is None or row["session_hash"] != user["session_hash"]:
        abort(404)
    if row["used"]:
        abort(409)
    if db.utc_now() > fromiso(row["expires_at"]):
        abort(410)

    payload = json.loads(row["payload_json"])
    return render_template("confirm.html", action=dict(row), payload=payload)


@app.errorhandler(HTTPException)
def http_error(error):
    # SR-21: generic message and a reference ID, no internal details.
    ref = secrets.token_hex(4)
    if error.code in ERROR_MESSAGES:
        message = ERROR_MESSAGES[error.code]
    else:
        message = "The request could not be completed."

    page = render_template("error.html", code=error.code, ref=ref, message=message)
    response = make_response(page, error.code)
    if error.code == 401:
        clear_session_cookie(response)
    return response


@app.errorhandler(Exception)
def server_error(error):
    # SR-21: only the error type goes in the log.
    ref = secrets.token_hex(4)
    try:
        user = g.get("user")
        if not user:
            user = {}
        db.audit("error", user_id=user.get("user_id"), session_hash=user.get("session_hash"),
                 decision="error", status=500, reason=type(error).__name__, target="ref=" + ref)
    except Exception:
        pass
    page = render_template("error.html", code=500, ref=ref,
                           message="Something went wrong. Please try again.")
    return page, 500


def get_user_id(conn, username):
    row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        raise click.ClickException("no user named " + username)
    return row[0]


@app.cli.command("set-role")
@click.argument("username")
@click.argument("role", type=click.Choice(["advisor", "student_worker"]))
def set_role_command(username, role):
    """Change a user's role and end all their sessions."""
    conn = db.get_connection()
    try:
        user_id = get_user_id(conn, username)
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
        conn.commit()
    finally:
        conn.close()
    # SR-05: a role change ends the user's sessions.
    revoke_user_sessions(user_id, "role changed to " + role)
    click.echo(username + " is now " + role + "; their sessions were ended.")


@app.cli.command("assign")
@click.argument("username")
@click.argument("student_id")
def assign_command(username, student_id):
    """Assign a student to a user and end the user's sessions."""
    if not policy.STUDENT_ID_RE.fullmatch(student_id):
        raise click.ClickException("student IDs look like S1234567")

    conn = db.get_connection()
    try:
        user_id = get_user_id(conn, username)
        student = conn.execute("SELECT 1 FROM students WHERE student_id = ?", (student_id,)).fetchone()
        if student is None:
            raise click.ClickException("no student with ID " + student_id)
        conn.execute(
            "INSERT OR IGNORE INTO assignments (user_id, student_id) VALUES (?, ?)",
            (user_id, student_id),
        )
        conn.commit()
    finally:
        conn.close()
    # SR-05
    revoke_user_sessions(user_id, "assigned " + student_id)
    click.echo("Assigned " + student_id + " to " + username + "; their sessions were ended.")


@app.cli.command("unassign")
@click.argument("username")
@click.argument("student_id")
def unassign_command(username, student_id):
    """Remove a student from a user and end the user's sessions."""
    conn = db.get_connection()
    try:
        user_id = get_user_id(conn, username)
        conn.execute(
            "DELETE FROM assignments WHERE user_id = ? AND student_id = ?",
            (user_id, student_id),
        )
        conn.commit()
    finally:
        conn.close()
    # SR-05
    revoke_user_sessions(user_id, "unassigned " + student_id)
    click.echo("Removed " + student_id + " from " + username + "; their sessions were ended.")


@app.cli.command("verify-audit")
def verify_audit_command():
    """Check the audit log hash chain and report the first edited row."""
    ok, bad_id = db.verify_audit_chain()
    if ok:
        click.echo("Audit log chain is intact.")
    else:
        click.echo("Audit log chain is BROKEN at row " + str(bad_id)
                   + ": that row or the one before it was changed or deleted.")
        sys.exit(1)


class NoServerHeaderHandler(WSGIRequestHandler):
    # SR-16: do not tell clients the Werkzeug and Python versions.
    def send_header(self, keyword, value):
        if keyword.lower() == "server":
            return
        super().send_header(keyword, value)


def _redirect_app(https_host, https_port):
    # SR-26: the HTTP port only redirects to HTTPS.
    def redirect_to_https(environ, start_response):
        path = quote(environ.get("PATH_INFO", "/"), safe="/")
        query = environ.get("QUERY_STRING", "")
        location = "https://" + https_host + ":" + str(https_port) + path
        if query:
            location = location + "?" + quote(query, safe="=&")
        start_response("301 Moved Permanently", [("Location", location), ("Content-Length", "0")])
        return [b""]

    return redirect_to_https


def main():
    secret = os.environ.get("FLASK_SECRET_KEY", "")
    if len(secret) < 32 or secret.startswith("change-me"):
        sys.exit("error: set FLASK_SECRET_KEY in .env to a long random value. "
                 "Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\"")

    cert = os.environ.get("TLS_CERT_FILE", "")
    key = os.environ.get("TLS_KEY_FILE", "")
    if not os.path.isfile(cert) or not os.path.isfile(key):
        sys.exit("error: set TLS_CERT_FILE and TLS_KEY_FILE in .env (see README to create a self-signed cert)")

    host = os.environ.get("APP_HOST", "127.0.0.1")
    public_host = os.environ.get("APP_PUBLIC_HOST", "localhost")
    https_port = int(os.environ.get("HTTPS_PORT", "8443"))
    http_port = int(os.environ.get("HTTP_PORT", "8080"))

    # SR-26: HTTPS with TLS 1.2 or newer.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)

    redirect_server = make_server(host, http_port, _redirect_app(public_host, https_port),
                                  request_handler=NoServerHeaderHandler)
    redirect_thread = threading.Thread(target=redirect_server.serve_forever, daemon=True)
    redirect_thread.start()

    print("HTTP  http://" + public_host + ":" + str(http_port) + " redirects to HTTPS")
    print("HTTPS https://" + public_host + ":" + str(https_port))
    app.run(host=host, port=https_port, ssl_context=context, debug=False, threaded=True,
            request_handler=NoServerHeaderHandler)


if __name__ == "__main__":
    main()
