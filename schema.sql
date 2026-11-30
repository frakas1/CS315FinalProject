-- Advising Desk AI Agent schema
-- D1 Users (+ assignments), D2 students, D4 outbox, D5 audit_log,
-- D6 sessions, D7 pending_actions. All access is parameterized (SR-15).

-- D1 Users: bcrypt hashes (SR-01), role (SR-05), lockout state (SR-03)
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('advisor', 'student_worker')),
    locked_until    TEXT                            -- account lock (SR-03)
);

-- Every login attempt, for per-minute rate limits (SR-17), per-IP blocks and
-- account lockout (SR-03). outcome: success / failure / blocked. Blocked
-- attempts count toward rate limits but not toward the failure counts.
CREATE TABLE IF NOT EXISTS login_attempts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT NOT NULL,
    ip          TEXT NOT NULL,
    outcome     TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'blocked')),
    created_at  TEXT NOT NULL
);

-- D2 Student Records (fake data). student_id = S + 7 digits (SR-14)
CREATE TABLE IF NOT EXISTS students (
    student_id  TEXT PRIMARY KEY CHECK (student_id GLOB 'S[0-9][0-9][0-9][0-9][0-9][0-9][0-9]'),
    name        TEXT NOT NULL,
    major       TEXT NOT NULL,
    advisor_id  INTEGER NOT NULL REFERENCES users(id),
    advisor_name TEXT NOT NULL,                     -- display copy, so tools never read users (SR-25)
    gpa         REAL,                               -- advisor only (SR-24)
    notes       TEXT                                -- advisor only (SR-24)
);

-- Part of D1: which students each user may see (SR-06)
CREATE TABLE IF NOT EXISTS assignments (
    user_id     INTEGER NOT NULL REFERENCES users(id),
    student_id  TEXT NOT NULL REFERENCES students(student_id),
    PRIMARY KEY (user_id, student_id)
);

-- D6 Sessions: server-side, written only by login (SR-04, SR-05, SR-25)
CREATE TABLE IF NOT EXISTS sessions (
    session_id  TEXT PRIMARY KEY,                   -- random 256-bit
    user_id     INTEGER NOT NULL REFERENCES users(id),
    role        TEXT NOT NULL,                      -- copied from users at login
    csrf_token  TEXT NOT NULL,                      -- SR-02
    created_at  TEXT NOT NULL,                      -- 8 hour max
    last_seen   TEXT NOT NULL                       -- 30 minute idle
);

-- Chat history, kept on the server per session (never trusted from the
-- browser). Deleted at logout and when the session expires or is revoked.
CREATE TABLE IF NOT EXISTS chat_history (
    session_hash  TEXT PRIMARY KEY,                 -- SHA-256 of the session ID
    history_json  TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

-- D7 Pending Actions: emails/exports awaiting human approval (SR-11, SR-12)
CREATE TABLE IF NOT EXISTS pending_actions (
    action_id       TEXT PRIMARY KEY,
    kind            TEXT NOT NULL CHECK (kind IN ('email', 'export')),
    user_id         INTEGER NOT NULL REFERENCES users(id),
    session_hash    TEXT NOT NULL,                  -- SHA-256 of session ID
    payload_json    TEXT NOT NULL,                  -- exact payload shown to the user
    payload_sha256  TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,                  -- created + 5 minutes
    used            INTEGER NOT NULL DEFAULT 0
);

-- D4 Email Outbox: sandboxed, nothing is actually sent
CREATE TABLE IF NOT EXISTS outbox (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id   TEXT NOT NULL UNIQUE REFERENCES pending_actions(action_id),
    user_id     INTEGER NOT NULL REFERENCES users(id),
    recipients  TEXT NOT NULL,                      -- JSON list, max 3 (SR-09)
    subject     TEXT NOT NULL,
    body        TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- D5 Audit Log: append-only, hash-chained (SR-19); no secrets (SR-20)
CREATE TABLE IF NOT EXISTS audit_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at    TEXT NOT NULL,
    user_id       INTEGER,
    session_hash  TEXT,                             -- SHA-256, never the raw ID
    event         TEXT NOT NULL,                    -- login, logout, lockout, tool_call, confirm
    tool          TEXT,
    decision      TEXT,                             -- allow / deny / pending / approved
    status        INTEGER,                          -- HTTP-style code: 200, 403, 404, 409, 429 ...
    reason        TEXT,                             -- why it was denied
    target        TEXT,                             -- file path, action ID or recipients; never record contents
    record_ids    TEXT,                             -- JSON list of student IDs only (SR-20)
    prev_hash     TEXT NOT NULL,
    row_hash      TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
