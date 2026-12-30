#!/usr/bin/env python3
"""Authentication, RBAC, SSH-key onboarding and email OTP for OpsDeck.

Uses only the Python standard library (sqlite3, hashlib, smtplib, ...).
Data lives under inventory/auth.sqlite3 (and optional inventory/auth_settings.yaml).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import sqlite3
import threading
import time
from email.message import EmailMessage
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "inventory" / "auth.sqlite3"
SETTINGS_PATH = ROOT / "inventory" / "auth_settings.yaml"

SESSION_COOKIE = "opsdeck_session"
SESSION_TTL = 7 * 24 * 3600
OTP_TTL = 10 * 60
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_COOLDOWN = 20
MIN_PASSWORD_LEN = 8

EMAIL_RE = re.compile(r"^[^@\s<>]{1,120}@[^@\s<>]+\.[^@\s<>]{2,}$")
PUBKEY_RE = re.compile(
    r"^(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521)|"
    r"sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)"
    r"\s+[A-Za-z0-9+/]+={0,3}(?:\s+[^\r\n]*)?$"
)

PERMISSIONS = [
    {"key": "servers.view", "label": "View assigned servers", "group": "Servers"},
    {"key": "status.view", "label": "View server status and metrics", "group": "Servers"},
    {"key": "domains.view", "label": "View nginx domains and ports", "group": "Servers"},
    {"key": "workloads.view", "label": "View services and containers", "group": "Servers"},
    {"key": "insights.view", "label": "View top memory/disk consumers", "group": "Servers"},
    {"key": "alerts.view", "label": "View alerts and health watchlist", "group": "Monitoring"},
    {"key": "logs.view", "label": "View live service/container logs", "group": "Monitoring"},
    {"key": "alerts.manage", "label": "Edit thresholds and health watchlist", "group": "Monitoring"},
    {"key": "command.run", "label": "Run remote commands and kill processes", "group": "Operations"},
    {"key": "upload.files", "label": "Upload files to servers", "group": "Operations"},
    {"key": "download.files", "label": "Download files from servers", "group": "Operations"},
    {"key": "workloads.manage", "label": "Start/stop/restart services and containers", "group": "Operations"},
    {"key": "ssh.authorize", "label": "Install public keys on servers", "group": "Operations"},
    {"key": "credentials.manage", "label": "Manage session SSH passwords", "group": "Operations"},
    {"key": "servers.manage", "label": "Add and edit servers in inventory (does not grant server access)", "group": "Administration"},
    {"key": "users.manage", "label": "Create and manage users and server access", "group": "Administration"},
    {"key": "roles.manage", "label": "Create and manage roles and permissions", "group": "Administration"},
    {"key": "settings.manage", "label": "Configure email/SMTP settings", "group": "Administration"},
    {"key": "audit.view", "label": "View audit log", "group": "Administration"},
]
ALL_PERMISSIONS = [p["key"] for p in PERMISSIONS]
PERMISSION_KEYS = set(ALL_PERMISSIONS)

VIEW_PERMS = [
    "servers.view", "status.view", "domains.view", "workloads.view",
    "insights.view", "alerts.view", "logs.view",
]
OPERATOR_PERMS = VIEW_PERMS + [
    "alerts.manage", "command.run", "upload.files", "download.files",
    "workloads.manage", "ssh.authorize", "credentials.manage",
]

DEFAULT_SMTP = {
    "enabled": True,
    "host": "",
    "port": 587,
    "username": "",
    "password": "",
    "security": "starttls",
    "from": "",
    "public_url": "",
}
SMTP_ENV = {
    "host": "OPSDECK_SMTP_HOST",
    "port": "OPSDECK_SMTP_PORT",
    "username": "OPSDECK_SMTP_USER",
    "password": "OPSDECK_SMTP_PASSWORD",
    "security": "OPSDECK_SMTP_SECURITY",
    "from": "OPSDECK_SMTP_FROM",
    "public_url": "OPSDECK_PUBLIC_URL",
}


class AuthError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


_db_lock = threading.Lock()
_initialized = False
_login_lock = threading.Lock()
_login_failures: dict[str, list[float]] = {}


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS roles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '',
  permissions TEXT NOT NULL DEFAULT '[]',
  is_system INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL,
  password_hash TEXT,
  ssh_keys TEXT NOT NULL DEFAULT '[]',
  ssh_key_labels TEXT NOT NULL DEFAULT '[]',
  role_id INTEGER REFERENCES roles(id) ON DELETE SET NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  email_verified INTEGER NOT NULL DEFAULT 0,
  must_change_password INTEGER NOT NULL DEFAULT 0,
  desktop_notifications INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_login_at INTEGER
);
CREATE TABLE IF NOT EXISTS user_servers (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  server_id TEXT NOT NULL,
  granted_by INTEGER,
  granted_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, server_id)
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  ip TEXT,
  user_agent TEXT
);
CREATE TABLE IF NOT EXISTS otps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  actor_user_id INTEGER,
  actor_email TEXT,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT ''
);
"""


def ensure_db() -> None:
    global _initialized
    with _db_lock:
        if _initialized and DB_PATH.exists():
            return
        conn = _connect()
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
            if "desktop_notifications" not in cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN desktop_notifications INTEGER NOT NULL DEFAULT 0"
                )
            if "ssh_key_labels" not in cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN ssh_key_labels TEXT NOT NULL DEFAULT '[]'"
                )
            now = int(time.time())
            roles = conn.execute("SELECT COUNT(*) AS c FROM roles").fetchone()["c"]
            if roles == 0:
                conn.executemany(
                    "INSERT INTO roles (name, description, permissions, is_system, created_at) VALUES (?, ?, ?, ?, ?)",
                    [
                        ("Administrator", "Full access to every server and administration feature.",
                         json.dumps(["*"]), 1, now),
                        ("Operator", "Day-to-day server monitoring and operations without user administration.",
                         json.dumps(OPERATOR_PERMS), 0, now),
                        ("Viewer", "Read-only monitoring access to assigned servers.",
                         json.dumps(VIEW_PERMS), 0, now),
                    ],
                )
            conn.commit()
        finally:
            conn.close()
        try:
            os.chmod(DB_PATH, 0o600)
        except OSError:
            pass
        _initialized = True


# ---------------------------------------------------------------- helpers

def _now() -> int:
    return int(time.time())


def _clean_text(value, label: str, max_len: int, required: bool = True) -> str:
    text = str(value or "").strip()
    if required and not text:
        raise AuthError(f"{label} is required", 400)
    if len(text) > max_len:
        raise AuthError(f"{label} is too long (max {max_len} characters)", 400)
    if "\n" in text or "\r" in text:
        raise AuthError(f"{label} must be a single line", 400)
    return text


def normalize_email(value) -> str:
    email = _clean_text(value, "Email", 254).lower()
    if not EMAIL_RE.match(email):
        raise AuthError("Enter a valid email address", 400)
    return email


def validate_password(value, label: str = "Password") -> str:
    password = str(value or "")
    if len(password) < MIN_PASSWORD_LEN:
        raise AuthError(f"{label} must be at least {MIN_PASSWORD_LEN} characters", 400)
    if len(password) > 512:
        raise AuthError(f"{label} is too long", 400)
    if not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        raise AuthError(f"{label} must contain letters and numbers", 400)
    return password


def normalize_public_keys(raw, required: bool = False) -> list[str]:
    if raw is None:
        lines: list[str] = []
    elif isinstance(raw, str):
        lines = raw.splitlines()
    elif isinstance(raw, list):
        lines = []
        for item in raw:
            if not isinstance(item, str):
                raise AuthError("SSH public keys must be text", 400)
            lines.extend(item.splitlines())
    else:
        raise AuthError("SSH public keys must be text", 400)
    keys: list[str] = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        if len(line) > 16384:
            raise AuthError("SSH public key line is too long", 400)
        if not PUBKEY_RE.match(line):
            raise AuthError("Invalid OpenSSH public key line (expected: ssh-ed25519 AAAA… comment)", 400)
        if line not in keys:
            keys.append(line)
    if len(keys) > 12:
        raise AuthError("At most 12 SSH public keys can be stored per user", 400)
    if required and not keys:
        raise AuthError("At least one SSH public key is required", 400)
    return keys


def public_key_core(line: str) -> str:
    parts = line.strip().split()
    return " ".join(parts[:2]) if len(parts) >= 2 else line.strip()


def _key_fingerprint(key: str) -> str:
    parts = key.strip().split()
    if len(parts) < 2:
        return ""
    try:
        raw = base64.b64decode(parts[1], validate=True)
        digest = hashlib.sha256(raw).digest()
        return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")
    except Exception:
        return ""


def _key_entry_metadata(key: str, index: int, label: str) -> dict:
    parts = key.strip().split(None, 2)
    key_type = parts[0] if len(parts) > 0 else ""
    comment = parts[2] if len(parts) > 2 else ""
    return {
        "index": index,
        "label": label,
        "key": key,
        "type": key_type,
        "comment": comment[:160],
        "fingerprint": _key_fingerprint(key),
    }


def _load_keys_and_labels(row: sqlite3.Row) -> tuple[list[str], list[str]]:
    try:
        raw_keys = json.loads(row["ssh_keys"] or "[]")
    except Exception:
        raw_keys = []
    if not isinstance(raw_keys, list):
        raw_keys = []
    keys = [k.strip() for k in raw_keys if isinstance(k, str) and k.strip()]
    try:
        row_keys = row.keys()
        raw_labels = json.loads(row["ssh_key_labels"] or "[]") if "ssh_key_labels" in row_keys else []
    except Exception:
        raw_labels = []
    if not isinstance(raw_labels, list):
        raw_labels = []
    labels: list[str] = []
    for idx in range(len(keys)):
        value = raw_labels[idx] if idx < len(raw_labels) else ""
        label = str(value or "").replace("\r", " ").replace("\n", " ").strip()[:80]
        labels.append(label)
    return keys, labels


def _clean_key_label(value) -> str:
    return _clean_text(value, "Key label", 80, required=False)


def parse_ssh_keys_payload(
    data: dict,
    existing_keys: list[str] | None = None,
    existing_labels: list[str] | None = None,
    required: bool = False,
) -> tuple[list[str], list[str]] | None:
    """Parse both legacy key text and structured labelled key entries.

    Returns (keys, labels) or None when the payload does not touch keys.
    """
    existing_keys = list(existing_keys or [])
    existing_labels = list(existing_labels or [])
    has_entries = "ssh_key_entries" in data
    has_legacy = ("ssh_keys" in data) or ("ssh_public_key" in data)
    has_labels = "ssh_key_labels" in data
    if not has_entries and not has_legacy and not has_labels:
        return None

    keys: list[str] = []
    labels: list[str] = []

    if has_entries:
        entries = data.get("ssh_key_entries")
        if entries is None:
            entries = []
        if not isinstance(entries, list):
            raise AuthError("SSH key entries must be a list", 400)
        if len(entries) > 24:
            raise AuthError("Too many SSH key entries", 400)
        for item in entries:
            if isinstance(item, str):
                raw_key = item
                label = ""
            elif isinstance(item, dict):
                raw_key = item.get("key")
                if raw_key is None:
                    raw_key = item.get("public_key")
                label = _clean_key_label(item.get("label"))
            else:
                raise AuthError("SSH key entries must be objects with key and label", 400)
            parsed_keys = normalize_public_keys(raw_key, required=False)
            if not parsed_keys:
                continue
            if len(parsed_keys) > 1:
                raise AuthError("Enter one public key per device entry", 400)
            key = parsed_keys[0]
            if key in keys:
                continue
            keys.append(key)
            labels.append(label if label else "")
    else:
        raw_keys = None
        if has_legacy:
            raw_keys = data.get("ssh_keys") if "ssh_keys" in data else data.get("ssh_public_key")
        elif has_labels:
            raw_keys = existing_keys
        keys = normalize_public_keys(raw_keys, required=False)
        if has_labels:
            raw_labels = data.get("ssh_key_labels")
            if raw_labels is None:
                raw_labels = []
            if not isinstance(raw_labels, list):
                raise AuthError("SSH key labels must be a list", 400)
            for idx in range(len(keys)):
                value = raw_labels[idx] if idx < len(raw_labels) else ""
                labels.append(_clean_key_label(value))
        else:
            old_by_key = {
                k: (existing_labels[i] if i < len(existing_labels) else "")
                for i, k in enumerate(existing_keys)
            }
            old_by_core = {
                public_key_core(k): (existing_labels[i] if i < len(existing_labels) else "")
                for i, k in enumerate(existing_keys)
            }
            for key in keys:
                labels.append(old_by_key.get(key) or old_by_core.get(public_key_core(key)) or "")

    if len(keys) > 12:
        raise AuthError("At most 12 SSH public keys can be stored per user", 400)
    if required and not keys:
        raise AuthError("At least one SSH public key is required", 400)
    return keys, labels


# ---------------------------------------------------------------- passwords

def hash_password(password: str) -> str:
    iterations = 260_000
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return (
        f"pbkdf2_sha256${iterations}$"
        f"{base64.b64encode(salt).decode('ascii')}$"
        f"{base64.b64encode(digest).decode('ascii')}"
    )


def verify_password(password: str, stored: str | None) -> bool:
    if not stored:
        return False
    try:
        algo, iterations_s, salt_b64, digest_b64 = stored.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iterations_s)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _login_key(email: str, ip: str | None = None) -> str:
    return f"{email.lower()}|{ip or ''}"


def _login_recent_failures(key: str) -> int:
    cutoff = time.time() - 600
    with _login_lock:
        items = [t for t in _login_failures.get(key, []) if t >= cutoff]
        _login_failures[key] = items
        return len(items)


def _record_login_failure(key: str) -> None:
    with _login_lock:
        _login_failures.setdefault(key, []).append(time.time())


def _clear_login_failures(key: str) -> None:
    with _login_lock:
        _login_failures.pop(key, None)


# ---------------------------------------------------------------- SMTP / email

def _load_settings_file() -> dict:
    raw = {}
    if SETTINGS_PATH.exists():
        try:
            loaded = yaml.safe_load(SETTINGS_PATH.read_text()) or {}
            if isinstance(loaded, dict):
                raw = loaded
        except Exception:
            raw = {}
    smtp = dict(DEFAULT_SMTP)
    if isinstance(raw.get("smtp"), dict):
        smtp.update({k: raw["smtp"].get(k, smtp[k]) for k in smtp})
    return {"smtp": smtp}


def load_smtp_settings() -> dict:
    settings = _load_settings_file()["smtp"]
    env = os.environ
    for field, var in SMTP_ENV.items():
        if var in env and env[var] != "":
            value = env[var]
            if field == "port":
                try:
                    value = int(value)
                except ValueError:
                    continue
            settings[field] = value
    try:
        settings["port"] = int(settings.get("port") or 587)
    except (TypeError, ValueError):
        settings["port"] = 587
    if settings.get("security") not in ("starttls", "ssl", "none"):
        settings["security"] = "starttls"
    return settings


def smtp_configured(settings: dict | None = None) -> bool:
    s = settings if settings is not None else load_smtp_settings()
    return bool(s.get("enabled", True) and str(s.get("host") or "").strip() and str(s.get("from") or "").strip())


def public_smtp_settings() -> dict:
    s = load_smtp_settings()
    env_overrides = [SMTP_ENV[k] for k in SMTP_ENV if os.environ.get(SMTP_ENV[k]) not in (None, "")]
    return {
        "enabled": bool(s.get("enabled", True)),
        "host": s.get("host") or "",
        "port": s.get("port") or 587,
        "username": s.get("username") or "",
        "password": "",
        "has_password": bool(s.get("password")),
        "security": s.get("security") or "starttls",
        "from": s.get("from") or "",
        "public_url": s.get("public_url") or "",
        "configured": smtp_configured(s),
        "env_overrides": env_overrides,
        "dev_otp": dev_otp_enabled(),
    }


def save_smtp_settings(data: dict) -> dict:
    current = _load_settings_file()["smtp"]
    host = _clean_text(data.get("host"), "SMTP host", 255, required=False)
    username = _clean_text(data.get("username"), "SMTP username", 255, required=False)
    sender = _clean_text(data.get("from"), "From address", 254, required=False)
    public_url = _clean_text(data.get("public_url"), "Public URL", 500, required=False)
    if sender and not EMAIL_RE.match(sender):
        # allow "OpsDeck <ops@example.com>" style but validate the address part
        m = re.search(r"<([^<>]+)>$", sender)
        if not m or not EMAIL_RE.match(m.group(1).strip()):
            raise AuthError("From address must be a valid email address", 400)
    try:
        port = int(data.get("port") or 587)
    except (TypeError, ValueError):
        raise AuthError("SMTP port must be a number", 400)
    if not (1 <= port <= 65535):
        raise AuthError("SMTP port must be between 1 and 65535", 400)
    security = str(data.get("security") or "starttls").lower()
    if security not in ("starttls", "ssl", "none"):
        raise AuthError("Invalid SMTP security mode", 400)
    password = current.get("password") or ""
    if data.get("clear_password"):
        password = ""
    elif isinstance(data.get("password"), str) and data.get("password"):
        password = data.get("password")
        if len(password) > 512:
            raise AuthError("SMTP password is too long", 400)
    enabled = bool(data.get("enabled", True))
    new = {
        "enabled": enabled,
        "host": host,
        "port": port,
        "username": username,
        "password": password,
        "security": security,
        "from": sender,
        "public_url": public_url,
    }
    SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = SETTINGS_PATH.with_suffix(".yaml.tmp")
    tmp.write_text(yaml.safe_dump({"smtp": new}, sort_keys=False))
    os.chmod(tmp, 0o600)
    os.replace(tmp, SETTINGS_PATH)
    try:
        os.chmod(SETTINGS_PATH, 0o600)
    except OSError:
        pass
    return public_smtp_settings()


def send_email(to_email: str, subject: str, body: str, settings: dict | None = None) -> dict:
    s = settings if settings is not None else load_smtp_settings()
    if not smtp_configured(s):
        return {"sent": False, "configured": False, "error": "SMTP is not configured"}
    msg = EmailMessage()
    msg["From"] = s.get("from")
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.set_content(body)
    server = None
    try:
        host = s.get("host")
        port = int(s.get("port") or 587)
        security = s.get("security") or "starttls"
        if security == "ssl":
            server = smtplib.SMTP_SSL(host, port, timeout=20)
        else:
            server = smtplib.SMTP(host, port, timeout=20)
            if security == "starttls":
                server.ehlo()
                server.starttls()
                server.ehlo()
        if s.get("username"):
            server.login(s.get("username"), s.get("password") or "")
        server.send_message(msg)
        server.quit()
        return {"sent": True, "configured": True}
    except Exception as exc:
        try:
            if server is not None:
                server.close()
        except Exception:
            pass
        return {"sent": False, "configured": True, "error": f"{type(exc).__name__}: {exc}"[:400]}


def dev_otp_enabled() -> bool:
    return os.environ.get("OPSDECK_DEV_OTP", "").strip().lower() in ("1", "true", "yes", "on")


# ---------------------------------------------------------------- OTP

def _otp_hash(purpose: str, email: str, code: str) -> str:
    return hashlib.sha256(f"{purpose}:{email.lower()}:{code}".encode("utf-8")).hexdigest()


def _otp_message(purpose: str, code: str, settings: dict | None = None) -> tuple[str, str]:
    s = settings if settings is not None else load_smtp_settings()
    url = str(s.get("public_url") or "").strip()
    if purpose == "signup":
        subject = "Verify your OpsDeck account"
        action = "verify your email address and finish creating your account"
    else:
        subject = "Your OpsDeck sign-in code"
        action = "finish signing in to OpsDeck"
    body = (
        f"Your OpsDeck verification code is: {code}\n\n"
        f"Enter this code to {action}. It expires in {OTP_TTL // 60} minutes.\n"
        "If you did not request this code, you can ignore this email.\n"
    )
    if url:
        body += f"\nOpsDeck: {url}\n"
    return subject, body


def _issue_otp(conn: sqlite3.Connection, user_row: sqlite3.Row, purpose: str,
               cooldown: bool = False) -> dict:
    now = _now()
    if cooldown:
        latest = conn.execute(
            "SELECT created_at FROM otps WHERE user_id=? AND purpose=? ORDER BY id DESC LIMIT 1",
            (user_row["id"], purpose),
        ).fetchone()
        if latest and now - int(latest["created_at"]) < OTP_RESEND_COOLDOWN:
            wait = OTP_RESEND_COOLDOWN - (now - int(latest["created_at"]))
            raise AuthError(f"Please wait {wait}s before requesting another code", 429)
    code = f"{secrets.randbelow(1_000_000):06d}"
    conn.execute("UPDATE otps SET used=1 WHERE user_id=? AND purpose=? AND used=0", (user_row["id"], purpose))
    conn.execute(
        "INSERT INTO otps (user_id, purpose, code_hash, expires_at, used, attempts, created_at) "
        "VALUES (?, ?, ?, ?, 0, 0, ?)",
        (user_row["id"], purpose, _otp_hash(purpose, user_row["email"], code), now + OTP_TTL, now),
    )
    conn.commit()
    if dev_otp_enabled():
        return {"sent": False, "configured": smtp_configured(), "dev_mode": True, "dev_code": code}
    settings = load_smtp_settings()
    subject, body = _otp_message(purpose, code, settings)
    result = send_email(user_row["email"], subject, body, settings)
    if not result.get("sent"):
        raise AuthError(
            f"Could not send OTP email: {result.get('error') or 'email delivery failed'}",
            502,
        )
    return {"sent": True, "configured": True}


def _verify_otp(conn: sqlite3.Connection, user_id: int, email: str, purpose: str, code: str) -> None:
    code = str(code or "").strip()
    if not re.fullmatch(r"\d{6}", code):
        raise AuthError("Enter the 6-digit verification code", 400)
    now = _now()
    row = conn.execute(
        "SELECT * FROM otps WHERE user_id=? AND purpose=? AND used=0 ORDER BY id DESC LIMIT 1",
        (user_id, purpose),
    ).fetchone()
    if not row:
        raise AuthError("No active verification code — request a new one", 400)
    if int(row["expires_at"]) < now:
        conn.execute("UPDATE otps SET used=1 WHERE id=?", (row["id"],))
        conn.commit()
        raise AuthError("Verification code expired — request a new one", 400)
    if int(row["attempts"]) >= OTP_MAX_ATTEMPTS:
        conn.execute("UPDATE otps SET used=1 WHERE id=?", (row["id"],))
        conn.commit()
        raise AuthError("Too many incorrect attempts — request a new code", 400)
    supplied = _otp_hash(purpose, email, code)
    if not hmac.compare_digest(supplied, row["code_hash"]):
        conn.execute("UPDATE otps SET attempts=attempts+1 WHERE id=?", (row["id"],))
        conn.commit()
        raise AuthError("Incorrect verification code", 400)
    conn.execute("UPDATE otps SET used=1 WHERE id=?", (row["id"],))
    conn.commit()


# ---------------------------------------------------------------- roles/users

def _effective_permissions(role_row: sqlite3.Row | None) -> list[str]:
    if not role_row:
        return []
    try:
        raw = json.loads(role_row["permissions"] or "[]")
    except Exception:
        raw = []
    if isinstance(raw, list) and "*" in raw:
        return ["*"]
    return [p for p in ALL_PERMISSIONS if isinstance(raw, list) and p in raw]


def has_perm(user: dict | None, perm: str) -> bool:
    if not user:
        return False
    perms = user.get("permissions") or []
    return "*" in perms or perm in perms


def can_access_server(user: dict | None, server_id: str) -> bool:
    if not user:
        return False
    if user.get("all_servers"):
        return True
    return str(server_id) in set(user.get("allowed_servers") or [])


def _serialize_role(row: sqlite3.Row) -> dict:
    try:
        raw_perms = json.loads(row["permissions"] or "[]")
    except Exception:
        raw_perms = []
    if not isinstance(raw_perms, list):
        raw_perms = []
    return {
        "id": row["id"],
        "name": row["name"],
        "description": row["description"] or "",
        "permissions": raw_perms,
        "effective_permissions": _effective_permissions(row),
        "is_system": bool(row["is_system"]),
    }


def _serialize_user(conn: sqlite3.Connection, row: sqlite3.Row, include_keys: bool = False) -> dict:
    role_row = None
    if row["role_id"]:
        role_row = conn.execute("SELECT * FROM roles WHERE id=?", (row["role_id"],)).fetchone()
    perms = _effective_permissions(role_row)
    # Only the wildcard Administrator role grants access to every server.
    # `servers.manage` only allows adding/editing inventory entries; it must
    # never expand which servers a user may view or operate on.
    all_servers = "*" in perms
    allowed = [
        r["server_id"]
        for r in conn.execute(
            "SELECT server_id FROM user_servers WHERE user_id=? ORDER BY server_id COLLATE NOCASE",
            (row["id"],),
        ).fetchall()
    ]
    keys, key_labels = _load_keys_and_labels(row)
    user = {
        "id": row["id"],
        "email": row["email"],
        "name": row["name"],
        "status": row["status"],
        "email_verified": bool(row["email_verified"]),
        "must_change_password": bool(row["must_change_password"]),
        "has_password": bool(row["password_hash"]),
        "role": (
            {"id": role_row["id"], "name": role_row["name"]}
            if role_row is not None
            else None
        ),
        "permissions": perms,
        "all_servers": all_servers,
        "allowed_servers": allowed,
        "ssh_key_count": len(keys),
        "has_ssh_keys": bool(keys),
        "desktop_notifications": bool(row["desktop_notifications"]),
        "created_at": row["created_at"],
        "last_login_at": row["last_login_at"],
    }
    # Public keys are private to their owner. Admin listings expose only the
    # count; raw key material is returned exclusively to the signed-in owner.
    if include_keys:
        user["ssh_keys"] = keys
        user["ssh_key_labels"] = key_labels
        user["ssh_key_entries"] = [
            _key_entry_metadata(key, idx, key_labels[idx] if idx < len(key_labels) else "")
            for idx, key in enumerate(keys)
        ]
    return user


def _get_user_row(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()


def _get_user_row_by_email(conn: sqlite3.Connection, email: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM users WHERE email=?", (email.lower(),)).fetchone()


# ---------------------------------------------------------------- initialization / setup

def users_count() -> int:
    ensure_db()
    conn = _connect()
    try:
        return int(conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"])
    finally:
        conn.close()


def setup_required() -> bool:
    return users_count() == 0


def setup_admin(data: dict) -> dict:
    ensure_db()
    name = _clean_text(data.get("name"), "Name", 120)
    email = normalize_email(data.get("email"))
    password = validate_password(data.get("password"))
    keys = normalize_public_keys(data.get("ssh_public_key") or data.get("ssh_keys"), required=False)
    conn = _connect()
    try:
        with conn:
            if conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"] > 0:
                raise AuthError("OpsDeck is already set up", 409)
            role = conn.execute("SELECT * FROM roles WHERE name='Administrator' COLLATE NOCASE").fetchone()
            if not role:
                cur = conn.execute(
                    "INSERT INTO roles (name, description, permissions, is_system, created_at) VALUES (?, ?, ?, ?, ?)",
                    ("Administrator", "Full access to every server and administration feature.",
                     json.dumps(["*"]), 1, _now()),
                )
                role = conn.execute("SELECT * FROM roles WHERE id=?", (cur.lastrowid,)).fetchone()
            cur = conn.execute(
                "INSERT INTO users (email, name, password_hash, ssh_keys, role_id, status, email_verified, must_change_password, created_at) "
                "VALUES (?, ?, ?, ?, ?, 'active', 1, 0, ?)",
                (email, name, hash_password(password), json.dumps(keys), role["id"], _now()),
            )
            uid = cur.lastrowid
        log_event({"id": uid, "email": email}, "setup.admin", email, "Initial administrator created")
        return {"user_id": uid, "email": email, "role_id": role["id"]}
    finally:
        conn.close()


# ---------------------------------------------------------------- sessions

def create_session(user_id: int, ip: str | None = None, user_agent: str | None = None) -> str:
    ensure_db()
    token = secrets.token_urlsafe(32)
    now = _now()
    conn = _connect()
    try:
        with conn:
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, ip, user_agent) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (_hash_token(token), user_id, now, now + SESSION_TTL, (ip or "")[:80], (user_agent or "")[:300]),
            )
    finally:
        conn.close()
    return token


def get_user_by_session(token: str | None) -> dict | None:
    if not token:
        return None
    ensure_db()
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id "
            "WHERE s.token_hash=? AND s.expires_at > ?",
            (_hash_token(token), _now()),
        ).fetchone()
        if not row or row["status"] != "active":
            return None
        user = _serialize_user(conn, row, include_keys=True)
        user["_token_hash"] = _hash_token(token)
        return user
    finally:
        conn.close()


def get_session_user(token: str | None) -> dict | None:
    return get_user_by_session(token)


def logout(token: str | None) -> None:
    if not token:
        return
    ensure_db()
    conn = _connect()
    try:
        with conn:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (_hash_token(token),))
    finally:
        conn.close()


def revoke_sessions(user_id: int, keep_token: str | None = None) -> None:
    ensure_db()
    conn = _connect()
    try:
        with conn:
            if keep_token:
                conn.execute("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (user_id, _hash_token(keep_token)))
            else:
                conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    finally:
        conn.close()


# ---------------------------------------------------------------- registration / login

def register_user(data: dict) -> dict:
    ensure_db()
    if users_count() == 0:
        raise AuthError("Complete the initial administrator setup first", 409)
    name = _clean_text(data.get("name"), "Name", 120)
    email = normalize_email(data.get("email"))
    password = validate_password(data.get("password"))
    keys = normalize_public_keys(data.get("ssh_public_key") or data.get("ssh_keys"), required=True)
    conn = _connect()
    try:
        existing = _get_user_row_by_email(conn, email)
        if existing:
            raise AuthError("An account with this email already exists", 409)
        status = "pending"
        with conn:
            cur = conn.execute(
                "INSERT INTO users (email, name, password_hash, ssh_keys, role_id, status, email_verified, must_change_password, created_at) "
                "VALUES (?, ?, ?, ?, NULL, ?, 0, 1, ?)",
                (email, name, hash_password(password), json.dumps(keys), status, _now()),
            )
            uid = cur.lastrowid
        row = _get_user_row(conn, uid)
        delivery = _issue_otp(conn, row, "signup", cooldown=False)
        log_event({"id": uid, "email": email}, "user.register", email, "Self-registration awaiting verification")
        return {"email": email, "status": status, "otp_required": True, **delivery}
    finally:
        conn.close()


def verify_signup(data: dict) -> dict:
    ensure_db()
    email = normalize_email(data.get("email"))
    conn = _connect()
    try:
        row = _get_user_row_by_email(conn, email)
        if not row:
            raise AuthError("Account not found", 404)
        _verify_otp(conn, row["id"], row["email"], "signup", str(data.get("code") or ""))
        with conn:
            if row["status"] == "pending":
                conn.execute(
                    "UPDATE users SET email_verified=1, status='pending_approval' WHERE id=?",
                    (row["id"],),
                )
            else:
                conn.execute("UPDATE users SET email_verified=1 WHERE id=?", (row["id"],))
        log_event({"id": row["id"], "email": email}, "user.verify_email", email, "")
        return {"email": email, "status": "pending_approval"}
    finally:
        conn.close()


def login_start(data: dict, ip: str | None = None) -> dict:
    ensure_db()
    email = normalize_email(data.get("email"))
    password = str(data.get("password") or "")
    key = _login_key(email, ip)
    if _login_recent_failures(key) >= 8:
        raise AuthError("Too many failed sign-in attempts. Try again in a few minutes.", 429)
    conn = _connect()
    try:
        row = _get_user_row_by_email(conn, email)
        if not row or not verify_password(password, row["password_hash"]):
            _record_login_failure(key)
            raise AuthError("Invalid email or password", 401)
        if row["status"] == "disabled":
            raise AuthError("This account has been disabled", 403)
        if row["status"] == "pending":
            raise AuthError("Verify your email address before signing in", 403)
        if row["status"] == "pending_approval":
            raise AuthError("Your account is awaiting administrator approval", 403)
        if row["status"] != "active":
            raise AuthError("This account is not active", 403)
        if not row["email_verified"]:
            raise AuthError("Verify your email address before signing in", 403)
        _clear_login_failures(key)
        delivery = _issue_otp(conn, row, "login", cooldown=False)
        return {"otp_required": True, "email": row["email"], **delivery}
    finally:
        conn.close()


def login_verify(data: dict, ip: str | None = None, user_agent: str | None = None) -> dict:
    ensure_db()
    email = normalize_email(data.get("email"))
    code = str(data.get("code") or "")
    conn = _connect()
    try:
        row = _get_user_row_by_email(conn, email)
        if not row:
            raise AuthError("Invalid verification code", 401)
        if row["status"] != "active":
            raise AuthError("This account is not active", 403)
        _verify_otp(conn, row["id"], row["email"], "login", code)
        with conn:
            conn.execute("UPDATE users SET last_login_at=? WHERE id=?", (_now(), row["id"]))
        token = create_session(row["id"], ip, user_agent)
        fresh = _get_user_row(conn, row["id"])
        user = _serialize_user(conn, fresh, include_keys=True)
        log_event({"id": row["id"], "email": email}, "user.login", email, "")
        return {"user": user, "token": token}
    finally:
        conn.close()


def resend_otp(data: dict) -> dict:
    ensure_db()
    email = normalize_email(data.get("email"))
    purpose = str(data.get("purpose") or "login").strip().lower()
    if purpose not in ("signup", "login"):
        raise AuthError("Invalid OTP purpose", 400)
    conn = _connect()
    try:
        row = _get_user_row_by_email(conn, email)
        if not row:
            # do not reveal account existence, but still return generic success? We'll return generic.
            return {"sent": True, "configured": smtp_configured(), "email": email}
        if purpose == "signup":
            if row["status"] != "pending":
                raise AuthError("This email is already verified", 400)
        else:
            if row["status"] != "active":
                raise AuthError("This account is not active", 403)
            pending = conn.execute(
                "SELECT id FROM otps WHERE user_id=? AND purpose='login' AND used=0 AND expires_at>? ORDER BY id DESC LIMIT 1",
                (row["id"], _now()),
            ).fetchone()
            if not pending:
                raise AuthError("Start signing in with your email and password first", 400)
        delivery = _issue_otp(conn, row, purpose, cooldown=True)
        log_event({"id": row["id"], "email": email}, f"otp.resend.{purpose}", email, "")
        return {"email": email, **delivery}
    finally:
        conn.close()


def change_password(user_id: int, data: dict, current_token: str | None = None) -> dict:
    ensure_db()
    current = str(data.get("current_password") or "")
    new = validate_password(data.get("new_password"), "New password")
    conn = _connect()
    try:
        row = _get_user_row(conn, user_id)
        if not row:
            raise AuthError("Account not found", 404)
        if not verify_password(current, row["password_hash"]):
            raise AuthError("Current password is incorrect", 400)
        if verify_password(new, row["password_hash"]):
            raise AuthError("New password must be different from the current password", 400)
        with conn:
            conn.execute(
                "UPDATE users SET password_hash=?, must_change_password=0 WHERE id=?",
                (hash_password(new), user_id),
            )
        revoke_sessions(user_id, keep_token=current_token)
        log_event({"id": row["id"], "email": row["email"]}, "user.change_password", row["email"], "")
        fresh = _get_user_row(conn, user_id)
        return {"user": _serialize_user(conn, fresh, include_keys=True)}
    finally:
        conn.close()


def update_own_keys(user_id: int, data: dict) -> dict:
    ensure_db()
    conn = _connect()
    try:
        row = _get_user_row(conn, user_id)
        if not row:
            raise AuthError("Account not found", 404)
        old_keys, old_labels = _load_keys_and_labels(row)
        parsed = parse_ssh_keys_payload(data, old_keys, old_labels, required=True)
        if parsed is None:
            raise AuthError("At least one SSH public key is required", 400)
        keys, labels = parsed
        with conn:
            conn.execute(
                "UPDATE users SET ssh_keys=?, ssh_key_labels=? WHERE id=?",
                (json.dumps(keys), json.dumps(labels), user_id),
            )
        log_event(
            {"id": row["id"], "email": row["email"]},
            "user.update_keys",
            row["email"],
            f"{len(keys)} key(s) across {len([k for k in labels if k])} labelled device(s)",
        )
        fresh = _get_user_row(conn, user_id)
        return {"user": _serialize_user(conn, fresh, include_keys=True)}
    finally:
        conn.close()


def update_own_notifications(user_id: int, enabled) -> dict:
    """Persist the signed-in user's own desktop-notification preference."""
    ensure_db()
    if not isinstance(enabled, bool):
        raise AuthError("enabled must be true or false", 400)
    conn = _connect()
    try:
        row = _get_user_row(conn, user_id)
        if not row:
            raise AuthError("Account not found", 404)
        with conn:
            conn.execute(
                "UPDATE users SET desktop_notifications=? WHERE id=?",
                (1 if enabled else 0, user_id),
            )
        log_event(
            {"id": row["id"], "email": row["email"]},
            "user.notifications",
            row["email"],
            "enabled" if enabled else "disabled",
        )
        fresh = _get_user_row(conn, user_id)
        return {"user": _serialize_user(conn, fresh, include_keys=True)}
    finally:
        conn.close()


def auth_status(token: str | None = None) -> dict:
    ensure_db()
    setup = setup_required()
    user = get_user_by_session(token) if token else None
    if user:
        user.pop("_token_hash", None)
    return {
        "setup_required": setup,
        "authenticated": bool(user),
        "user": user,
        "smtp_configured": smtp_configured(),
        "dev_otp": dev_otp_enabled(),
    }


# ---------------------------------------------------------------- admin: roles

def list_roles() -> list[dict]:
    ensure_db()
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT r.*, (SELECT COUNT(*) FROM users u WHERE u.role_id=r.id) AS user_count "
            "FROM roles r ORDER BY r.is_system DESC, r.name COLLATE NOCASE"
        ).fetchall()
        out = []
        for row in rows:
            item = _serialize_role(row)
            item["user_count"] = row["user_count"]
            out.append(item)
        return out
    finally:
        conn.close()


def save_role(actor: dict | None, data: dict) -> dict:
    ensure_db()
    name = _clean_text(data.get("name"), "Role name", 60)
    description = _clean_text(data.get("description"), "Description", 300, required=False)
    perms_raw = data.get("permissions") or []
    if not isinstance(perms_raw, list):
        raise AuthError("Permissions must be a list", 400)
    perms = []
    for p in perms_raw:
        if not isinstance(p, str):
            continue
        if p == "*":
            perms = ["*"]
            break
        if p in PERMISSION_KEYS and p not in perms:
            perms.append(p)
    if not perms:
        raise AuthError("Select at least one permission", 400)
    role_id = data.get("id")
    conn = _connect()
    try:
        if role_id:
            existing = conn.execute("SELECT * FROM roles WHERE id=?", (int(role_id),)).fetchone()
            if not existing:
                raise AuthError("Role not found", 404)
            if existing["is_system"]:
                raise AuthError("The Administrator role is locked and cannot be modified", 403)
            with conn:
                conn.execute(
                    "UPDATE roles SET name=?, description=?, permissions=? WHERE id=?",
                    (name, description, json.dumps(perms), existing["id"]),
                )
            rid = existing["id"]
            action = "role.update"
        else:
            with conn:
                cur = conn.execute(
                    "INSERT INTO roles (name, description, permissions, is_system, created_at) VALUES (?, ?, ?, 0, ?)",
                    (name, description, json.dumps(perms), _now()),
                )
            rid = cur.lastrowid
            action = "role.create"
        log_event(actor, action, name, json.dumps(perms))
        row = conn.execute(
            "SELECT r.*, (SELECT COUNT(*) FROM users u WHERE u.role_id=r.id) AS user_count FROM roles r WHERE r.id=?",
            (rid,),
        ).fetchone()
        item = _serialize_role(row)
        item["user_count"] = row["user_count"]
        return item
    except sqlite3.IntegrityError:
        raise AuthError("A role with that name already exists", 409)
    finally:
        conn.close()


def delete_role(actor: dict | None, role_id: int) -> dict:
    ensure_db()
    conn = _connect()
    try:
        row = conn.execute("SELECT * FROM roles WHERE id=?", (int(role_id),)).fetchone()
        if not row:
            raise AuthError("Role not found", 404)
        if row["is_system"]:
            raise AuthError("The Administrator role cannot be deleted", 403)
        count = conn.execute("SELECT COUNT(*) AS c FROM users WHERE role_id=?", (row["id"],)).fetchone()["c"]
        if count:
            raise AuthError(f"Role is assigned to {count} user(s); reassign them first", 409)
        with conn:
            conn.execute("DELETE FROM roles WHERE id=?", (row["id"],))
        log_event(actor, "role.delete", row["name"], "")
        return {"deleted": row["name"]}
    finally:
        conn.close()


# ---------------------------------------------------------------- admin: settings / audit

def send_test_email(actor: dict | None, recipient: str) -> dict:
    email = normalize_email(recipient)
    settings = load_smtp_settings()
    if not smtp_configured(settings):
        raise AuthError("SMTP is not configured yet. Fill in host and From address first.", 400)
    result = send_email(
        email,
        "OpsDeck SMTP test",
        "This is a test email from OpsDeck. If you received it, OTP emails will work.\n",
        settings,
    )
    if not result.get("sent"):
        raise AuthError(f"SMTP test failed: {result.get('error') or 'unknown error'}", 502)
    log_event(actor, "settings.test_email", email, "")
    return {"ok": True, "to": email, "sent": True}


def log_event(actor: dict | None, action: str, target: str = "", detail: str = "") -> None:
    try:
        ensure_db()
        conn = _connect()
        try:
            with conn:
                conn.execute(
                    "INSERT INTO audit_log (ts, actor_user_id, actor_email, action, target, detail) VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        _now(),
                        (actor or {}).get("id"),
                        (actor or {}).get("email") or "",
                        action[:120],
                        str(target or "")[:300],
                        str(detail or "")[:1000],
                    ),
                )
                conn.execute(
                    "DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY id DESC LIMIT 5000)"
                )
        finally:
            conn.close()
    except Exception:
        pass


def list_audit(limit: int = 200) -> list[dict]:
    ensure_db()
    limit = max(1, min(int(limit or 200), 1000))
    conn = _connect()
    try:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# ---------------------------------------------------------------- admin: users

def _validate_role_id(conn: sqlite3.Connection, role_id) -> int | None:
    if role_id in (None, ""):
        return None
    try:
        rid = int(role_id)
    except (TypeError, ValueError):
        raise AuthError("Invalid role", 400)
    row = conn.execute("SELECT id FROM roles WHERE id=?", (rid,)).fetchone()
    if not row:
        raise AuthError("Role not found", 400)
    return rid


def _clean_server_ids(raw) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise AuthError("Servers must be a list", 400)
    out = []
    for item in raw:
        sid = str(item or "").strip()
        if not sid or len(sid) > 200 or "\n" in sid or "\r" in sid:
            continue
        if sid not in out:
            out.append(sid)
    return out


def _active_admin_count(conn: sqlite3.Connection, exclude_user_id: int | None = None) -> int:
    rows = conn.execute(
        "SELECT u.id, u.role_id, r.permissions FROM users u JOIN roles r ON r.id=u.role_id "
        "WHERE u.status='active' AND u.email_verified=1"
    ).fetchall()
    count = 0
    for r in rows:
        if exclude_user_id and r["id"] == exclude_user_id:
            continue
        if "*" in _effective_permissions(r):
            count += 1
    return count


def _would_be_active_admin(conn: sqlite3.Connection, role_id: int | None, status: str) -> bool:
    if status != "active" or not role_id:
        return False
    role = conn.execute("SELECT * FROM roles WHERE id=?", (role_id,)).fetchone()
    return bool(role and "*" in _effective_permissions(role))


def list_users_admin() -> list[dict]:
    ensure_db()
    conn = _connect()
    try:
        rows = conn.execute("SELECT * FROM users ORDER BY id DESC").fetchall()
        users = []
        for row in rows:
            u = _serialize_user(conn, row)
            u["has_password"] = bool(row["password_hash"])
            users.append(u)
        return users
    finally:
        conn.close()


def get_user_admin(user_id: int) -> dict | None:
    ensure_db()
    conn = _connect()
    try:
        row = _get_user_row(conn, int(user_id))
        if not row:
            return None
        return _serialize_user(conn, row)
    finally:
        conn.close()


def create_user_admin(actor: dict | None, data: dict) -> dict:
    ensure_db()
    name = _clean_text(data.get("name"), "Name", 120)
    email = normalize_email(data.get("email"))
    password = data.get("password")
    generated = False
    if password:
        password = validate_password(password, "Initial password")
    else:
        password = secrets.token_urlsafe(12)
        generated = True
    key_payload = {
        k: data[k]
        for k in ("ssh_key_entries", "ssh_keys", "ssh_public_key", "ssh_key_labels")
        if k in data
    }
    parsed_keys = parse_ssh_keys_payload(
        key_payload, existing_keys=[], existing_labels=[], required=False
    )
    keys, key_labels = parsed_keys if parsed_keys else ([], [])
    status = str(data.get("status") or "active").strip().lower()
    if status not in ("pending", "pending_approval", "active", "disabled"):
        raise AuthError("Invalid user status", 400)
    servers = _clean_server_ids(data.get("servers"))
    conn = _connect()
    try:
        if _get_user_row_by_email(conn, email):
            raise AuthError("A user with that email already exists", 409)
        role_id = _validate_role_id(conn, data.get("role_id"))
        if status == "active" and role_id is None:
            raise AuthError("Assign a role before activating a user", 400)
        verified = 1 if status in ("active", "pending_approval", "disabled") else 0
        with conn:
            cur = conn.execute(
                "INSERT INTO users (email, name, password_hash, ssh_keys, ssh_key_labels, role_id, status, email_verified, must_change_password, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                (email, name, hash_password(password), json.dumps(keys), json.dumps(key_labels), role_id, status, verified, _now()),
            )
            uid = cur.lastrowid
            for sid in servers:
                conn.execute(
                    "INSERT OR IGNORE INTO user_servers (user_id, server_id, granted_by, granted_at) VALUES (?, ?, ?, ?)",
                    (uid, sid, (actor or {}).get("id"), _now()),
                )
        log_event(actor, "user.create", email, f"status={status} servers={len(servers)} keys={len(keys)}")
        user = get_user_admin(uid)
        result = {"user": user, "temporary_password": password if generated else None, "new_servers": servers}
        return result
    except sqlite3.IntegrityError:
        raise AuthError("A user with that email already exists", 409)
    finally:
        conn.close()


def update_user_admin(actor: dict | None, user_id: int, data: dict) -> dict:
    ensure_db()
    uid = int(user_id)
    conn = _connect()
    try:
        existing = _get_user_row(conn, uid)
        if not existing:
            raise AuthError("User not found", 404)
        new_name = _clean_text(data.get("name", existing["name"]), "Name", 120)
        new_email = normalize_email(data.get("email", existing["email"]))
        if new_email != existing["email"]:
            clash = _get_user_row_by_email(conn, new_email)
            if clash and clash["id"] != uid:
                raise AuthError("A user with that email already exists", 409)
        new_status = str(data.get("status", existing["status"])).strip().lower()
        if new_status not in ("pending", "pending_approval", "active", "disabled"):
            raise AuthError("Invalid user status", 400)
        new_role_id = _validate_role_id(conn, data.get("role_id", existing["role_id"]))
        if new_status == "active" and new_role_id is None:
            raise AuthError("Assign a role before activating a user", 400)
        # Always keep at least one active administrator.
        existing_is_admin = _would_be_active_admin(conn, existing["role_id"], existing["status"])
        new_is_admin = _would_be_active_admin(conn, new_role_id, new_status)
        if existing_is_admin and not new_is_admin and _active_admin_count(conn, exclude_user_id=uid) == 0:
            raise AuthError("At least one active administrator account is required", 400)

        fields = {
            "name": new_name,
            "email": new_email,
            "status": new_status,
            "role_id": new_role_id,
        }
        password_changed = False
        generated_password = None
        if data.get("generate_password"):
            generated_password = secrets.token_urlsafe(12)
            fields["password_hash"] = hash_password(generated_password)
            fields["must_change_password"] = 1
            password_changed = True
        elif isinstance(data.get("new_password"), str) and data.get("new_password"):
            pw = validate_password(data["new_password"], "New password")
            fields["password_hash"] = hash_password(pw)
            fields["must_change_password"] = 1
            password_changed = True
        if any(k in data for k in ("ssh_keys", "ssh_public_key", "ssh_key_entries", "ssh_key_labels")):
            old_keys, old_labels = _load_keys_and_labels(existing)
            parsed = parse_ssh_keys_payload(data, old_keys, old_labels, required=False)
            if parsed is not None:
                keys, key_labels = parsed
                fields["ssh_keys"] = json.dumps(keys)
                fields["ssh_key_labels"] = json.dumps(key_labels)
        if new_status == "active":
            fields["email_verified"] = 1
        elif new_status == "pending":
            fields["email_verified"] = 0
        elif new_status == "pending_approval":
            fields["email_verified"] = 1
        new_servers = None
        added_servers: list[str] = []
        if "servers" in data:
            new_servers = _clean_server_ids(data.get("servers"))
            old = {r["server_id"] for r in conn.execute("SELECT server_id FROM user_servers WHERE user_id=?", (uid,)).fetchall()}
            added_servers = [s for s in new_servers if s not in old]
            removed = old - set(new_servers)
        else:
            removed = set()
        with conn:
            assignments = ", ".join(f"{k}=?" for k in fields)
            params = list(fields.values()) + [uid]
            conn.execute(f"UPDATE users SET {assignments} WHERE id=?", params)
            if new_status == "disabled" or password_changed:
                pass  # sessions revoked below
            if new_servers is not None:
                for sid in removed:
                    conn.execute("DELETE FROM user_servers WHERE user_id=? AND server_id=?", (uid, sid))
                for sid in added_servers:
                    conn.execute(
                        "INSERT OR IGNORE INTO user_servers (user_id, server_id, granted_by, granted_at) VALUES (?, ?, ?, ?)",
                        (uid, sid, (actor or {}).get("id"), _now()),
                    )
        if new_status == "disabled":
            revoke_sessions(uid)
        elif password_changed:
            revoke_sessions(uid)
        log_event(
            actor,
            "user.update",
            new_email,
            f"status={new_status} role_id={new_role_id} added_servers={len(added_servers)} removed_servers={len(removed)}",
        )
        user = get_user_admin(uid)
        return {
            "user": user,
            "new_servers": added_servers,
            "removed_servers": sorted(removed),
            "temporary_password": generated_password,
            "password_changed": password_changed,
        }
    except sqlite3.IntegrityError:
        raise AuthError("A user with that email already exists", 409)
    finally:
        conn.close()


def delete_user_admin(actor: dict | None, user_id: int) -> dict:
    ensure_db()
    uid = int(user_id)
    conn = _connect()
    try:
        existing = _get_user_row(conn, uid)
        if not existing:
            raise AuthError("User not found", 404)
        if actor and int(actor.get("id") or 0) == uid:
            raise AuthError("You cannot delete your own account", 400)
        if _would_be_active_admin(conn, existing["role_id"], existing["status"]) and _active_admin_count(conn, exclude_user_id=uid) == 0:
            raise AuthError("At least one active administrator account is required", 400)
        with conn:
            conn.execute("DELETE FROM users WHERE id=?", (uid,))
        log_event(actor, "user.delete", existing["email"], "")
        return {"deleted": existing["email"]}
    finally:
        conn.close()


def rename_server_access(old_id: str, new_id: str) -> None:
    if old_id == new_id:
        return
    ensure_db()
    conn = _connect()
    try:
        with conn:
            conn.execute("UPDATE OR IGNORE user_servers SET server_id=? WHERE server_id=?", (new_id, old_id))
            conn.execute("DELETE FROM user_servers WHERE server_id=?", (old_id,))
    finally:
        conn.close()


def get_user_keys(user_id: int) -> list[str]:
    ensure_db()
    conn = _connect()
    try:
        row = _get_user_row(conn, int(user_id))
        if not row:
            return []
        try:
            keys = json.loads(row["ssh_keys"] or "[]")
        except Exception:
            keys = []
        return [k for k in keys if isinstance(k, str)] if isinstance(keys, list) else []
    finally:
        conn.close()


def user_dict_for_tests() -> dict:
    """Small helper for tests/debugging (also documents expected shape)."""
    return {
        "permissions": [], "all_servers": False, "allowed_servers": [],
    }
