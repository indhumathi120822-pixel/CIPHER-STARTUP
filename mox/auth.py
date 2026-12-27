"""Argon2id passwords, JWT session cookie with revocation, RBAC user lifecycle, audit log (SPEC section 12)."""
import getpass
import importlib
import os
import re
import secrets
import sys
import threading
import time
from datetime import datetime, timezone

try:
    jwt = importlib.import_module("jwt")
except ImportError as exc:
    raise RuntimeError("Missing auth dependency: install 'PyJWT'") from exc

try:
    argon2 = importlib.import_module("argon2")
    PasswordHasher = argon2.PasswordHasher
    exceptions = argon2.exceptions
except ImportError as exc:
    raise RuntimeError("Missing auth dependency: install 'argon2-cffi'") from exc

from . import db

_ph = PasswordHasher()  # argon2id by default
COOKIE = "mox_session"
TTL = 8 * 3600
ISSUER = "mox"
AUDIENCE = "mox-api"
VALID_ROLES = ("admin", "analyst", "viewer")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
_DUMMY = _ph.hash("mox-dummy-password")  # verified against when the user is unknown (uniform timing)

# Simple thread-safe in-memory failed-login throttling (per client_ip + username).
_LOGIN_WINDOW_SEC = 300
_LOGIN_MAX_FAILURES = 5
_login_lock = threading.Lock()
_login_failures: dict[tuple[str, str], list[float]] = {}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def secret() -> str:
    env = os.environ.get("MOX_SECRET")
    if env and len(env) >= 32:
        return env
    f = db.data_dir() / "keys" / "secret"
    if not f.exists():
        f.parent.mkdir(parents=True, exist_ok=True)
        token = secrets.token_hex(32)
        f.write_text(token, encoding="utf-8")
        try:
            os.chmod(f, 0o600)
        except OSError:
            pass
    else:
        try:
            os.chmod(f, 0o600)
        except OSError:
            pass
    return f.read_text(encoding="utf-8").strip()


def validate_username(username: str) -> str:
    u = (username or "").strip()
    if not _USERNAME_RE.match(u):
        raise ValueError("username must be 1-64 characters (letters, digits, ., _, @, -)")
    return u


def validate_password(password: str) -> str:
    if not isinstance(password, str) or len(password) < 8 or len(password) > 128:
        raise ValueError("password must be between 8 and 128 characters")
    return password


def validate_role(role: str) -> str:
    r = (role or "").strip().lower()
    if r not in VALID_ROLES:
        raise ValueError(f"role must be one of: {', '.join(VALID_ROLES)}")
    return r


def audit(conn, actor: str, action: str, detail: str = ""):
    conn.execute("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)",
                 (_now_iso(), actor, action, detail))
    conn.commit()


def _prune_failures_unlocked(now: float):
    cutoff = now - _LOGIN_WINDOW_SEC
    stale_keys = []
    for k, stamps in _login_failures.items():
        recent = [t for t in stamps if t >= cutoff]
        if recent:
            _login_failures[k] = recent
        else:
            stale_keys.append(k)
    for k in stale_keys:
        _login_failures.pop(k, None)


def is_login_rate_limited(client_ip: str, username: str) -> bool:
    key = (client_ip or "unknown", (username or "").strip().lower()[:64])
    now = time.monotonic()
    with _login_lock:
        _prune_failures_unlocked(now)
        return len(_login_failures.get(key, ())) >= _LOGIN_MAX_FAILURES


def record_login_failure(client_ip: str, username: str):
    key = (client_ip or "unknown", (username or "").strip().lower()[:64])
    now = time.monotonic()
    with _login_lock:
        _prune_failures_unlocked(now)
        _login_failures.setdefault(key, []).append(now)


def clear_login_failures(client_ip: str, username: str):
    key = (client_ip or "unknown", (username or "").strip().lower()[:64])
    with _login_lock:
        _login_failures.pop(key, None)


def create_user(conn, username: str, password: str, role: str = "admin") -> dict:
    clean_user = validate_username(username)
    clean_pass = validate_password(password)
    clean_role = validate_role(role)
    created_at = _now_iso()
    cur = conn.execute(
        "INSERT INTO users(username,pw_hash,role,is_active,created_at) VALUES(?,?,?,1,?)",
        (clean_user, _ph.hash(clean_pass), clean_role, created_at),
    )
    conn.commit()
    return {
        "id": cur.lastrowid,
        "username": clean_user,
        "role": clean_role,
        "is_active": True,
        "created_at": created_at,
    }


def list_users(conn) -> list[dict]:
    rows = conn.execute(
        "SELECT id, username, role, is_active, created_at FROM users ORDER BY id"
    ).fetchall()
    return [
        {
            "id": r["id"],
            "username": r["username"],
            "role": r["role"],
            "is_active": bool(r["is_active"]),
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def get_user(conn, user_id: int) -> dict | None:
    row = conn.execute(
        "SELECT id, username, role, is_active, created_at FROM users WHERE id=?",
        (user_id,),
    ).fetchone()
    if not row:
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "is_active": bool(row["is_active"]),
        "created_at": row["created_at"],
    }


def count_active_admins(conn) -> int:
    return conn.execute(
        "SELECT COUNT(*) FROM users WHERE role='admin' AND is_active=1"
    ).fetchone()[0]


def update_user_role(conn, user_id: int, new_role: str, actor_username: str) -> dict:
    clean_role = validate_role(new_role)
    target = get_user(conn, user_id)
    if not target:
        raise KeyError("user not found")
    if target["username"] == actor_username and target["role"] == "admin" and clean_role != "admin":
        raise ValueError("cannot remove admin role from your own account")
    if target["role"] == "admin" and target["is_active"] and clean_role != "admin":
        if count_active_admins(conn) <= 1:
            raise ValueError("cannot demote the last active admin")
    conn.execute("UPDATE users SET role=? WHERE id=?", (clean_role, user_id))
    conn.commit()
    return get_user(conn, user_id)


def set_user_active(conn, user_id: int, is_active: bool, actor_username: str) -> dict:
    target = get_user(conn, user_id)
    if not target:
        raise KeyError("user not found")
    active_flag = 1 if is_active else 0
    if target["username"] == actor_username and not is_active:
        raise ValueError("cannot disable your own account")
    if target["role"] == "admin" and target["is_active"] and not is_active:
        if count_active_admins(conn) <= 1:
            raise ValueError("cannot disable the last active admin")
    conn.execute("UPDATE users SET is_active=? WHERE id=?", (active_flag, user_id))
    conn.commit()
    return get_user(conn, user_id)


def reset_user_password(conn, user_id: int, new_password: str) -> dict:
    clean_pass = validate_password(new_password)
    target = get_user(conn, user_id)
    if not target:
        raise KeyError("user not found")
    conn.execute("UPDATE users SET pw_hash=? WHERE id=?", (_ph.hash(clean_pass), user_id))
    conn.commit()
    return target


def delete_user(conn, user_id: int, actor_username: str) -> dict:
    target = get_user(conn, user_id)
    if not target:
        raise KeyError("user not found")
    if target["username"] == actor_username:
        raise ValueError("cannot delete your own account")
    if target["role"] == "admin" and target["is_active"] and count_active_admins(conn) <= 1:
        raise ValueError("cannot delete the last active admin")
    conn.execute("DELETE FROM users WHERE id=?", (user_id,))
    conn.commit()
    return target


def check_login(conn, username: str, password: str):
    row = conn.execute("SELECT * FROM users WHERE username=?", ((username or "").strip(),)).fetchone()
    try:
        _ph.verify(row["pw_hash"] if row else _DUMMY, password or "")
    except (exceptions.VerifyMismatchError, exceptions.InvalidHashError):
        return None
    if not row or not row["is_active"]:
        return None
    return row


def make_token(row) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "sub": row["username"],
            "role": row["role"],
            "jti": secrets.token_hex(16),
            "iat": now,
            "exp": now + TTL,
            "iss": ISSUER,
            "aud": AUDIENCE,
        },
        secret(),
        algorithm="HS256",
    )


def read_token(token: str | None):
    if not token:
        return None
    try:
        return jwt.decode(
            token,
            secret(),
            algorithms=["HS256"],
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["sub", "exp", "jti"]},
        )
    except jwt.PyJWTError:
        return None


def prune_revoked_tokens(conn):
    conn.execute("DELETE FROM revoked_tokens WHERE exp < ?", (int(time.time()),))
    conn.commit()


def revoke_token(conn, token: str | None) -> dict | None:
    payload = read_token(token)
    if not payload:
        return None
    prune_revoked_tokens(conn)
    conn.execute(
        "INSERT OR IGNORE INTO revoked_tokens(jti, exp) VALUES(?, ?)",
        (payload["jti"], int(payload["exp"])),
    )
    conn.commit()
    return payload


def is_token_revoked(conn, jti: str | None) -> bool:
    if not jti:
        return True
    row = conn.execute("SELECT 1 FROM revoked_tokens WHERE jti=?", (jti,)).fetchone()
    return row is not None


def cli_create_admin(a):
    conn = db.connect()
    username = a.username or input("admin username: ").strip()
    password = a.password or getpass.getpass("password (min 8 chars): ")
    try:
        created = create_user(conn, username, password, "admin")
    except Exception as e:
        print(f"create-admin failed: {e}", file=sys.stderr)
        return 1
    audit(conn, "cli", "create-admin", created["username"])
    print(f"admin '{created['username']}' created")
    return 0