#!/usr/bin/env python3
"""Persistent SQLite storage, schema migrations, state snapshots, and RBAC auth for VAJRA-GRID."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_USERS = (
    ("admin", "vajra-admin-2026", "ADMIN", "Substation Security Admin"),
    ("operator", "vajra-ops-2026", "OPERATOR", "Control Room Operator"),
    ("grid-lead", "vajra-lead-2026", "APPROVER", "Grid Operations Lead (2nd Approver)"),
    ("analyst", "vajra-sec-2026", "ANALYST", "SOC / Forensics Analyst"),
)
_CACHED_DEFAULT_USER_HASHES: Optional[Dict[str, str]] = None

ROLE_PERMS = {
    "ADMIN": {
        "read", "command", "approve", "field", "fault", "principal",
        "settings", "assets", "tamper", "reset", "adapters", "copilot", "users", "incidents",
    },
    "APPROVER": {
        "read", "command", "approve", "field", "incidents", "adapters", "copilot",
    },
    "OPERATOR": {
        "read", "command", "field", "incidents", "assets", "adapters", "copilot",
    },
    "ANALYST": {
        "read", "incidents", "copilot",
    },
}

ENDPOINT_PERMS = {
    "command": "command",
    "direct": "fault",
    "approve": "approve",
    "field": "field",
    "fault": "fault",
    "principal": "principal",
    "settings": "settings",
    "tamper_ledger": "tamper",
    "reset": "reset",
    "scenario": "fault",
    "matrix": "read",
    "incident_update": "incidents",
    "upload_asset": "assets",
    "clear_asset": "assets",
}


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return base64.b64encode(salt).decode("ascii") + "$" + base64.b64encode(dk).decode("ascii")


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_b64, dk_b64 = stored.split("$", 1)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


class PersistenceStore:
    """Manages SQLite schema migrations, operational persistence, and RBAC auth state."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.Lock, is_memory: bool = False):
        self.conn = conn
        self.lock = lock
        self.is_memory = is_memory
        self.migrate()

    def migrate(self) -> None:
        with self.lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ledger (
                    seq INTEGER PRIMARY KEY,
                    payload TEXT NOT NULL,
                    hash TEXT NOT NULL,
                    sig TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS signing_keys (
                    key_id TEXT PRIMARY KEY,
                    seed_b64 TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS grid_state_kv (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    stage INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT '',
                    at TEXT NOT NULL,
                    ai_summary_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY,
                    cmd_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS telemetry_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    feeder_id TEXT NOT NULL,
                    t_s REAL NOT NULL,
                    physical_mw REAL NOT NULL,
                    reported_mw REAL NOT NULL,
                    trust REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_tel_feeder ON telemetry_samples(feeder_id, id);

                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    role TEXT NOT NULL,
                    issued_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    FOREIGN KEY (username) REFERENCES users(username)
                );
                CREATE TABLE IF NOT EXISTS api_keys (
                    key_id TEXT PRIMARY KEY,
                    key_hash TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL,
                    label TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ai_insights (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    feeder_id TEXT NOT NULL,
                    score REAL NOT NULL,
                    severity TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS copilot_history (
                    id TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    query TEXT NOT NULL,
                    response TEXT NOT NULL,
                    intent TEXT NOT NULL,
                    context_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS adapter_events (
                    id TEXT PRIMARY KEY,
                    adapter_name TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    target TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS containment_playbooks (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    params_json TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL,
                    proposed_by TEXT NOT NULL,
                    approved_by TEXT NOT NULL DEFAULT '',
                    executed_at REAL,
                    result_json TEXT NOT NULL DEFAULT '{}',
                    created_at REAL NOT NULL
                );
                """
            )
            now = time.time()
            applied = {
                r[0] for r in self.conn.execute("SELECT version FROM schema_migrations").fetchall()
            }
            migrations = [
                (1, "initial_core_persistence_and_ledger"),
                (2, "rbac_ai_insights_and_adapter_events"),
                (3, "human_approved_containment_playbooks"),
            ]
            for ver, name in migrations:
                if ver not in applied:
                    self.conn.execute(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                        (ver, name, now),
                    )
            self.conn.commit()
        self.seed_users()

    def seed_users(self) -> None:
        global _CACHED_DEFAULT_USER_HASHES
        if self.is_memory:
            return
        with self.lock:
            cnt = self.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if cnt == 0:
                if _CACHED_DEFAULT_USER_HASHES is None:
                    _CACHED_DEFAULT_USER_HASHES = {
                        uname: hash_password(pwd) for uname, pwd, _, _ in DEFAULT_USERS
                    }
                now = time.time()
                for uname, _, role, display in DEFAULT_USERS:
                    self.conn.execute(
                        "INSERT INTO users (username, password_hash, role, display_name, active, created_at) "
                        "VALUES (?, ?, ?, ?, 1, ?)",
                        (uname, _CACHED_DEFAULT_USER_HASHES[uname], role, display, now),
                    )
            self.conn.commit()

    def get_or_create_signing_seed(self, key_id: str = "vajra-gate-ed25519-v1") -> bytes:
        with self.lock:
            row = self.conn.execute(
                "SELECT seed_b64 FROM signing_keys WHERE key_id = ?", (key_id,)
            ).fetchone()
            if row:
                return base64.b64decode(row[0])
            seed = os.urandom(32)
            self.conn.execute(
                "INSERT INTO signing_keys (key_id, seed_b64, created_at) VALUES (?, ?, ?)",
                (key_id, base64.b64encode(seed).decode("ascii"), time.time()),
            )
            self.conn.commit()
            return seed

    # --- KV state persistence ---
    def save_kv(self, key: str, value: Any) -> None:
        raw = json.dumps(value, separators=(",", ":"))
        now = time.time()
        with self.lock:
            self.conn.execute(
                "INSERT INTO grid_state_kv (key, value_json, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
                (key, raw, now),
            )
            self.conn.commit()

    def load_kv(self, key: str, default: Any = None) -> Any:
        with self.lock:
            row = self.conn.execute(
                "SELECT value_json FROM grid_state_kv WHERE key = ?", (key,)
            ).fetchone()
        if not row:
            return default
        try:
            return json.loads(row[0])
        except Exception:
            return default

    def clear_operational_state(self) -> None:
        with self.lock:
            self.conn.executescript(
                """
                DELETE FROM grid_state_kv;
                DELETE FROM incidents;
                DELETE FROM approvals;
                DELETE FROM containment_playbooks;
                DELETE FROM telemetry_samples;
                DELETE FROM ai_insights;
                DELETE FROM ledger;
                DELETE FROM hes_execution_log;
                DELETE FROM verdict_tokens;
                DELETE FROM nonce_registry;
                DELETE FROM issued_tokens;
                DELETE FROM principals;
                """
            )
            self.conn.commit()

    # --- Incidents & approvals ---
    def save_incident(self, inc: Dict[str, Any]) -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO incidents (id, severity, title, detail, stage, status, note, at, ai_summary_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET status=excluded.status, note=excluded.note, "
                "ai_summary_json=excluded.ai_summary_json",
                (
                    inc["id"], inc["severity"], inc["title"], inc["detail"],
                    int(inc["stage"]), inc["status"], inc.get("note", ""), inc["at"],
                    json.dumps(inc.get("ai_summary", {})),
                ),
            )
            self.conn.commit()

    def load_incidents(self) -> List[Dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id, severity, title, detail, stage, status, note, at, ai_summary_json "
                "FROM incidents ORDER BY rowid ASC"
            ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            raw_ai = item.pop("ai_summary_json", "{}")
            try:
                item["ai_summary"] = json.loads(raw_ai) if raw_ai else {}
            except Exception:
                item["ai_summary"] = {}
            out.append(item)
        return out

    def save_approvals(self, approvals: List[Dict[str, Any]]) -> None:
        now = time.time()
        with self.lock:
            self.conn.execute("DELETE FROM approvals")
            for a in approvals:
                self.conn.execute(
                    "INSERT INTO approvals (id, cmd_json, created_at) VALUES (?, ?, ?)",
                    (a["id"], json.dumps(a["cmd"]), now),
                )
            self.conn.commit()

    def load_approvals(self) -> List[Dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute("SELECT id, cmd_json FROM approvals ORDER BY created_at ASC").fetchall()
        out = []
        for r in rows:
            try:
                out.append({"id": r[0], "cmd": json.loads(r[1])})
            except Exception:
                continue
        return out

    # --- Telemetry samples ---
    def append_telemetry_samples(self, batch: List[Tuple[str, float, float, float, float]]) -> None:
        if not batch:
            return
        with self.lock:
            self.conn.executemany(
                "INSERT INTO telemetry_samples (feeder_id, t_s, physical_mw, reported_mw, trust) "
                "VALUES (?, ?, ?, ?, ?)",
                batch,
            )
            # Keep last 240 rows per feeder to bound SQLite file growth.
            self.conn.execute(
                "DELETE FROM telemetry_samples WHERE id NOT IN "
                "(SELECT id FROM telemetry_samples ORDER BY id DESC LIMIT 960)"
            )
            self.conn.commit()

    def load_telemetry_samples(self, feeder_id: str, limit: int = 120) -> List[Tuple[float, float, float, float]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT t_s, physical_mw, reported_mw, trust FROM telemetry_samples "
                "WHERE feeder_id = ? ORDER BY id DESC LIMIT ?",
                (feeder_id, limit),
            ).fetchall()
        return [(float(r[0]), float(r[1]), float(r[2]), float(r[3])) for r in reversed(rows)]

    # --- AI insights, copilot & adapter events ---
    def save_ai_insight(self, insight: Dict[str, Any]) -> None:
        with self.lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO ai_insights "
                "(id, kind, feeder_id, score, severity, summary, details_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    insight["id"], insight["kind"], insight.get("feeder_id", "ALL"),
                    float(insight.get("score", 0.0)), insight.get("severity", "info"),
                    insight["summary"], json.dumps(insight.get("details", {})),
                    float(insight.get("created_at", time.time())),
                ),
            )
            self.conn.commit()

    def get_ai_insights(self, limit: int = 30) -> List[Dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id, kind, feeder_id, score, severity, summary, details_json, created_at "
                "FROM ai_insights ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["details"] = json.loads(d.pop("details_json", "{}"))
            except Exception:
                d["details"] = {}
            out.append(d)
        return out

    def save_copilot_turn(self, turn_id: str, username: str, query: str, response: str,
                          intent: str, context: Dict[str, Any]) -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO copilot_history (id, username, query, response, intent, context_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (turn_id, username, query, response, intent, json.dumps(context), time.time()),
            )
            self.conn.commit()

    def get_copilot_history(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id, username, query, response, intent, context_json, created_at "
                "FROM copilot_history ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["context"] = json.loads(d.pop("context_json", "{}"))
            except Exception:
                d["context"] = {}
            out.append(d)
        return list(reversed(out))

    def log_adapter_event(self, event_id: str, adapter_name: str, protocol: str,
                          target: str, direction: str, status: str, payload: Dict[str, Any]) -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO adapter_events "
                "(id, adapter_name, protocol, target, direction, status, payload_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (event_id, adapter_name, protocol, target, direction, status, json.dumps(payload), time.time()),
            )
            self.conn.execute(
                "DELETE FROM adapter_events WHERE id NOT IN "
                "(SELECT id FROM adapter_events ORDER BY created_at DESC LIMIT 200)"
            )
            self.conn.commit()

    def get_adapter_events(self, limit: int = 40) -> List[Dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id, adapter_name, protocol, target, direction, status, payload_json, created_at "
                "FROM adapter_events ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["payload"] = json.loads(d.pop("payload_json", "{}"))
            except Exception:
                d["payload"] = {}
            out.append(d)
        return out

    # --- Containment playbooks ---
    def save_playbook(self, pb: Dict[str, Any]) -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO containment_playbooks "
                "(id, incident_id, action, target, params_json, reason, status, proposed_by, approved_by, executed_at, result_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET status=excluded.status, approved_by=excluded.approved_by, "
                "executed_at=excluded.executed_at, result_json=excluded.result_json",
                (
                    pb["id"], pb.get("incident_id", ""), pb["action"], pb["target"],
                    json.dumps(pb.get("params", {})), pb["reason"], pb["status"],
                    pb.get("proposed_by", "VAJRA-AI-ADVISORY"), pb.get("approved_by", ""),
                    pb.get("executed_at"), json.dumps(pb.get("result", {})),
                    float(pb.get("created_at", time.time())),
                ),
            )
            self.conn.commit()

    def load_playbooks(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id, incident_id, action, target, params_json, reason, status, proposed_by, "
                "approved_by, executed_at, result_json, created_at "
                "FROM containment_playbooks ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["params"] = json.loads(d.pop("params_json", "{}") or "{}")
            d["result"] = json.loads(d.pop("result_json", "{}") or "{}")
            out.append(d)
        return out

    def get_playbook(self, pb_id: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            r = self.conn.execute(
                "SELECT id, incident_id, action, target, params_json, reason, status, proposed_by, "
                "approved_by, executed_at, result_json, created_at "
                "FROM containment_playbooks WHERE id = ?",
                (pb_id,),
            ).fetchone()
        if not r:
            return None
        d = dict(r)
        d["params"] = json.loads(d.pop("params_json", "{}") or "{}")
        d["result"] = json.loads(d.pop("result_json", "{}") or "{}")
        return d

    def db_summary(self) -> Dict[str, int]:
        tables = (
            "principals", "issued_tokens", "nonce_registry", "verdict_tokens",
            "hes_execution_log", "ledger", "incidents", "approvals", "containment_playbooks",
            "telemetry_samples", "users", "ai_insights", "copilot_history", "adapter_events",
        )
        with self.lock:
            return {
                t: int(self.conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
                for t in tables
            }


class AuthManager:
    """Session & API-key authentication, RBAC permission checks, and login rate limiting."""

    def __init__(self, store: PersistenceStore, session_ttl_s: float = 43200.0):
        self.store = store
        self.session_ttl_s = session_ttl_s
        self._failures: Dict[str, List[float]] = {}
        self._lock = threading.Lock()

    def _is_locked_out(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            attempts = [t for t in self._failures.get(key, []) if now - t < 60.0]
            self._failures[key] = attempts
            return len(attempts) >= 5

    def _record_failure(self, key: str) -> None:
        now = time.time()
        with self._lock:
            attempts = [t for t in self._failures.get(key, []) if now - t < 60.0]
            attempts.append(now)
            self._failures[key] = attempts

    def _clear_failures(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def login(self, username: str, password: str, client_ip: str = "127.0.0.1") -> Tuple[int, Dict[str, Any]]:
        uname = str(username or "").strip()
        rate_key = f"{client_ip}:{uname}"
        if self._is_locked_out(rate_key):
            return 429, {"ok": False, "error": "Too many failed login attempts; wait 60 seconds"}

        with self.store.lock:
            row = self.store.conn.execute(
                "SELECT username, password_hash, role, display_name, active FROM users WHERE username = ?",
                (uname,),
            ).fetchone()
        if not row or int(row["active"]) != 1 or not verify_password(str(password or ""), row["password_hash"]):
            self._record_failure(rate_key)
            return 401, {"ok": False, "error": "Invalid username or password"}

        self._clear_failures(rate_key)
        token = secrets.token_urlsafe(32)
        now = time.time()
        exp = now + self.session_ttl_s
        with self.store.lock:
            self.store.conn.execute(
                "INSERT INTO sessions (token, username, role, issued_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                (token, row["username"], row["role"], now, exp),
            )
            self.store.conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
            self.store.conn.commit()
        perms = sorted(ROLE_PERMS.get(row["role"], set()))
        return 200, {
            "ok": True,
            "token": token,
            "user": {
                "username": row["username"],
                "role": row["role"],
                "display_name": row["display_name"],
                "permissions": perms,
            },
            "expires_at": exp,
        }

    def logout(self, token: Optional[str]) -> None:
        if not token:
            return
        with self.store.lock:
            self.store.conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            self.store.conn.commit()

    def authenticate_headers(self, headers: Any) -> Optional[Dict[str, Any]]:
        token = None
        auth_hdr = str(headers.get("Authorization", "") or "")
        if auth_hdr.startswith("Bearer "):
            token = auth_hdr[7:].strip()

        if not token:
            cookie_hdr = str(headers.get("Cookie", "") or "")
            for part in cookie_hdr.split(";"):
                k, _, v = part.strip().partition("=")
                if k == "vajra_session" and v:
                    token = v.strip()
                    break

        if token:
            now = time.time()
            with self.store.lock:
                row = self.store.conn.execute(
                    "SELECT s.token, s.username, s.role, s.expires_at, u.display_name, u.active "
                    "FROM sessions s JOIN users u ON s.username = u.username WHERE s.token = ?",
                    (token,),
                ).fetchone()
            if row and int(row["active"]) == 1 and float(row["expires_at"]) > now:
                return {
                    "username": row["username"],
                    "role": row["role"],
                    "display_name": row["display_name"],
                    "permissions": sorted(ROLE_PERMS.get(row["role"], set())),
                    "auth_type": "session",
                    "token": token,
                }

        api_key = str(headers.get("X-API-Key", "") or "").strip()
        if api_key:
            key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
            with self.store.lock:
                row = self.store.conn.execute(
                    "SELECT key_id, role, label, active FROM api_keys WHERE key_hash = ?",
                    (key_hash,),
                ).fetchone()
            if row and int(row["active"]) == 1:
                return {
                    "username": f"apikey:{row['key_id']}",
                    "role": row["role"],
                    "display_name": row["label"],
                    "permissions": sorted(ROLE_PERMS.get(row["role"], set())),
                    "auth_type": "api_key",
                    "token": None,
                }
        return None

    def authorize(self, principal: Optional[Dict[str, Any]], perm: str) -> bool:
        if not principal:
            return False
        role = principal.get("role", "")
        return perm in ROLE_PERMS.get(role, set())

    def list_users(self) -> List[Dict[str, Any]]:
        with self.store.lock:
            rows = self.store.conn.execute(
                "SELECT username, role, display_name, active, created_at FROM users ORDER BY created_at ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def create_user(self, username: str, password: str, role: str, display_name: str) -> Dict[str, Any]:
        uname = str(username or "").strip()
        if not uname or len(uname) < 3 or len(uname) > 32:
            raise ValueError("username must be 3-32 characters")
        if len(str(password or "")) < 8:
            raise ValueError("password must be at least 8 characters")
        if role not in ROLE_PERMS:
            raise ValueError(f"role must be one of {sorted(ROLE_PERMS)}")
        now = time.time()
        with self.store.lock:
            self.store.conn.execute(
                "INSERT INTO users (username, password_hash, role, display_name, active, created_at) "
                "VALUES (?, ?, ?, ?, 1, ?)",
                (uname, hash_password(password), role, str(display_name or uname)[:60], now),
            )
            self.store.conn.commit()
        return {"ok": True, "username": uname, "role": role}

    def create_api_key(self, label: str, role: str) -> Dict[str, Any]:
        if role not in ROLE_PERMS:
            raise ValueError(f"role must be one of {sorted(ROLE_PERMS)}")
        raw_key = "vj_" + secrets.token_urlsafe(24)
        key_id = "key-" + secrets.token_hex(4)
        key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
        with self.store.lock:
            self.store.conn.execute(
                "INSERT INTO api_keys (key_id, key_hash, role, label, active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
                (key_id, key_hash, role, str(label or "Automation key")[:60], time.time()),
            )
            self.store.conn.commit()
        return {"ok": True, "key_id": key_id, "api_key": raw_key, "role": role}
