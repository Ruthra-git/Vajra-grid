import base64
import csv
import hashlib
import hmac
import io
import json
import os
import sqlite3
import sys
import threading
import time
import urllib.parse
import uuid
import webbrowser
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def canonical_command_digest(cmd: Dict[str, Any]) -> str:
    payload = {
        "principal_id": cmd.get("principal_id", ""),
        "command_type": cmd.get("command_type", ""),
        "target_group": cmd.get("target_group", ""),
        "target_count": int(cmd.get("target_count", 0)),
        "change_ticket": cmd.get("change_ticket", ""),
    }
    return sha256_hex(canonical_json(payload))


class Ed25519SignerVerifier:
    def __init__(self, key_id: str = "vajra-gate-ed25519-v1", secret_seed: Optional[bytes] = None):
        self.key_id = key_id
        self.mode = "Ed25519 (cryptography)" if HAS_CRYPTOGRAPHY else "HMAC-SHA256-Fallback"
        seed = (secret_seed if secret_seed and len(secret_seed) >= 32 else os.urandom(32))[:32]
        self.seed_bytes = seed
        if HAS_CRYPTOGRAPHY:
            self._priv = Ed25519PrivateKey.from_private_bytes(seed)
            self._pub: Ed25519PublicKey = self._priv.public_key()
            raw_pub = self._pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
            self._hmac_key = None
        else:
            self._priv = None
            self._pub = None
            self._hmac_key = seed
            raw_pub = self._hmac_key

        self.public_key_b64url = b64url_encode(raw_pub)
        self.key_thumbprint = sha256_hex(raw_pub)[:16]

    def sign(self, message: bytes) -> str:
        if HAS_CRYPTOGRAPHY and self._priv is not None:
            return b64url_encode(self._priv.sign(message))
        assert self._hmac_key is not None
        sig = hmac.new(self._hmac_key, message, hashlib.sha256).digest()
        return b64url_encode(sig)

    def verify(self, message: bytes, sig_b64url: str) -> bool:
        try:
            sig = b64url_decode(sig_b64url)
        except Exception:
            return False
        if HAS_CRYPTOGRAPHY and self._pub is not None:
            try:
                self._pub.verify(sig, message)
                return True
            except Exception:
                return False
        assert self._hmac_key is not None
        expected = hmac.new(self._hmac_key, message, hashlib.sha256).digest()
        return hmac.compare_digest(sig, expected)


class VajraAuthTwinDB:
    def __init__(self, db_path: str = "vajra_auth_twin.sqlite"):
        self.db_path = db_path
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()
        self.seed_defaults()

    def _init_schema(self) -> None:
        with self.lock:
            self.conn.executescript(
                """
                PRAGMA journal_mode = WAL;

                CREATE TABLE IF NOT EXISTS principals (
                    principal_id TEXT PRIMARY KEY,
                    role TEXT NOT NULL,
                    allowed_commands_json TEXT NOT NULL,
                    dpop_jkt TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS issued_tokens (
                    token_id TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    dpop_jkt TEXT NOT NULL,
                    issued_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (principal_id) REFERENCES principals(principal_id)
                );

                CREATE TABLE IF NOT EXISTS nonce_registry (
                    nonce TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    used_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS verdict_tokens (
                    jti TEXT PRIMARY KEY,
                    command_digest TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    dpop_jkt TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    issued_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS hes_execution_log (
                    exec_id TEXT PRIMARY KEY,
                    test_case TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    command_type TEXT NOT NULL,
                    target_group TEXT NOT NULL,
                    target_count INTEGER NOT NULL,
                    command_digest TEXT NOT NULL,
                    gate_status TEXT NOT NULL,
                    hes_http_status INTEGER NOT NULL,
                    hes_decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    recorded_at REAL NOT NULL
                );
                """
            )
            self.conn.commit()

    def reset_and_seed(self) -> None:
        with self.lock:
            self.conn.executescript(
                """
                DELETE FROM hes_execution_log;
                DELETE FROM verdict_tokens;
                DELETE FROM nonce_registry;
                DELETE FROM issued_tokens;
                DELETE FROM principals;
                """
            )
            self.conn.commit()
        self.seed_defaults()

    def seed_defaults(self) -> None:
        with self.lock:
            now = time.time()
            existing = self.conn.execute("SELECT COUNT(*) AS c FROM principals").fetchone()["c"]
            if existing > 0:
                return

            principals = [
                (
                    "amisp-vendor-07",
                    "AMISP_OPERATOR",
                    json.dumps(["RemoteDisconnect", "RemoteReconnect", "LoadLimitSet"]),
                    "jkt_amisp07_bound_key_9f8a",
                    "ACTIVE",
                    now,
                ),
                (
                    "der-aggregator-02",
                    "DER_AGGREGATOR",
                    json.dumps(["LoadLimitSet", "TelemetryPoll"]),
                    "jkt_der02_bound_key_3c1d",
                    "ACTIVE",
                    now,
                ),
                (
                    "compromised-svc-99",
                    "REVOKED_CLIENT",
                    json.dumps(["RemoteDisconnect"]),
                    "jkt_rev99_stale_key_00aa",
                    "REVOKED",
                    now,
                ),
            ]
            self.conn.executemany(
                """
                INSERT OR REPLACE INTO principals
                (principal_id, role, allowed_commands_json, dpop_jkt, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                principals,
            )

            tokens = [
                (
                    "tok-amisp07-valid",
                    "amisp-vendor-07",
                    "jkt_amisp07_bound_key_9f8a",
                    now - 10,
                    now + 86400,
                    0,
                ),
                (
                    "tok-amisp07-expired",
                    "amisp-vendor-07",
                    "jkt_amisp07_bound_key_9f8a",
                    now - 7200,
                    now - 60,
                    0,
                ),
                (
                    "tok-rev99-stolen",
                    "compromised-svc-99",
                    "jkt_rev99_stale_key_00aa",
                    now - 30,
                    now + 3600,
                    1,
                ),
            ]
            self.conn.executemany(
                """
                INSERT OR REPLACE INTO issued_tokens
                (token_id, principal_id, dpop_jkt, issued_at, expires_at, revoked)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                tokens,
            )
            self.conn.commit()

    def get_table_rows(self, table_name: str, limit: int = 80) -> List[Dict[str, Any]]:
        allowed_tables = {
            "principals",
            "issued_tokens",
            "nonce_registry",
            "verdict_tokens",
            "hes_execution_log",
        }
        if table_name not in allowed_tables:
            raise ValueError(f"Disallowed table: {table_name}")
        with self.lock:
            rows = self.conn.execute(
                f"SELECT * FROM {table_name} ORDER BY rowid DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def table_counts(self) -> Dict[str, int]:
        names = [
            "principals",
            "issued_tokens",
            "nonce_registry",
            "verdict_tokens",
            "hes_execution_log",
        ]
        with self.lock:
            return {
                n: int(self.conn.execute(f"SELECT COUNT(*) AS c FROM {n}").fetchone()["c"])
                for n in names
            }


@dataclass
class CommandRequest:
    test_case: str
    principal_id: str
    command_type: str
    target_group: str
    target_count: int
    change_ticket: str
    nonce: str
    dpop_proof_jkt: str
    access_token_id: Optional[str]
    timestamp: float
    bypass_gate: bool = False
    tamper_after_signing: bool = False
    force_expire_verdict: bool = False
    corrupt_signature: bool = False


class VajraCommandGate:
    def __init__(self, db: VajraAuthTwinDB, signer: Ed25519SignerVerifier, ttl_seconds: float = 45.0):
        self.db = db
        self.signer = signer
        self.ttl_seconds = ttl_seconds

    def _register_nonce(self, nonce: str, principal_id: str, now: float) -> Tuple[bool, str]:
        if not nonce or len(nonce.strip()) < 4:
            return False, "Missing or malformed nonce"
        with self.db.lock:
            row = self.db.conn.execute(
                "SELECT nonce FROM nonce_registry WHERE nonce = ?", (nonce,)
            ).fetchone()
            if row is not None:
                return False, f"Nonce replay detected ('{nonce}' already consumed)"
            self.db.conn.execute(
                "INSERT INTO nonce_registry (nonce, principal_id, used_at, expires_at) VALUES (?, ?, ?, ?)",
                (nonce, principal_id, now, now + self.ttl_seconds),
            )
            self.db.conn.commit()
        return True, "Nonce accepted"

    def evaluate_and_issue_verdict(self, req: CommandRequest) -> Dict[str, Any]:
        now = time.time()
        digest = canonical_command_digest(
            {
                "principal_id": req.principal_id,
                "command_type": req.command_type,
                "target_group": req.target_group,
                "target_count": req.target_count,
                "change_ticket": req.change_ticket,
            }
        )

        with self.db.lock:
            p_row = self.db.conn.execute(
                "SELECT * FROM principals WHERE principal_id = ?", (req.principal_id,)
            ).fetchone()

        if p_row is None:
            return {
                "http_status": 401,
                "verdict": "DENY_UNKNOWN_PRINCIPAL",
                "reason": f"Unknown principal '{req.principal_id}'",
                "command_digest": digest,
                "verdict_token": None,
                "claims": None,
            }
        if p_row["status"] != "ACTIVE":
            return {
                "http_status": 401,
                "verdict": "DENY_PRINCIPAL_REVOKED",
                "reason": f"Principal '{req.principal_id}' status is {p_row['status']}",
                "command_digest": digest,
                "verdict_token": None,
                "claims": None,
            }

        allowed_cmds = json.loads(p_row["allowed_commands_json"])
        if req.command_type not in allowed_cmds:
            return {
                "http_status": 403,
                "verdict": "DENY_COMMAND_SCOPE",
                "reason": f"Command '{req.command_type}' not allowed for '{req.principal_id}'",
                "command_digest": digest,
                "verdict_token": None,
                "claims": None,
            }

        if not req.access_token_id:
            return {
                "http_status": 401,
                "verdict": "DENY_MISSING_TOKEN",
                "reason": "Bearer/DPoP access token missing",
                "command_digest": digest,
                "verdict_token": None,
                "claims": None,
            }

        with self.db.lock:
            t_row = self.db.conn.execute(
                "SELECT * FROM issued_tokens WHERE token_id = ? AND principal_id = ?",
                (req.access_token_id, req.principal_id),
            ).fetchone()

        if t_row is None:
            return {
                "http_status": 401,
                "verdict": "DENY_INVALID_TOKEN",
                "reason": f"Token '{req.access_token_id}' not found for principal",
                "command_digest": digest,
                "verdict_token": None,
                "claims": None,
            }
        if int(t_row["revoked"]) == 1:
            return {
                "http_status": 401,
                "verdict": "DENY_TOKEN_REVOKED",
                "reason": f"Token '{req.access_token_id}' is revoked",
                "command_digest": digest,
                "verdict_token": None,
                "claims": None,
            }
        if float(t_row["expires_at"]) <= now:
            return {
                "http_status": 401,
                "verdict": "DENY_TOKEN_EXPIRED",
                "reason": f"Token '{req.access_token_id}' expired",
                "command_digest": digest,
                "verdict_token": None,
                "claims": None,
            }
        if not req.dpop_proof_jkt or req.dpop_proof_jkt != t_row["dpop_jkt"]:
            return {
                "http_status": 401,
                "verdict": "DENY_DPOP_MISMATCH",
                "reason": (
                    f"DPoP proof jkt '{req.dpop_proof_jkt}' does not match "
                    f"bound token jkt '{t_row['dpop_jkt']}'"
                ),
                "command_digest": digest,
                "verdict_token": None,
                "claims": None,
            }

        nonce_ok, nonce_msg = self._register_nonce(req.nonce, req.principal_id, now)
        if not nonce_ok:
            return {
                "http_status": 409,
                "verdict": "DENY_NONCE_REPLAY",
                "reason": nonce_msg,
                "command_digest": digest,
                "verdict_token": None,
                "claims": None,
            }

        if (
            req.command_type == "RemoteDisconnect"
            and req.target_count > 1500
            and not req.change_ticket.startswith("CHG-")
        ):
            return {
                "http_status": 403,
                "verdict": "ESCALATE_MISSING_TICKET",
                "reason": f"Bulk disconnect ({req.target_count} endpoints) requires valid CHG-* ticket",
                "command_digest": digest,
                "verdict_token": None,
                "claims": None,
            }

        jti = f"vrd-{uuid.uuid4().hex[:12]}"
        exp_at = (now - 5.0) if req.force_expire_verdict else (now + self.ttl_seconds)
        claims = {
            "jti": jti,
            "iss": "vajra-command-gate",
            "aud": "vajra-hes-mock",
            "sub": req.principal_id,
            "cnf_jkt": req.dpop_proof_jkt,
            "cmd_digest": digest,
            "verdict": "ALLOW",
            "iat": round(now, 3),
            "exp": round(exp_at, 3),
        }
        claims_b64 = b64url_encode(canonical_json(claims).encode("utf-8"))
        sig_b64 = self.signer.sign(claims_b64.encode("utf-8"))
        if req.corrupt_signature:
            sig_b64 = "corrupted_" + sig_b64[10:]

        verdict_token = f"{claims_b64}.{sig_b64}"

        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT INTO verdict_tokens
                (jti, command_digest, principal_id, dpop_jkt, verdict, issued_at, expires_at, consumed)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (jti, digest, req.principal_id, req.dpop_proof_jkt, "ALLOW", now, exp_at),
            )
            self.db.conn.commit()

        return {
            "http_status": 200,
            "verdict": "ALLOW",
            "reason": "DPoP binding, nonce uniqueness, and policy checks passed",
            "command_digest": digest,
            "verdict_token": verdict_token,
            "claims": claims,
            "jti": jti,
        }


class MockHeadEndSystem:
    def __init__(self, db: VajraAuthTwinDB, signer: Ed25519SignerVerifier):
        self.db = db
        self.signer = signer

    def execute_command(
        self,
        req: CommandRequest,
        verdict_token: Optional[str],
        gate_verdict: str,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        presented_digest = canonical_command_digest(
            {
                "principal_id": req.principal_id,
                "command_type": req.command_type,
                "target_group": req.target_group,
                "target_count": req.target_count,
                "change_ticket": req.change_ticket,
            }
        )

        if not verdict_token or "." not in verdict_token:
            http_status = 401
            hes_decision = "REJECTED"
            reason = "Missing or malformed gate verdict token (direct bypass or gate denial)"
        else:
            parts = verdict_token.split(".", 1)
            claims_b64, sig_b64 = parts[0], parts[1]
            if not self.signer.verify(claims_b64.encode("utf-8"), sig_b64):
                http_status = 401
                hes_decision = "REJECTED"
                reason = "Invalid cryptographic signature on verdict token"
            else:
                try:
                    claims = json.loads(b64url_decode(claims_b64).decode("utf-8"))
                except Exception:
                    http_status = 401
                    hes_decision = "REJECTED"
                    reason = "Malformed verdict token claims JSON"
                    claims = None

                if claims is not None:
                    now = time.time()
                    jti = claims.get("jti", "")
                    with self.db.lock:
                        v_row = self.db.conn.execute(
                            "SELECT * FROM verdict_tokens WHERE jti = ?", (jti,)
                        ).fetchone()

                    if float(claims.get("exp", 0)) <= now:
                        http_status = 401
                        hes_decision = "REJECTED"
                        reason = "Verdict token expired"
                    elif claims.get("cmd_digest") != presented_digest:
                        http_status = 403
                        hes_decision = "REJECTED"
                        reason = (
                            f"Payload digest mismatch: token bound to "
                            f"{str(claims.get('cmd_digest'))[:12]}..., got {presented_digest[:12]}..."
                        )
                    elif v_row is None or int(v_row["consumed"]) == 1:
                        http_status = 409
                        hes_decision = "REJECTED"
                        reason = f"Verdict token '{jti}' already consumed or unknown"
                    else:
                        with self.db.lock:
                            self.db.conn.execute(
                                "UPDATE verdict_tokens SET consumed = 1 WHERE jti = ?", (jti,)
                            )
                            self.db.conn.commit()
                        http_status = 200
                        hes_decision = "EXECUTED"
                        reason = (
                            f"Verified verdict '{jti}'; applied {req.command_type} to "
                            f"{req.target_count} endpoints in {req.target_group}"
                        )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        exec_id = f"exec-{uuid.uuid4().hex[:10]}"
        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT INTO hes_execution_log
                (exec_id, test_case, principal_id, command_type, target_group, target_count,
                 command_digest, gate_status, hes_http_status, hes_decision, reason, latency_ms, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    exec_id,
                    req.test_case,
                    req.principal_id,
                    req.command_type,
                    req.target_group,
                    req.target_count,
                    presented_digest,
                    gate_verdict,
                    http_status,
                    hes_decision,
                    reason,
                    latency_ms,
                    time.time(),
                ),
            )
            self.db.conn.commit()

        return {
            "exec_id": exec_id,
            "http_status": http_status,
            "hes_decision": hes_decision,
            "reason": reason,
            "latency_ms": latency_ms,
            "command_digest": presented_digest,
        }


class TokenHESTwinRunner:
    def __init__(self, db_path: str = "vajra_auth_twin.sqlite", secret_seed: Optional[bytes] = None):
        self.db = VajraAuthTwinDB(db_path=db_path)
        self.signer = Ed25519SignerVerifier(secret_seed=secret_seed)
        self.gate = VajraCommandGate(self.db, self.signer)
        self.hes = MockHeadEndSystem(self.db, self.signer)

    def dispatch(self, req: CommandRequest) -> Dict[str, Any]:
        original_target_count = req.target_count
        if req.bypass_gate:
            gate_res = {
                "http_status": 502,
                "verdict": "GATE_BYPASSED",
                "reason": "Client called HES directly without traversing Command Gate",
                "command_digest": canonical_command_digest(
                    {
                        "principal_id": req.principal_id,
                        "command_type": req.command_type,
                        "target_group": req.target_group,
                        "target_count": req.target_count,
                        "change_ticket": req.change_ticket,
                    }
                ),
                "verdict_token": None,
                "claims": None,
            }
            hes_res = self.hes.execute_command(req, verdict_token=None, gate_verdict="GATE_BYPASSED")
        else:
            gate_res = self.gate.evaluate_and_issue_verdict(req)
            token_to_send = gate_res.get("verdict_token")
            if req.tamper_after_signing and token_to_send:
                req.target_count = req.target_count + 5000
            hes_res = self.hes.execute_command(
                req,
                verdict_token=token_to_send,
                gate_verdict=gate_res["verdict"],
            )

        return {
            "test_case": req.test_case,
            "request": {
                "principal_id": req.principal_id,
                "command_type": req.command_type,
                "target_group": req.target_group,
                "original_target_count": original_target_count,
                "delivered_target_count": req.target_count,
                "change_ticket": req.change_ticket,
                "nonce": req.nonce,
                "dpop_proof_jkt": req.dpop_proof_jkt,
                "access_token_id": req.access_token_id,
                "bypass_gate": req.bypass_gate,
                "tamper_after_signing": req.tamper_after_signing,
            },
            "gate": gate_res,
            "hes": hes_res,
            "final_status": hes_res["http_status"],
            "executed": hes_res["hes_decision"] == "EXECUTED",
        }

    def run_single_vector(self, vector_id: str) -> Dict[str, Any]:
        shared_nonce = "nonce-replay-demo-static"
        vectors: Dict[str, Callable[[], CommandRequest]] = {
            "T1": lambda: CommandRequest(
                test_case="T1_VALID_DPOP_COMMAND",
                principal_id="amisp-vendor-07",
                command_type="RemoteReconnect",
                target_group="FEEDER-N04-SEC2",
                target_count=120,
                change_ticket="CHG-2026-104",
                nonce=f"nonce-{uuid.uuid4().hex[:8]}",
                dpop_proof_jkt="jkt_amisp07_bound_key_9f8a",
                access_token_id="tok-amisp07-valid",
                timestamp=time.time(),
            ),
            "T2": lambda: CommandRequest(
                test_case="T2_STOLEN_TOKEN_WRONG_DPOP",
                principal_id="amisp-vendor-07",
                command_type="RemoteDisconnect",
                target_group="FEEDER-N04-SEC2",
                target_count=800,
                change_ticket="CHG-2026-105",
                nonce=f"nonce-{uuid.uuid4().hex[:8]}",
                dpop_proof_jkt="jkt_attacker_ephemeral_key_bad",
                access_token_id="tok-amisp07-valid",
                timestamp=time.time(),
            ),
            "T3": lambda: CommandRequest(
                test_case="T3_DIRECT_HES_BYPASS",
                principal_id="amisp-vendor-07",
                command_type="RemoteDisconnect",
                target_group="FEEDER-S11-SEC1",
                target_count=2500,
                change_ticket="CHG-2026-106",
                nonce=f"nonce-{uuid.uuid4().hex[:8]}",
                dpop_proof_jkt="jkt_amisp07_bound_key_9f8a",
                access_token_id="tok-amisp07-valid",
                timestamp=time.time(),
                bypass_gate=True,
            ),
            "T4": lambda: CommandRequest(
                test_case="T4_POST_GATE_PAYLOAD_TAMPER",
                principal_id="amisp-vendor-07",
                command_type="RemoteDisconnect",
                target_group="FEEDER-E02-SEC9",
                target_count=100,
                change_ticket="CHG-2026-107",
                nonce=f"nonce-{uuid.uuid4().hex[:8]}",
                dpop_proof_jkt="jkt_amisp07_bound_key_9f8a",
                access_token_id="tok-amisp07-valid",
                timestamp=time.time(),
                tamper_after_signing=True,
            ),
            "T5": lambda: CommandRequest(
                test_case="T5_NONCE_REPLAY_PROBE",
                principal_id="amisp-vendor-07",
                command_type="LoadLimitSet",
                target_group="FEEDER-W08-SEC3",
                target_count=50,
                change_ticket="CHG-2026-108",
                nonce=shared_nonce,
                dpop_proof_jkt="jkt_amisp07_bound_key_9f8a",
                access_token_id="tok-amisp07-valid",
                timestamp=time.time(),
            ),
            "T6": lambda: CommandRequest(
                test_case="T6_EXPIRED_VERDICT_TOKEN",
                principal_id="amisp-vendor-07",
                command_type="RemoteReconnect",
                target_group="FEEDER-C01-SEC1",
                target_count=75,
                change_ticket="CHG-2026-109",
                nonce=f"nonce-{uuid.uuid4().hex[:8]}",
                dpop_proof_jkt="jkt_amisp07_bound_key_9f8a",
                access_token_id="tok-amisp07-valid",
                timestamp=time.time(),
                force_expire_verdict=True,
            ),
        }
        factory = vectors.get(vector_id.upper())
        if factory is None:
            raise ValueError(f"Unknown vector ID: {vector_id}")
        return self.dispatch(factory())

    def run_t1_to_t6_suite(self) -> List[Dict[str, Any]]:
        self.db.reset_and_seed()
        shared_nonce = f"nonce-replay-{uuid.uuid4().hex[:8]}"
        suite = [
            CommandRequest(
                test_case="T1_VALID_DPOP_COMMAND",
                principal_id="amisp-vendor-07",
                command_type="RemoteReconnect",
                target_group="FEEDER-N04-SEC2",
                target_count=120,
                change_ticket="CHG-2026-104",
                nonce=f"nonce-{uuid.uuid4().hex[:8]}",
                dpop_proof_jkt="jkt_amisp07_bound_key_9f8a",
                access_token_id="tok-amisp07-valid",
                timestamp=time.time(),
            ),
            CommandRequest(
                test_case="T2_STOLEN_TOKEN_WRONG_DPOP",
                principal_id="amisp-vendor-07",
                command_type="RemoteDisconnect",
                target_group="FEEDER-N04-SEC2",
                target_count=800,
                change_ticket="CHG-2026-105",
                nonce=f"nonce-{uuid.uuid4().hex[:8]}",
                dpop_proof_jkt="jkt_attacker_ephemeral_key_bad",
                access_token_id="tok-amisp07-valid",
                timestamp=time.time(),
            ),
            CommandRequest(
                test_case="T3_DIRECT_HES_BYPASS",
                principal_id="amisp-vendor-07",
                command_type="RemoteDisconnect",
                target_group="FEEDER-S11-SEC1",
                target_count=2500,
                change_ticket="CHG-2026-106",
                nonce=f"nonce-{uuid.uuid4().hex[:8]}",
                dpop_proof_jkt="jkt_amisp07_bound_key_9f8a",
                access_token_id="tok-amisp07-valid",
                timestamp=time.time(),
                bypass_gate=True,
            ),
            CommandRequest(
                test_case="T4_POST_GATE_PAYLOAD_TAMPER",
                principal_id="amisp-vendor-07",
                command_type="RemoteDisconnect",
                target_group="FEEDER-E02-SEC9",
                target_count=100,
                change_ticket="CHG-2026-107",
                nonce=f"nonce-{uuid.uuid4().hex[:8]}",
                dpop_proof_jkt="jkt_amisp07_bound_key_9f8a",
                access_token_id="tok-amisp07-valid",
                timestamp=time.time(),
                tamper_after_signing=True,
            ),
            CommandRequest(
                test_case="T5_NONCE_REPLAY_FIRST",
                principal_id="amisp-vendor-07",
                command_type="LoadLimitSet",
                target_group="FEEDER-W08-SEC3",
                target_count=50,
                change_ticket="CHG-2026-108",
                nonce=shared_nonce,
                dpop_proof_jkt="jkt_amisp07_bound_key_9f8a",
                access_token_id="tok-amisp07-valid",
                timestamp=time.time(),
            ),
            CommandRequest(
                test_case="T5_NONCE_REPLAY_SECOND",
                principal_id="amisp-vendor-07",
                command_type="LoadLimitSet",
                target_group="FEEDER-W08-SEC3",
                target_count=50,
                change_ticket="CHG-2026-108",
                nonce=shared_nonce,
                dpop_proof_jkt="jkt_amisp07_bound_key_9f8a",
                access_token_id="tok-amisp07-valid",
                timestamp=time.time(),
            ),
            CommandRequest(
                test_case="T6_EXPIRED_VERDICT_TOKEN",
                principal_id="amisp-vendor-07",
                command_type="RemoteReconnect",
                target_group="FEEDER-C01-SEC1",
                target_count=75,
                change_ticket="CHG-2026-109",
                nonce=f"nonce-{uuid.uuid4().hex[:8]}",
                dpop_proof_jkt="jkt_amisp07_bound_key_9f8a",
                access_token_id="tok-amisp07-valid",
                timestamp=time.time(),
                force_expire_verdict=True,
            ),
        ]
        return [self.dispatch(req) for req in suite]

    def export_execution_log_csv(self) -> str:
        rows = self.db.get_table_rows("hes_execution_log", limit=500)
        buf = io.StringIO()
        if not rows:
            return ""
        writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
        return buf.getvalue()


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>VAJRA-GRID // TOKEN + HES REJECTION DIGITAL TWIN</title>
<style>
  :root {
    --bg-void: #050811;
    --bg-panel: #0b1120;
    --bg-card: #10192e;
    --border-dim: #1e2d4a;
    --cyan: #00f0ff;
    --violet: #a855f7;
    --emerald: #10b981;
    --crimson: #ff2a5f;
    --amber: #f59e0b;
    --text-main: #e2e8f0;
    --text-dim: #7c8da8;
    --font-mono: 'Consolas', 'Courier New', monospace;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: radial-gradient(circle at top, #0d162c 0%, var(--bg-void) 70%);
    color: var(--text-main);
    font-family: var(--font-mono);
    min-height: 100vh;
    padding: 16px;
  }
  body::before {
    content: "";
    position: fixed; inset: 0;
    background: repeating-linear-gradient(
      0deg,
      rgba(0, 240, 255, 0.02) 0px,
      rgba(0, 240, 255, 0.02) 1px,
      transparent 1px,
      transparent 3px
    );
    pointer-events: none;
    z-index: 999;
  }
  .topbar {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 12px;
    background: linear-gradient(90deg, #091326, #161838, #091326);
    border: 1px solid var(--cyan);
    box-shadow: 0 0 20px rgba(0, 240, 255, 0.14);
    border-radius: 6px;
    padding: 12px 18px;
    margin-bottom: 14px;
  }
  .title-block h1 {
    font-size: 1.15rem; letter-spacing: 1.5px; color: var(--cyan);
    text-shadow: 0 0 10px rgba(0, 240, 255, 0.45);
  }
  .title-block .sub { font-size: 0.76rem; color: var(--text-dim); margin-top: 4px; }
  .pill {
    display: inline-block; padding: 3px 8px; border-radius: 4px;
    font-size: 0.72rem; border: 1px solid var(--violet); color: #d8b4fe;
    background: rgba(168, 85, 247, 0.12);
  }
  .kpi-row {
    display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 14px;
  }
  .kpi {
    background: var(--bg-panel); border: 1px solid var(--border-dim);
    border-radius: 6px; padding: 10px 12px;
  }
  .kpi .lbl { font-size: 0.7rem; color: var(--text-dim); text-transform: uppercase; }
  .kpi .val { font-size: 1.35rem; font-weight: 700; color: var(--cyan); margin-top: 3px; }
  .grid-main {
    display: grid; grid-template-columns: 1.25fr 1fr; gap: 14px; margin-bottom: 14px;
  }
  .panel {
    background: var(--bg-panel); border: 1px solid var(--border-dim);
    border-radius: 6px; padding: 14px;
  }
  .panel-hdr {
    display: flex; justify-content: space-between; align-items: center;
    border-bottom: 1px solid var(--border-dim); padding-bottom: 8px; margin-bottom: 12px;
    font-size: 0.85rem; color: var(--cyan); letter-spacing: 1px;
  }
  .pipeline-svg {
    width: 100%; height: 155px; background: #070d1a;
    border: 1px solid #182642; border-radius: 6px; margin-bottom: 12px;
  }
  .btn-grid {
    display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-bottom: 10px;
  }
  button {
    font-family: var(--font-mono); font-size: 0.76rem; cursor: pointer;
    border-radius: 4px; padding: 8px 10px; border: 1px solid var(--border-dim);
    background: var(--bg-card); color: var(--text-main); transition: 0.15s;
  }
  button:hover { border-color: var(--cyan); box-shadow: 0 0 10px rgba(0, 240, 255, 0.22); }
  button.primary {
    background: rgba(0, 240, 255, 0.14); border-color: var(--cyan); color: var(--cyan); font-weight: 700;
  }
  button.danger {
    background: rgba(255, 42, 95, 0.12); border-color: var(--crimson); color: #ff7a9c;
  }
  .form-grid {
    display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; font-size: 0.76rem;
  }
  label { display: block; color: var(--text-dim); margin-bottom: 3px; font-size: 0.7rem; }
  input, select {
    width: 100%; background: #070d1a; border: 1px solid var(--border-dim);
    color: var(--text-main); padding: 6px 8px; border-radius: 4px; font-family: var(--font-mono);
    font-size: 0.76rem;
  }
  .checks {
    display: grid; grid-template-columns: repeat(2, 1fr); gap: 6px; margin: 10px 0; font-size: 0.74rem;
  }
  .checks label { display: flex; align-items: center; gap: 6px; color: var(--text-main); cursor: pointer; }
  .checks input { width: auto; }
  .token-box {
    background: #060a14; border: 1px solid #1c2c4c; border-radius: 4px;
    padding: 10px; font-size: 0.74rem; line-height: 1.45;
    max-height: 220px; overflow: auto; white-space: pre-wrap; word-break: break-all;
    color: #a5f3fc;
  }
  .status-badge {
    display: inline-block; padding: 2px 7px; border-radius: 3px; font-size: 0.7rem; font-weight: 700;
  }
  .ok { background: rgba(16, 185, 129, 0.16); color: #34d399; border: 1px solid #10b981; }
  .bad { background: rgba(255, 42, 95, 0.16); color: #fb7185; border: 1px solid #ff2a5f; }
  .warn { background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid #f59e0b; }
  table {
    width: 100%; border-collapse: collapse; font-size: 0.74rem;
  }
  th, td {
    text-align: left; padding: 7px 8px; border-bottom: 1px solid #17233b;
  }
  th { color: var(--cyan); background: #080e1c; position: sticky; top: 0; }
  .table-wrap { max-height: 270px; overflow: auto; border: 1px solid #17233b; border-radius: 4px; }
  @media (max-width: 980px) {
    .grid-main { grid-template-columns: 1fr; }
    .kpi-row { grid-template-columns: repeat(2, 1fr); }
  }
</style>
</head>
<body>

<div class="topbar">
  <div class="title-block">
    <h1>VAJRA-GRID // TOKEN + HES REJECTION DIGITAL TWIN</h1>
    <div class="sub">
      Live Python Backend + Real SQLite Persistence + Cryptographic Gate &rarr; Zero-Trust HES Boundary
    </div>
  </div>
  <div>
    <span class="pill" id="signerBadge">Signer: Loading...</span>
    <span class="pill" id="dbPathBadge">DB: Loading...</span>
  </div>
</div>

<div class="kpi-row">
  <div class="kpi"><div class="lbl">Principals</div><div class="val" id="kpiPrincipals">0</div></div>
  <div class="kpi"><div class="lbl">Issued Tokens</div><div class="val" id="kpiTokens">0</div></div>
  <div class="kpi"><div class="lbl">Nonces Consumed</div><div class="val" id="kpiNonces">0</div></div>
  <div class="kpi"><div class="lbl">Verdict Tokens</div><div class="val" id="kpiVerdicts">0</div></div>
  <div class="kpi"><div class="lbl">HES Log Entries</div><div class="val" id="kpiLogs">0</div></div>
</div>

<div class="grid-main">
  <div class="panel">
    <div class="panel-hdr">
      <span>1. LIVE CRYPTOGRAPHIC PIPELINE &amp; VECTOR RUNNER</span>
      <span id="lastOutcomeBadge" class="status-badge warn">IDLE</span>
    </div>

    <svg class="pipeline-svg" viewBox="0 0 760 155">
      <defs>
        <marker id="arrowCyan" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
          <path d="M0,0 L0,6 L7,3 z" fill="#00f0ff" />
        </marker>
        <marker id="arrowCrimson" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
          <path d="M0,0 L0,6 L7,3 z" fill="#ff2a5f" />
        </marker>
      </defs>

      <rect x="20" y="28" width="175" height="72" rx="6" fill="#0f1b33" stroke="#00f0ff" stroke-width="1.5" />
      <text x="107" y="54" fill="#00f0ff" font-size="12" font-weight="bold" text-anchor="middle">AMISP / VENDOR API</text>
      <text x="107" y="73" fill="#94a3b8" font-size="10" text-anchor="middle">DPoP Proof + Nonce</text>
      <text x="107" y="88" fill="#a855f7" font-size="10" text-anchor="middle" id="svgPrincipal">amisp-vendor-07</text>

      <line id="linkClientGate" x1="195" y1="64" x2="285" y2="64" stroke="#00f0ff" stroke-width="2" marker-end="url(#arrowCyan)" />
      <text x="240" y="54" fill="#7c8da8" font-size="9" text-anchor="middle">POST /v1/cmd</text>

      <rect id="nodeGate" x="292" y="22" width="185" height="84" rx="6" fill="#131636" stroke="#a855f7" stroke-width="1.8" />
      <text x="384" y="47" fill="#d8b4fe" font-size="12" font-weight="bold" text-anchor="middle">VAJRA COMMAND GATE</text>
      <text x="384" y="65" fill="#94a3b8" font-size="10" text-anchor="middle">Verify jkt + Nonce + Policy</text>
      <text x="384" y="84" fill="#00f0ff" font-size="10" font-weight="bold" text-anchor="middle" id="svgGateVerdict">READY</text>

      <line id="linkGateHes" x1="477" y1="64" x2="565" y2="64" stroke="#00f0ff" stroke-width="2" marker-end="url(#arrowCyan)" />
      <text x="521" y="54" fill="#7c8da8" font-size="9" text-anchor="middle">Ed25519 Verdict</text>

      <rect id="nodeHes" x="572" y="28" width="168" height="72" rx="6" fill="#0f1b33" stroke="#10b981" stroke-width="1.5" />
      <text x="656" y="54" fill="#34d399" font-size="12" font-weight="bold" text-anchor="middle">HEAD-END SYSTEM</text>
      <text x="656" y="73" fill="#94a3b8" font-size="10" text-anchor="middle">Digest + Sig + TTL Check</text>
      <text x="656" y="88" fill="#e2e8f0" font-size="10" font-weight="bold" text-anchor="middle" id="svgHesStatus">STANDBY</text>

      <path id="linkBypass" d="M 107 100 Q 384 152 656 102" fill="none" stroke="#334155" stroke-width="1.4" stroke-dasharray="5,4" />
      <text x="384" y="143" fill="#64748b" font-size="9" text-anchor="middle" id="svgBypassLabel">Direct HES Bypass Path (Rejected 401 without Gate Verdict Token)</text>
    </svg>

    <div class="btn-grid">
      <button class="primary" onclick="runVector('T1')">T1: Valid DPoP Command (200)</button>
      <button class="danger" onclick="runVector('T2')">T2: Stolen Token Wrong jkt (401)</button>
      <button class="danger" onclick="runVector('T3')">T3: Direct HES Bypass (401)</button>
      <button class="danger" onclick="runVector('T4')">T4: Post-Gate Tamper (403)</button>
      <button class="danger" onclick="runVector('T5')">T5: Nonce Replay Probe (409)</button>
      <button class="danger" onclick="runVector('T6')">T6: Expired Verdict TTL (401)</button>
    </div>
    <div class="btn-grid">
      <button class="primary" onclick="runFullSuite()">RUN FULL T1&ndash;T6 BENCHMARK</button>
      <button onclick="resetDb()">RESET &amp; SEED SQLITE DB</button>
      <button onclick="window.location='/api/export.csv'">DOWNLOAD CSV EVIDENCE</button>
    </div>

    <div style="margin-top: 10px;">
      <label>LATEST VERDICT TOKEN CLAIMS &amp; GATE / HES VERIFICATION TRACE</label>
      <div class="token-box" id="traceInspector">Click any T1-T6 vector or dispatch a custom command to inspect the live cryptographic trace...</div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-hdr">
      <span>2. CUSTOM ADVERSARIAL PAYLOAD &amp; MUTATOR</span>
      <span style="font-size:0.72rem; color:var(--text-dim);">LIVE SQLITE WRITE</span>
    </div>
    <div class="form-grid">
      <div>
        <label>Principal ID</label>
        <select id="fPrincipal">
          <option value="amisp-vendor-07">amisp-vendor-07 (ACTIVE)</option>
          <option value="der-aggregator-02">der-aggregator-02 (ACTIVE)</option>
          <option value="compromised-svc-99">compromised-svc-99 (REVOKED)</option>
        </select>
      </div>
      <div>
        <label>Command Type</label>
        <select id="fCommand">
          <option value="RemoteReconnect">RemoteReconnect</option>
          <option value="RemoteDisconnect">RemoteDisconnect</option>
          <option value="LoadLimitSet">LoadLimitSet</option>
          <option value="TelemetryPoll">TelemetryPoll</option>
        </select>
      </div>
      <div>
        <label>Target Feeder Group</label>
        <input id="fGroup" value="FEEDER-N04-SEC2" />
      </div>
      <div>
        <label>Target Endpoint Count</label>
        <input id="fCount" type="number" value="250" />
      </div>
      <div>
        <label>Change Ticket</label>
        <input id="fTicket" value="CHG-2026-205" />
      </div>
      <div>
        <label>Single-Use Nonce</label>
        <input id="fNonce" value="" placeholder="auto-generated if blank" />
      </div>
      <div>
        <label>Access Token ID</label>
        <input id="fToken" value="tok-amisp07-valid" />
      </div>
      <div>
        <label>DPoP Proof Key Thumbprint (jkt)</label>
        <input id="fJkt" value="jkt_amisp07_bound_key_9f8a" />
      </div>
    </div>

    <div class="checks">
      <label><input type="checkbox" id="cBypass" /> Bypass Gate (Direct HES Call)</label>
      <label><input type="checkbox" id="cTamper" /> Mutate Payload After Signing</label>
      <label><input type="checkbox" id="cExpire" /> Force Expired Verdict TTL</label>
      <label><input type="checkbox" id="cCorrupt" /> Corrupt Ed25519 Signature</label>
    </div>

    <button class="primary" style="width:100%;" onclick="dispatchCustom()">DISPATCH COMMAND THROUGH TWIN</button>

    <div style="margin-top: 12px;">
      <div class="panel-hdr" style="margin-bottom:8px;">
        <span>3. LIVE SQLITE TABLE INSPECTOR</span>
        <select id="tableSelector" style="width:auto;" onchange="refreshTables()">
          <option value="hes_execution_log">hes_execution_log</option>
          <option value="verdict_tokens">verdict_tokens</option>
          <option value="nonce_registry">nonce_registry</option>
          <option value="issued_tokens">issued_tokens</option>
          <option value="principals">principals</option>
        </select>
      </div>
      <div class="table-wrap" id="sqlTableContainer">Loading SQLite rows...</div>
    </div>
  </div>
</div>

<script>
function updatePipelineVisual(result) {
  if (!result) return;
  const req = result.request || {};
  const gate = result.gate || {};
  const hes = result.hes || {};

  document.getElementById("svgPrincipal").textContent = req.principal_id || "unknown";
  document.getElementById("svgGateVerdict").textContent = gate.verdict || "N/A";
  document.getElementById("svgHesStatus").textContent = `${hes.hes_decision} (${hes.http_status})`;

  const gateOk = gate.verdict === "ALLOW";
  const hesOk = hes.hes_decision === "EXECUTED";

  document.getElementById("nodeGate").setAttribute("stroke", gateOk ? "#10b981" : "#ff2a5f");
  document.getElementById("nodeHes").setAttribute("stroke", hesOk ? "#10b981" : "#ff2a5f");

  const bypassLine = document.getElementById("linkBypass");
  if (req.bypass_gate) {
    bypassLine.setAttribute("stroke", "#ff2a5f");
    bypassLine.setAttribute("stroke-width", "2.5");
  } else {
    bypassLine.setAttribute("stroke", "#334155");
    bypassLine.setAttribute("stroke-width", "1.4");
  }

  const badge = document.getElementById("lastOutcomeBadge");
  badge.textContent = `${result.test_case}: HTTP ${hes.http_status} (${hes.hes_decision})`;
  badge.className = "status-badge " + (hesOk ? "ok" : "bad");

  document.getElementById("traceInspector").textContent = JSON.stringify(result, null, 2);
}

async function refreshState() {
  const res = await fetch("/api/state");
  const data = await res.json();
  document.getElementById("signerBadge").textContent = `Signer: ${data.signer_mode} (${data.key_thumbprint})`;
  document.getElementById("dbPathBadge").textContent = `SQLite: ${data.db_path}`;
  document.getElementById("kpiPrincipals").textContent = data.counts.principals;
  document.getElementById("kpiTokens").textContent = data.counts.issued_tokens;
  document.getElementById("kpiNonces").textContent = data.counts.nonce_registry;
  document.getElementById("kpiVerdicts").textContent = data.counts.verdict_tokens;
  document.getElementById("kpiLogs").textContent = data.counts.hes_execution_log;
  await refreshTables();
}

async function refreshTables() {
  const tbl = document.getElementById("tableSelector").value;
  const res = await fetch(`/api/table?name=${encodeURIComponent(tbl)}`);
  const data = await res.json();
  const rows = data.rows || [];
  const box = document.getElementById("sqlTableContainer");
  if (!rows.length) {
    box.innerHTML = "<div style='padding:12px;color:#7c8da8;'>No rows in this table yet.</div>";
    return;
  }
  const cols = Object.keys(rows[0]);
  let html = "<table><thead><tr>" + cols.map(c => `<th>${c}</th>`).join("") + "</tr></thead><tbody>";
  for (const r of rows) {
    html += "<tr>" + cols.map(c => `<td>${String(r[c] ?? "")}</td>`).join("") + "</tr>";
  }
  html += "</tbody></table>";
  box.innerHTML = html;
}

async function runVector(vec) {
  const res = await fetch("/api/run_vector", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ vector: vec })
  });
  const data = await res.json();
  updatePipelineVisual(data.result);
  await refreshState();
}

async function runFullSuite() {
  const res = await fetch("/api/run_suite", { method: "POST" });
  const data = await res.json();
  if (data.results && data.results.length) {
    updatePipelineVisual(data.results[data.results.length - 1]);
  }
  await refreshState();
}

async function resetDb() {
  await fetch("/api/reset", { method: "POST" });
  document.getElementById("traceInspector").textContent = "Database reset and re-seeded with default principals and tokens.";
  await refreshState();
}

async function dispatchCustom() {
  const nonceVal = document.getElementById("fNonce").value.trim() || ("nonce-" + Math.random().toString(16).slice(2, 10));
  const payload = {
    principal_id: document.getElementById("fPrincipal").value,
    command_type: document.getElementById("fCommand").value,
    target_group: document.getElementById("fGroup").value,
    target_count: parseInt(document.getElementById("fCount").value || "1", 10),
    change_ticket: document.getElementById("fTicket").value,
    nonce: nonceVal,
    access_token_id: document.getElementById("fToken").value,
    dpop_proof_jkt: document.getElementById("fJkt").value,
    bypass_gate: document.getElementById("cBypass").checked,
    tamper_after_signing: document.getElementById("cTamper").checked,
    force_expire_verdict: document.getElementById("cExpire").checked,
    corrupt_signature: document.getElementById("cCorrupt").checked
  };
  const res = await fetch("/api/dispatch", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  const data = await res.json();
  updatePipelineVisual(data.result);
  await refreshState();
}

refreshState();
</script>
</body>
</html>
"""


def start_visual_twin_server(
    db_path: str = "vajra_auth_twin.sqlite",
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = True,
) -> ThreadingHTTPServer:
    runner = TokenHESTwinRunner(db_path=db_path)
    if runner.db.table_counts()["hes_execution_log"] == 0:
        runner.run_t1_to_t6_suite()

    class TwinHTTPHandler(BaseHTTPRequestHandler):
        def _send_json(self, payload: Dict[str, Any], status: int = 200) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            body = self.rfile.read(length).decode("utf-8")
            return json.loads(body) if body else {}

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                raw = DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            elif parsed.path == "/api/state":
                self._send_json(
                    {
                        "signer_mode": runner.signer.mode,
                        "key_id": runner.signer.key_id,
                        "key_thumbprint": runner.signer.key_thumbprint,
                        "db_path": runner.db.db_path,
                        "counts": runner.db.table_counts(),
                    }
                )
            elif parsed.path == "/api/table":
                qs = urllib.parse.parse_qs(parsed.query)
                table_name = qs.get("name", ["hes_execution_log"])[0]
                try:
                    rows = runner.db.get_table_rows(table_name, limit=80)
                    self._send_json({"table": table_name, "rows": rows})
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=400)
            elif parsed.path == "/api/export.csv":
                csv_text = runner.export_execution_log_csv().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header(
                    "Content-Disposition", 'attachment; filename="vajra_hes_execution_log.csv"'
                )
                self.send_header("Content-Length", str(len(csv_text)))
                self.end_headers()
                self.wfile.write(csv_text)
            else:
                self._send_json({"error": "Not found"}, status=404)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            body = self._read_json()
            if parsed.path == "/api/run_vector":
                vec = str(body.get("vector", "T1"))
                try:
                    result = runner.run_single_vector(vec)
                    self._send_json({"result": result})
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=400)
            elif parsed.path == "/api/run_suite":
                results = runner.run_t1_to_t6_suite()
                self._send_json({"results": results})
            elif parsed.path == "/api/reset":
                runner.db.reset_and_seed()
                self._send_json({"status": "reset_ok"})
            elif parsed.path == "/api/dispatch":
                req = CommandRequest(
                    test_case="CUSTOM_INTERACTIVE_RUN",
                    principal_id=str(body.get("principal_id", "amisp-vendor-07")),
                    command_type=str(body.get("command_type", "RemoteReconnect")),
                    target_group=str(body.get("target_group", "FEEDER-N04-SEC2")),
                    target_count=int(body.get("target_count", 100)),
                    change_ticket=str(body.get("change_ticket", "CHG-2026-205")),
                    nonce=str(body.get("nonce", f"nonce-{uuid.uuid4().hex[:8]}")),
                    dpop_proof_jkt=str(body.get("dpop_proof_jkt", "jkt_amisp07_bound_key_9f8a")),
                    access_token_id=body.get("access_token_id") or None,
                    timestamp=time.time(),
                    bypass_gate=bool(body.get("bypass_gate", False)),
                    tamper_after_signing=bool(body.get("tamper_after_signing", False)),
                    force_expire_verdict=bool(body.get("force_expire_verdict", False)),
                    corrupt_signature=bool(body.get("corrupt_signature", False)),
                )
                result = runner.dispatch(req)
                self._send_json({"result": result})
            else:
                self._send_json({"error": "Not found"}, status=404)

    server = ThreadingHTTPServer((host, port), TwinHTTPHandler)
    actual_port = server.server_address[1]
    url = f"http://{host}:{actual_port}/"
    print(f"[VAJRA-GRID] Visual Token + HES Rejection Twin running at: {url}")
    print(f"[VAJRA-GRID] SQLite database persisted at: {os.path.abspath(db_path)}")
    print("[VAJRA-GRID] Press Ctrl+C to stop the server.")
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    return server


if __name__ == "__main__":
    if "--cli" in sys.argv:
        cli_runner = TokenHESTwinRunner(db_path=":memory:")
        for item in cli_runner.run_t1_to_t6_suite():
            print(
                f"{item['test_case']:<28} | Gate={item['gate']['verdict']:<24} | "
                f"HES={item['hes']['hes_decision']:<8} (HTTP {item['final_status']})"
            )
    else:
        srv = start_visual_twin_server(db_path="vajra_auth_twin.sqlite", port=8765, open_browser=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\n[VAJRA-GRID] Shutting down twin server.")
            srv.server_close()
