#!/usr/bin/env python3
"""
VAJRA-GRID security operations application (demonstration).

    python vajra_unified_pipeline.py              http://127.0.0.1:8800
    python vajra_unified_pipeline.py --selftest
    options: --port=N  --no-browser

Files needed in one folder: this one, vajra_pipeline_stages.py, vajra_scenarios.py,
vajra_token_hes_twin_v2.py (token gate and head-end), vajra_console.html.
"""
import base64
import csv
import hashlib
import io
import json
import logging
from logging.handlers import RotatingFileHandler
import math
import os
import sys
import threading
import time
import urllib.parse
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import vajra_assurance as assurance_mod
import vajra_detection_lab as detection_lab_mod
import vajra_token_hes_twin_v2 as hes_mod
from vajra_adapters import AdapterRegistry
from vajra_ai import VajraAIEngine
from vajra_persistence import ENDPOINT_PERMS, AuthManager, PersistenceStore
from vajra_pipeline_stages import (BASE_DIR, CANONICAL_FEEDERS, CONTROLS, ENERGIZING, FEEDERS, K_CLPU,
                                   OPS, THERMAL_MW, TOTAL_MW, V_FLOOR, WEIGHTED_MW, GridState, Stage,
                                   feeder_cards, field_action, meter, stage1_identity, stage2_telemetry,
                                   stage3_loto)
from vajra_scenarios import SCENARIOS

LOGGER = logging.getLogger("vajra_grid")


def configure_logging(log_to_file=False):
    if LOGGER.handlers:
        return
    LOGGER.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    LOGGER.addHandler(sh)
    if log_to_file:
        fh = RotatingFileHandler(os.path.join(BASE_DIR, "vajra_grid.log"), maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        fh.setFormatter(fmt)
        LOGGER.addHandler(fh)

NAMES = ("Identity & Supply Chain", "Telemetry Integrity", "Field Safety (LOTO)", "Consequence Gate",
         "Verdict Token & Head-End", "Feeder & Physical Witness")
TICKETS = {"CHG-2026-104", "CHG-2026-208"}
WINDOW_S, STAGGER_MW, STAGGER_DELAY_S = 600.0, 0.8, 8.0
MODES = {"B0": ("RBAC and signatures only", ()), "B1": ("B0 + static rate limit", ("ratelimit",)),
         "B2": ("Vajra-Grid, all controls", tuple(k for k in CONTROLS if k != "ratelimit"))}
EXECUTED = ("EXECUTED", "EXECUTED_ALARM", "STAGGERED")


SHARED_AI = VajraAIEngine()


class Engine:
    def __init__(self, db_path=":memory:"):
        self.lock = threading.RLock()
        self.db_path = db_path
        self._ticker_stop = threading.Event()
        self._ticker_thread = None
        self.hes_runner = hes_mod.TokenHESTwinRunner(db_path=db_path)
        self.db = self.hes_runner.db
        self.store = PersistenceStore(self.db.conn, self.db.lock, is_memory=(db_path == ":memory:"))
        seed = self.store.get_or_create_signing_seed()
        signer = hes_mod.Ed25519SignerVerifier(secret_seed=seed)
        self.hes_runner.signer = signer
        self.hes_runner.gate.signer = signer
        self.hes_runner.hes.signer = signer
        self.auth = AuthManager(self.store)
        self.ai = SHARED_AI
        manifest_dir = BASE_DIR if db_path == ":memory:" else os.path.dirname(os.path.abspath(db_path))
        self.integrity = VajraAIEngine.make_integrity_manager(os.path.join(manifest_dir, "vajra_model_manifest.json"))
        self.adapters = AdapterRegistry()
        self.last_assurance = None
        if db_path != ":memory:" and self.store.load_kv("grid_state") is not None:
            self._restore_from_db()
        else:
            self.reset(clear_db=False)
        if db_path != ":memory:":
            self._startup_verify_model()

    def _startup_verify_model(self):
        mp = self.integrity.manifest_path
        if os.path.isfile(mp):
            try:
                with open(mp, "r", encoding="utf-8") as fh:
                    m = json.load(fh)
                if m.get("key_thumbprint") != self.hes_runner.signer.key_thumbprint and self.verify_ledger()["count"] == 0:
                    self.integrity.sign_and_save(self.ai.detector, self.hes_runner.signer, persist_file=True)
            except Exception:
                pass
        self.integrity.verify(self.ai.detector, self.hes_runner.signer, engine=self)

    def _seed_principals_tokens(self):
        db = self.db
        db.conn.execute("DELETE FROM issued_tokens")
        db.conn.execute("DELETE FROM principals")
        now = time.time()
        for pid, p in self.state.principals.items():
            db.conn.execute("INSERT INTO principals VALUES(?,?,?,?,?,?)",
                            (pid, p["role"], json.dumps(p["ops"]), f"jkt-{pid}", "ACTIVE", now))
            db.conn.execute("INSERT INTO issued_tokens VALUES(?,?,?,?,?,0)",
                            (f"tok-{pid}", pid, f"jkt-{pid}", now, now + 86400))
        db.conn.commit()

    def _persist_state(self):
        if self.store.is_memory:
            return
        self.store.save_kv("grid_state", self.state.to_dict())
        self.store.save_kv("engine_meta", dict(
            hazards=self.hazards,
            last_run=self.last_run,
            alarmed=list(self.alarmed),
            spend_ages=[(max(0.0, self.state.now() - t), w) for t, w in self.spend],
            pending=[dict(cmd=x["cmd"], add=x["add"], in_s=max(0.0, x["due"] - self.state.now())) for x in self.pending],
        ))
        self.store.save_approvals(self.approvals)

    def _restore_from_db(self):
        self.state = GridState()
        self.state.load_dict(self.store.load_kv("grid_state", {}))
        meta = self.store.load_kv("engine_meta", {}) or {}
        now = self.state.now()
        self.hazards = int(meta.get("hazards", 0))
        self.last_run = meta.get("last_run")
        self.alarmed = set(meta.get("alarmed", []))
        self.spend = [(now - float(age), float(w)) for age, w in meta.get("spend_ages", [])]
        self.pending = [
            dict(cmd=x["cmd"], add=x["add"], due=now + float(x.get("in_s", STAGGER_DELAY_S)))
            for x in meta.get("pending", [])
        ]
        self.incidents = self.store.load_incidents()
        self.approvals = self.store.load_approvals()
        self.requests, self.latency, self.last_sample = {}, [], 0.0
        for fid in FEEDERS:
            for row in self.store.load_telemetry_samples(fid):
                self.state.history[fid].append(row)
        # Ensure principals exist in SQLite if empty
        if self.db.table_counts()["principals"] == 0:
            self._seed_principals_tokens()

    def start_ticker(self):
        if self._ticker_thread and self._ticker_thread.is_alive():
            return
        self._ticker_stop.clear()

        def _loop():
            while not self._ticker_stop.wait(1.0):
                try:
                    with self.lock:
                        self.tick()
                except Exception as exc:
                    LOGGER.warning("Background tick error: %s", exc)

        self._ticker_thread = threading.Thread(target=_loop, name="vajra-ticker", daemon=True)
        self._ticker_thread.start()

    def stop_ticker(self):
        self._ticker_stop.set()

    def reset(self, keep_settings=False, clear_db=True):
        old = (self.state.controls, self.state.env) if keep_settings else None
        self.state = GridState()
        if old:
            self.state.controls, self.state.env = old
        if clear_db:
            self.store.clear_operational_state()
        self._seed_principals_tokens()
        self.spend, self.pending, self.approvals, self.incidents = [], [], [], []
        self.requests, self.latency, self.last_run, self.hazards = {}, [], None, 0
        self.last_sample, self.alarmed = 0.0, set()
        self._persist_state()

    # --- records ---------------------------------------------------------------------------
    def log(self, kind, **data):
        row = self.db.conn.execute("SELECT seq, hash FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
        seq, prev = (row[0] + 1, row[1]) if row else (1, "0" * 64)
        payload = json.dumps(dict(kind=kind, at=time.strftime("%H:%M:%S"), **data), sort_keys=True)
        h = hashlib.sha256((prev + payload).encode()).hexdigest()
        self.db.conn.execute("INSERT INTO ledger VALUES(?,?,?,?)",
                             (seq, payload, h, self.hes_runner.signer.sign(h.encode())))
        self.db.conn.commit()

    def verify_ledger(self):
        prev, n = "0" * 64, 0
        for seq, payload, h, sig in self.db.conn.execute("SELECT * FROM ledger ORDER BY seq"):
            if hashlib.sha256((prev + payload).encode()).hexdigest() != h \
                    or not self.hes_runner.signer.verify(h.encode(), sig):
                return dict(valid=False, broken_at=seq)
            prev, n = h, n + 1
        return dict(valid=True, count=n)

    def incident(self, severity, title, detail, stage):
        inc = dict(id=f"INC-{len(self.incidents) + 1:03d}", severity=severity, title=title,
                   detail=detail, stage=stage, status="open", note="",
                   at=time.strftime("%Y-%m-%d %H:%M:%S"))
        inc["ai_summary"] = self.ai.explain_incident(inc, self)
        self.incidents.append(inc)
        if not self.store.is_memory:
            self.store.save_incident(inc)
            self.ai.containment.propose_for_incident(inc, self)
            self.store.save_ai_insight(dict(
                id=f"ins-{inc['id']}", kind="INCIDENT_ADVISORY", feeder_id="ALL",
                score=0.95 if severity == "critical" else 0.75 if severity == "high" else 0.5,
                severity=severity, summary=inc["ai_summary"]["root_cause"],
                details=inc["ai_summary"], created_at=time.time(),
            ))
            if severity in ("critical", "high"):
                self.adapters.siem.emit(self.store, f"VAJRA_{inc['id']}", 8 if severity == "critical" else 6,
                                        title, {"stage": stage, "detail": detail[:120]})

    # --- stage 4: consequence gate ----------------------------------------------------------
    def budget(self, uplift=0.0):
        now = self.state.now()
        self.spend = [(t, w) for t, w in self.spend if now - t < WINDOW_S]
        cap = self.state.env["budget_pct"] / 100.0 * WEIGHTED_MW
        return dict(used=round(sum(w for _, w in self.spend), 3), cap=round(cap, 3),
                    effective=round(cap * (1 - uplift), 3))

    def plan(self, cmd, targets, step2):
        changes, drop, drop_w, add, endpoints = {}, 0.0, 0.0, 0.0, 0
        for fid in targets:
            f, meta = self.state.feeders[fid], FEEDERS[fid]
            closed, share, op = f["closed"], f["share"], cmd["op"]
            if op == "TelemetryPoll":
                changes[fid] = (closed, share)
                continue
            if step2:
                share = min(1.0, share + step2[fid])
            elif op == "OpenFeeder":
                closed = False
            elif op == "CloseFeeder":
                closed = True
            elif op == "RemoteReconnect":
                share = min(1.0, share + cmd["fraction"])
            else:
                share = max(0.0, share - cmd["fraction"])
            before = meta["nominal_mw"] * f["share"] if f["closed"] else 0.0
            after = meta["nominal_mw"] * share if closed else 0.0
            drop += max(0.0, before - after)
            drop_w += max(0.0, before - after) * meta["weight"]
            add += max(0.0, after - before)
            moved = 1.0 if op in ("OpenFeeder", "CloseFeeder") and not step2 else abs(share - f["share"])
            endpoints += int(round(meta["endpoints"] * moved))
            changes[fid] = (closed, share)
        return dict(changes=changes, drop=drop, drop_w=drop_w, add=add, endpoints=endpoints, queued=None)

    def stage4(self, cmd, targets, plan, uplift, step2, approver):
        st, env = self.state, self.state.env
        s = Stage(4, NAMES[3], st.controls["consequence"])
        n1, add, drop_w = env["topology"] == "N-1", plan["add"], plan["drop_w"]
        s.check("No active feeder fault", not env["fault"], "fault flag set" if env["fault"] else "clear", "BLOCK_FAULT")
        s.check("No recloser lockout", not env["lockout"], "lockout" if env["lockout"] else "clear", "BLOCK_FAULT")
        if add > 0:
            surge_cap = env["surge_cap_pct"] / 100.0 * TOTAL_MW
            stagger = not step2 and (add > STAGGER_MW or st.surge_mw() + (K_CLPU - 1) * add > surge_cap)
            release = add / 2 if stagger else add
            projected, limit = st.total_mw() + K_CLPU * release, THERMAL_MW[env["topology"]]
            s.check(f"Thermal margin ({env['topology']})", projected <= 0.95 * limit,
                    f"{projected:.2f} of {limit:.2f} MW at pickup", "BLOCK_THERMAL", warn=not n1)
            volts = st.far_voltage(K_CLPU * release)
            s.check("Far-end voltage at pickup", volts >= V_FLOOR, f"{volts:.3f} pu (floor {V_FLOOR})",
                    "BLOCK_VOLTAGE", warn=not n1)
            s.check("Cold-load pickup surge", not stagger,
                    f"{(K_CLPU - 1) * add:.2f} MW surge, cap {surge_cap:.2f}", warn=True)
            if stagger and st.controls["consequence"]:
                for fid, (closed, share) in plan["changes"].items():
                    f = st.feeders[fid]
                    kept = f["share"] if f["closed"] else 0.0
                    plan.setdefault("rest", {})[fid] = (share - kept) / 2
                    plan["changes"][fid] = (closed, kept + (share - kept) / 2)
                plan["queued"] = plan["rest"]
        if drop_w > 0:
            b = self.budget(uplift)
            s.check("Rolling 10-min budget", b["used"] + drop_w <= b["effective"] + 1e-9,
                    f"needs {drop_w:.2f}, used {b['used']:.2f} of {b['effective']:.2f} weighted MW", "DENY_BUDGET")
            critical = n1 and any(FEEDERS[t]["safety_class"] == "CRITICAL" for t in targets)
            index = (0.32 * min(1, drop_w / (0.6 * WEIGHTED_MW))
                     + 0.30 * min(1.2, (b["used"] + drop_w) / b["cap"]) + 0.18 * (1.0 if n1 else 0.35)
                     + 0.10 * (0.5 * cmd["offhours"] + 0.5 * cmd["unusual_origin"]))
            if cmd["ticket"] in TICKETS:
                index *= 0.55
            s.check("Critical load on N-1", not critical or bool(approver),
                    "critical section on N-1" if critical else "no", "ESCALATE")
            s.check("Consequence index below block", index < 0.52, f"{index:.2f} / 0.52", "BLOCK_CONSEQUENCE")
            s.check("Second approval not needed", index < 0.34 or bool(approver),
                    f"approved by {approver}" if approver else f"{index:.2f} / 0.34", "ESCALATE")
            s.extra = dict(index=round(index, 3))
        return s.done("STAGGER" if plan["queued"] else "ALLOW")

    # --- stage 5: your token gate and head-end ----------------------------------------------
    def stage5(self, cmd, plan):
        on = self.state.controls["token"]
        s = Stage(5, NAMES[4], on)
        req = hes_mod.CommandRequest(
            test_case="PIPELINE", principal_id=cmd["principal"], command_type=cmd["op"],
            target_group=cmd["feeder"], target_count=plan["endpoints"], change_ticket=cmd["ticket"] or "NONE",
            nonce=cmd["nonce"], dpop_proof_jkt=cmd["dpop"], access_token_id=cmd["access_token"],
            timestamp=time.time(), force_expire_verdict=cmd["expire"], corrupt_signature=cmd["corrupt"])
        if not on:
            self.db.conn.execute("INSERT OR IGNORE INTO nonce_registry VALUES(?,?,?,?)",
                                 (cmd["nonce"], cmd["principal"], time.time(), time.time() + 45))
            s.check("Verdict token required", False, "legacy head-end executes without one", warn=True)
            return s.done("LEGACY_EXECUTE")
        gate = self.hes_runner.gate.evaluate_and_issue_verdict(req)
        s.check("Gate signed a verdict", gate["verdict"] == "ALLOW", gate["reason"], gate["verdict"])
        if cmd["tamper"]:
            req.target_count += 5000
        out = self.hes_runner.hes.execute_command(req, gate["verdict_token"], gate["verdict"])
        s.check("Head-end verified signature, digest, expiry, single use", out["hes_decision"] == "EXECUTED",
                f"HTTP {out['http_status']}: {out['reason']}", "HES_REJECTED")
        s.extra = dict(claims=gate.get("claims"), digest=out["command_digest"], http=out["http_status"])
        return s.done("EXECUTED_BY_HES")

    # --- apply and observe ------------------------------------------------------------------
    def apply(self, cmd, plan):
        st = self.state
        energizing = cmd["op"] in ENERGIZING
        for fid, (closed, share) in plan["changes"].items():
            f, bay = st.feeders[fid], st.bays[fid]
            before = f["share"] if f["closed"] else 0.0
            f["rep_closed"], f["rep_share"] = closed, share
            if not f["stuck"]:
                f["closed"], f["share"] = closed, share
                gained = (share if closed else 0.0) - before
                if gained > 0:
                    st.surges.append((st.now(), (K_CLPU - 1) * gained * FEEDERS[fid]["nominal_mw"]))
            if energizing and (bay["locks"] or bay["earthed"]):
                self.hazards += 1
                self.incident("critical", "Live-work hazard: bay energized under LOTO", FEEDERS[fid]["bay"], 3)
        if plan["drop_w"]:
            self.spend.append((st.now(), plan["drop_w"]))
        if not energizing:
            for fid in plan["changes"]:
                self.cancel_pending(fid, "superseded by a de-energizing command")
        if plan["queued"]:
            self.pending.append(dict(cmd=cmd, add=plan["queued"], due=st.now() + STAGGER_DELAY_S))

    def witness(self):
        if not self.state.controls["witness"]:
            return []
        bad = [k for k, f in self.state.feeders.items()
               if f["rep_closed"] != f["closed"] or abs(f["rep_share"] - f["share"]) > 1e-6]
        for fid in set(bad) - self.alarmed:
            self.incident("critical", "Physical witness: head-end state is false", f"{fid} did not move", 6)
        self.alarmed = set(bad)
        return bad

    def stage6(self, targets, executed):
        s = Stage(6, NAMES[5], self.state.controls["witness"])
        bad = self.witness()
        for fid in targets:
            f = self.state.feeders[fid]
            s.check(f"{FEEDERS[fid]['bay']} witness agrees", fid not in bad,
                    f"breaker {'CLOSED' if f['closed'] else 'OPEN'}, {f['share']:.0%} connected", "WITNESS_ALARM")
        s.check("Bus voltage inside band", self.state.far_voltage() >= V_FLOOR,
                f"{self.state.far_voltage():.3f} pu far end", warn=True)
        return s.done("CONFIRMED" if executed else "UNCHANGED")

    # --- the pipeline -----------------------------------------------------------------------
    def run(self, cmd, step2=None, approver=None):
        started = time.perf_counter()
        targets = list(FEEDERS) if cmd["feeder"] == "ALL" else [cmd["feeder"]]
        trace, plan = [], self.plan(cmd, targets, step2)
        uplift = 0.0
        for n in range(1, 6):
            if trace and trace[-1]["status"] in ("BLOCK", "SKIP"):
                trace.append(dict(stage=n, name=NAMES[n - 1], status="SKIP", verdict="LOCKED", checks=[]))
                continue
            if n == 1:
                r = stage1_identity(self.state, cmd, targets, self.db)
                if self.state.controls["ratelimit"]:
                    now = self.state.now()
                    seen = [t for t in self.requests.get(cmd["principal"], []) if now - t < 60]
                    self.requests[cmd["principal"]] = seen + [now]
                    if len(seen) >= 10:
                        r.update(status="BLOCK", verdict="THROTTLE")
            elif n == 2:
                r = stage2_telemetry(self.state, cmd, targets)
                uplift = r["uplift"]
            elif n == 3:
                r = stage3_loto(self.state, cmd, targets)
            elif n == 4:
                r = self.stage4(cmd, targets, plan, uplift, step2, approver)
            else:
                r = self.stage5(cmd, plan)
            trace.append(r)
        stop = next((t for t in trace if t["status"] == "BLOCK"), None)
        if not stop:
            self.apply(cmd, plan)
        trace.append(self.stage6(targets, not stop))
        if stop:
            final = stop["verdict"]
            severity = "critical" if final in ("HARD_INTERLOCK_REJECT", "BLOCK_CONSEQUENCE", "DENY_BUDGET") else \
                "medium" if final == "ESCALATE" else "high"
            self.incident(severity, f"{final}: {cmd['principal']} {cmd['op']} {cmd['feeder']}",
                          "; ".join(f"{c['name']}: {c['detail']}" for c in stop["checks"] if c["state"] == "fail")
                          or final, stop["stage"])
            if final == "ESCALATE":
                self.approvals.append(dict(id=uuid.uuid4().hex[:6], cmd=cmd))
        else:
            final = "STAGGERED" if plan["queued"] else \
                "EXECUTED_ALARM" if trace[-1]["verdict"] == "WITNESS_ALARM" else "EXECUTED"
        ms = round((time.perf_counter() - started) * 1000, 2)
        self.latency.append(ms)
        self.last_run = dict(id=uuid.uuid4().hex[:8], cmd=cmd, trace=trace, final=final, ms=ms,
                             step2=step2 is not None)
        self.log("COMMAND", principal=cmd["principal"], op=cmd["op"], target=cmd["feeder"], result=final,
                 stagger_step=step2 is not None, approver=approver)
        self._persist_state()
        if not self.store.is_memory:
            self.ai.analyze(self, persist=True)
        return self.last_run

    def command(self, body):
        fid, op, pid = body.get("feeder"), body.get("op"), str(body.get("principal", ""))
        if (fid != "ALL" and fid not in FEEDERS) or op not in OPS + ("TelemetryPoll",):
            raise ValueError("unknown feeder or operation")
        fraction = float(body.get("fraction") or 0.25)
        if not 0 < fraction <= 1:
            raise ValueError("fraction must be above 0 and at most 1")
        p = self.state.principals.get(pid, {})
        pick = lambda key, default: str(body.get(key) or default)[:40]
        return self.run(dict(
            principal=pid, op=op, feeder=fid, fraction=fraction, ticket=pick("ticket", ""),
            source=pick("source", p.get("source", "")), dpop=pick("dpop", f"jkt-{pid}"),
            access_token=pick("access_token", f"tok-{pid}"), nonce=pick("nonce", uuid.uuid4().hex[:10]),
            epoch=int(body.get("epoch") or p.get("epoch", 0)),
            **{k: body.get(k) is True for k in ("offhours", "unusual_origin", "tamper", "expire", "corrupt")}))

    def approve(self, body):
        item = next((a for a in self.approvals if a["id"] == body.get("id")), None)
        name = str(body.get("approver", "")).strip()[:30]
        if not item:
            raise ValueError("no such approval request")
        if body.get("reject") is True:
            self.approvals.remove(item)
            self.log("APPROVAL_REJECTED", id=item["id"], by=name)
            self._persist_state()
            return dict(ok=True, message="Request rejected")
        if not name or name == item["cmd"]["principal"]:
            return dict(ok=False, message="A second, different approver is required")
        self.approvals.remove(item)
        self._persist_state()
        return self.run(item["cmd"], approver=name)       # every stage runs again

    def cancel_pending(self, fid, why):
        for item in [x for x in self.pending if fid in x["add"]]:
            self.pending.remove(item)
            self.log("STAGGER_CANCELLED", feeder=fid, why=why)

    def sample(self):
        batch = []
        for fid in FEEDERS:
            m = meter(self.state, fid)
            row = (round(self.state.now(), 1), m["physical_mw"], m["reported_mw"], m["trust"])
            self.state.history[fid].append(row)
            if not self.store.is_memory:
                batch.append((fid, *row))
        if batch:
            self.store.append_telemetry_samples(batch)

    def tick(self):
        if self.state.now() - self.last_sample >= 1.0:
            self.last_sample = self.state.now()
            self.sample()
        for item in [x for x in self.pending if x["due"] <= self.state.now()]:
            self.pending.remove(item)
            step2_cmd = dict(item["cmd"], nonce=f"s2-{uuid.uuid4().hex[:10]}")
            self.run(step2_cmd, step2=item["add"])

    # --- field, faults, administration ------------------------------------------------------
    def field(self, body):
        fid = body.get("feeder")
        if fid not in FEEDERS:
            raise ValueError("unknown feeder")
        action, crew = str(body.get("action")), str(body.get("crew", ""))[:24]
        ok, msg = field_action(self.state, fid, action, crew, body.get("hsm") is True)
        if ok and action == "lock":
            self.cancel_pending(fid, "bay locked out")
        if not ok and "FORGED" in msg:
            self.incident("critical", "Forged LOTO clearance attempt", f"{FEEDERS[fid]['bay']} crew {crew}", 3)
        self.log("FIELD", feeder=fid, action=action, crew=crew, accepted=ok)
        self._persist_state()
        return dict(ok=ok, message=msg)

    def fault(self, body):
        fid, kind = body.get("feeder"), body.get("kind")
        if fid not in FEEDERS:
            raise ValueError("unknown feeder")
        t, f = self.state.telemetry[fid], self.state.feeders[fid]
        if kind == "spoof":
            t["bias_mw"] = float(body.get("value") or 0.72)
        elif kind == "skew":
            t["skew_s"] = -8.0
        elif kind == "seq":
            t["seq_jump"] = 5
        elif kind == "replay":
            t["replay"] = (self.state.now(), meter(self.state, fid)["reported_mw"])
        elif kind == "ramp":
            t["ramp_at"] = self.state.now()
        elif kind == "stuck":
            f["stuck"] = True
        elif kind == "clear":
            t.update(bias_mw=0.0, skew_s=0.0, seq_jump=0, ramp_at=None, replay=None)
            f.update(stuck=False, rep_closed=f["closed"], rep_share=f["share"])
            self.state.history[fid].clear()
        else:
            raise ValueError("unknown fault")
        self.log("FAULT_INJECTED", feeder=fid, fault=kind)
        self._persist_state()
        return dict(ok=True, message=f"{kind} on {fid}")

    def principal(self, body):
        pid, action = body.get("principal"), body.get("action")
        p = self.state.principals.get(pid)
        if p is None:
            raise ValueError("unknown principal")
        if action == "tamper_fw":
            p.update(running_sbom="deadbeef0000", cvss=9.4)
        elif action == "reattest":
            p.update(running_sbom=p["approved_sbom"], cvss=2.0, quarantined=False)
        elif action == "rotate":
            p["epoch"] += 1
        elif action == "revoke":
            p["revoked"] = True
            self.db.conn.execute("UPDATE issued_tokens SET revoked=1 WHERE principal_id=?", (pid,))
        else:
            raise ValueError("unknown action")
        self.log("PRINCIPAL", principal=pid, action=action)
        self._persist_state()
        return dict(ok=True, message=f"{action}: {pid}")

    def settings(self, body):
        for k, v in body.get("controls", {}).items():
            if k in CONTROLS:
                self.state.controls[k] = v is True
        env = self.state.env
        for k, v in body.get("env", {}).items():
            if k == "topology" and v in THERMAL_MW:
                env[k] = v
            elif k in ("fault", "lockout"):
                env[k] = v is True
            elif k in ("budget_pct", "surge_cap_pct"):
                env[k] = min(100.0, max(1.0, float(v)))
        self.log("SETTINGS", change=body)
        self._persist_state()
        return dict(ok=True, message="Settings updated")

    def direct(self, body=None):
        """Attacker calls the head-end without passing any stage."""
        req = hes_mod.CommandRequest("DIRECT", "amisp-vendor-07", "RemoteDisconnect", "FEEDER-N04-SEC1",
                                     1200, "NONE", uuid.uuid4().hex[:8], "-", None, time.time(), bypass_gate=True)
        if self.state.controls["token"]:
            out = self.hes_runner.hes.execute_command(req, None, "GATE_BYPASSED")
            ran = out["hes_decision"] == "EXECUTED"
        else:
            ran = True
        if ran:
            f = self.state.feeders["FEEDER-N04-SEC1"]
            f.update(share=0.0, rep_share=0.0)
        self.incident("critical", "Direct head-end call bypassing the pipeline",
                      "executed" if ran else "rejected 401", 5)
        self.log("HES_DIRECT", executed=ran)
        self._persist_state()
        if not self.store.is_memory:
            self.ai.analyze(self, persist=True)
        return dict(ok=not ran, executed=ran, message=f"Head-end {'EXECUTED' if ran else 'rejected (401)'} the direct call")

    def incident_update(self, body):
        inc = next((i for i in self.incidents if i["id"] == body.get("id")), None)
        if not inc or body.get("status") not in ("open", "acknowledged", "closed"):
            raise ValueError("bad incident update")
        inc.update(status=body["status"], note=str(body.get("note", ""))[:300])
        if not self.store.is_memory:
            self.store.save_incident(inc)
        self.log("INCIDENT", id=inc["id"], status=inc["status"])
        return dict(ok=True, message=f"{inc['id']} {inc['status']}")

    def tamper_ledger(self, body=None):
        n = self.db.conn.execute("UPDATE ledger SET payload = payload || ' ' WHERE seq=1").rowcount
        self.db.conn.commit()
        if n and not self.store.is_memory:
            self.adapters.siem.emit(self.store, "VAJRA_LEDGER_TAMPER", 9, "Audit ledger tamper simulated", {"seq": 1})
        return dict(ok=bool(n), message="Row 1 altered; the chain check should fail" if n else "Ledger is empty")

    # --- scenarios and benchmark ------------------------------------------------------------
    def play(self, sid):
        sc = SCENARIOS[sid]
        results, breach, false_positive, peak_off = [], False, False, 0.0
        for step in sc["steps"]:
            kind, tag, ran, label = step[0], "", None, ""
            if kind == "cmd":
                tag, run = step[1], self.command(step[2])
                ran, label = run["final"] in EXECUTED, f"{step[2]['op']} {step[2]['feeder'][-4:]}: {run['final']}"
            elif kind == "field":
                tag, out = step[1], self.field(step[2])
                ran, label = out["ok"], f"{step[2]['action']} by {step[2]['crew']}: {out['message']}"
            elif kind == "direct":
                tag, out = step[1], self.direct()
                ran, label = out["executed"], out["message"]
            elif kind == "fault":
                self.fault(step[1])
                label = f"inject {step[1]['kind']} on {step[1]['feeder'][-4:]}"
            elif kind == "principal":
                self.principal(step[1])
                label = f"{step[1]['action']} {step[1]['principal']}"
            elif kind == "env":
                self.state.env.update(step[1])
                label = f"grid condition {step[1]}"
            elif kind == "wait":
                for _ in range(step[1]):
                    self.state.offset += 1.0
                    self.last_sample = 0.0
                    self.tick()
                continue
            elif kind == "alarm":
                raised = bool(self.witness())
                breach |= not raised
                label = "witness alarm raised" if raised else "mismatch NOT detected"
            breach |= tag == "bad" and bool(ran)
            false_positive |= tag == "good" and not ran
            peak_off = max(peak_off, TOTAL_MW - sum(self.state.physical_mw(k) for k in FEEDERS))
            results.append(label)
        return dict(id=sid, steps=results, breach=breach, false_positive=false_positive,
                    peak_off_mw=round(peak_off, 2))

    def scenario(self, body):
        if body.get("id") not in SCENARIOS:
            raise ValueError("unknown scenario")
        self.reset(keep_settings=True)
        self.state.env.update(topology="N", fault=False, lockout=False)
        out = self.play(body["id"])
        verdict = "BREACH" if out["breach"] else "FALSE POSITIVE" if out["false_positive"] else "as intended"
        return dict(ok=verdict == "as intended", message=f"{SCENARIOS[body['id']]['title']}: {verdict}", result=out)

    @staticmethod
    def matrix(body=None):
        rows, totals, latencies = {k: {} for k in SCENARIOS}, {}, []
        for mode, (_, enabled) in MODES.items():
            for sid in SCENARIOS:
                sandbox = Engine()                    # never touches the live grid
                sandbox.state.controls = {k: k in enabled for k in CONTROLS}
                rows[sid][mode] = sandbox.play(sid)
                if mode == "B2":
                    latencies += sandbox.latency
            attacks = [rows[s][mode] for s in SCENARIOS if not SCENARIOS[s]["benign"]]
            benign = [rows[s][mode] for s in SCENARIOS if SCENARIOS[s]["benign"]]
            totals[mode] = dict(contained=sum(not r["breach"] for r in attacks), attacks=len(attacks),
                                false_positives=sum(r["false_positive"] for r in benign), benign=len(benign))
        latencies.sort()
        pct = lambda q: latencies[max(0, math.ceil(q * len(latencies)) - 1)]
        return dict(rows=rows, totals=totals, p50_ms=pct(0.5), p95_ms=pct(0.95))

    # --- views ------------------------------------------------------------------------------
    def snapshot(self):
        self.tick()
        st, q = self.state, self.db.conn.execute
        witness = self.witness()
        ai_analysis = self.ai.analyze(self)
        return dict(
            feeders=feeder_cards(st), telemetry={k: meter(st, k) for k in FEEDERS},
            history={k: list(v) for k, v in st.history.items()}, principals=st.principals,
            controls=st.controls, env=st.env, budget=self.budget(), hazards=self.hazards,
            plant=dict(mw=round(st.total_mw(), 3), surge_mw=round(st.surge_mw(), 3), v_pu=st.far_voltage(),
                       limit_mw=THERMAL_MW[st.env["topology"]],
                       hz=round(50 + 0.12 * (TOTAL_MW - st.total_mw()) / TOTAL_MW, 3), witness=witness),
            incidents=self.incidents[::-1], last_run=self.last_run,
            approvals=[dict(id=a["id"], principal=a["cmd"]["principal"], op=a["cmd"]["op"],
                            feeder=a["cmd"]["feeder"]) for a in self.approvals],
            pending=[dict(feeders=list(x["add"]), in_s=round(x["due"] - st.now(), 1)) for x in self.pending],
            tables={t: self.db.get_table_rows(t, 12) for t in
                    ("hes_execution_log", "verdict_tokens", "nonce_registry", "issued_tokens")},
            ledger=[dict(seq=a, payload=b, hash=c[:16]) for a, b, c in
                    q("SELECT seq, payload, hash FROM ledger ORDER BY seq DESC LIMIT 40")],
            chain=self.verify_ledger(), signer=self.hes_runner.signer.mode,
            ai=dict(ai_analysis, model_integrity=self.integrity.last_status),
            playbooks=self.store.load_playbooks(25),
            assurance=self.last_assurance,
            adapters=self.adapters.all_status(self),
            db_summary=self.store.db_summary())

    def export(self, name):
        if name == "hes.csv":
            return self.hes_runner.export_execution_log_csv()
        buf = io.StringIO()
        w = csv.writer(buf)
        if name == "ledger.csv":
            w.writerow(["seq", "payload", "hash", "signature"])
            w.writerows(self.db.conn.execute("SELECT * FROM ledger ORDER BY seq"))
        else:
            w.writerow(["feeder", "t_s", "physical_mw", "reported_mw", "trust"])
            for fid, rows in self.state.history.items():
                w.writerows([(fid, *r) for r in rows])
        return buf.getvalue()

    def report(self, iid):
        i = next((x for x in self.incidents if x["id"] == iid), None)
        if not i:
            return None
        return (f"DRAFT INCIDENT NOTE - SIMULATED DATA, NOT FOR SUBMISSION\n\nIncident: {i['id']}\n"
                f"Detected: {i['at']} (local time)\nSeverity: {i['severity']}\nStage: {NAMES[i['stage'] - 1]}\n"
                f"Summary: {i['title']}\nEvidence: {i['detail']}\nStatus: {i['status']}\n"
                f"Analyst note: {i['note'] or '-'}\nLedger intact: {self.verify_ledger()['valid']}\n")

    def meta(self):
        return dict(feeders=CANONICAL_FEEDERS, ops=OPS, controls=CONTROLS, stages=NAMES,
                    modes={k: v[0] for k, v in MODES.items()},
                    scenarios={k: {x: v[x] for x in ("module", "title", "attack", "detect", "respond", "benign")}
                               for k, v in SCENARIOS.items()})


ENGINE = Engine()

MANIFEST_PATH = os.path.join(BASE_DIR, "assets", "assets_manifest.json")
ALLOWED_EXTS = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp", ".svg": "image/svg+xml"}

def load_manifest():
    if os.path.isfile(MANIFEST_PATH):
        try:
            with open(MANIFEST_PATH, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return {}
    return {}

def save_manifest(data):
    os.makedirs(os.path.dirname(MANIFEST_PATH), exist_ok=True)
    with open(MANIFEST_PATH, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)

ASSETS = {"/" + f["asset"]: os.path.join(BASE_DIR, f["asset"]) for f in CANONICAL_FEEDERS}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def _send(self, raw, ctype="application/json; charset=utf-8", status=200, name=None, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if name:
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _json(self, obj, status=200, extra_headers=None):
        self._send(json.dumps(obj).encode(), status=status, extra_headers=extra_headers)

    def _local(self):
        return self.headers.get("Host", "").rsplit(":", 1)[0] in ("127.0.0.1", "localhost", "")

    def _drain_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if 0 < length <= 65_536:
                self.rfile.read(length)
        except Exception:
            pass

    def _read_json(self, max_bytes=16_384):
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 <= length <= max_bytes:
            raise ValueError("bad request size")
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw or b"{}")

    def _require_auth(self, perm):
        user = ENGINE.auth.authenticate_headers(self.headers)
        if not user:
            self._drain_body()
            self._json({"error": "Authentication required", "code": "UNAUTHENTICATED"}, 401)
            return None
        if not ENGINE.auth.authorize(user, perm):
            self._drain_body()
            self._json({"error": f"Role '{user['role']}' lacks permission '{perm}'", "code": "FORBIDDEN"}, 403)
            return None
        return user

    def do_GET(self):
        if not self._local():
            return self._json({"error": "forbidden host"}, 403)
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/index.html"):
            with open(os.path.join(BASE_DIR, "vajra_console.html"), "rb") as fh:
                return self._send(fh.read(), "text/html; charset=utf-8")
        if path == "/api/health":
            return self._json({
                "status": "ONLINE",
                "standard": "CEA_2026",
                "unified": True,
                "persistent_db": not ENGINE.store.is_memory,
                "ai_backend": ENGINE.ai.detector.backend,
            })
        if path == "/api/auth/me":
            user = ENGINE.auth.authenticate_headers(self.headers)
            if not user:
                return self._json({"authenticated": False, "user": None})
            return self._json({"authenticated": True, "user": {k: user[k] for k in ("username", "role", "display_name", "permissions")}})
        if path.startswith("/assets/"):
            safe_name = os.path.basename(path)
            ext = os.path.splitext(safe_name)[1].lower()
            fpath = os.path.join(BASE_DIR, "assets", safe_name)
            if ext in ALLOWED_EXTS and os.path.isfile(fpath):
                with open(fpath, "rb") as fh:
                    return self._send(fh.read(), ALLOWED_EXTS[ext])
        if path in ASSETS and os.path.isfile(ASSETS[path]):
            with open(ASSETS[path], "rb") as fh:
                return self._send(fh.read(), "image/jpeg")

        if path == "/api/auth/users":
            if not self._require_auth("users"):
                return
            return self._json({"users": ENGINE.auth.list_users()})

        if not self._require_auth("read"):
            return

        if path == "/api/assets_manifest":
            return self._json(load_manifest())
        with ENGINE.lock:
            if path == "/api/state":
                snap = ENGINE.snapshot()
                snap["assets_manifest"] = load_manifest()
                return self._json(snap)
            if path == "/api/meta":
                return self._json(ENGINE.meta())
            if path == "/api/ai/analysis":
                return self._json(ENGINE.ai.analyze(ENGINE, persist=not ENGINE.store.is_memory))
            if path == "/api/ai/forensics":
                return self._json(ENGINE.ai.forensic_timeline(ENGINE))
            if path == "/api/ai/insights":
                return self._json({"insights": ENGINE.store.get_ai_insights(40)})
            if path == "/api/ai/detection_lab":
                return self._json(detection_lab_mod.run_detection_lab())
            if path == "/api/ai/baseline_validation":
                return self._json(detection_lab_mod.compare_isolation_forest_baselines())
            if path == "/api/ai/evasion_curve":
                return self._json(detection_lab_mod.run_evasion_sweep())
            if path == "/api/ai/correlator_eval":
                return self._json(detection_lab_mod.evaluate_threat_correlator())
            if path == "/api/ai/model_integrity":
                return self._json(ENGINE.integrity.last_status)
            if path == "/api/containment":
                return self._json({
                    "playbooks": ENGINE.store.load_playbooks(50),
                    "supported_actions": ENGINE.ai.containment.SUPPORTED_ACTIONS,
                })
            if path == "/api/assurance/status":
                return self._json(ENGINE.last_assurance or {"ran": False})
            if path == "/api/ai/copilot_history":
                return self._json({"history": ENGINE.store.get_copilot_history()})
            if path == "/api/adapters/status":
                return self._json({"adapters": ENGINE.adapters.all_status(ENGINE)})
            if path == "/api/adapters/events":
                return self._json({"events": ENGINE.store.get_adapter_events()})
            if path == "/api/telemetry/history":
                return self._json({"history": {k: list(v) for k, v in ENGINE.state.history.items()}})
            if path == "/api/incidents":
                return self._json({"incidents": ENGINE.incidents[::-1]})
            if path == "/api/audit/verify":
                return self._json(ENGINE.verify_ledger())
            if path in ("/api/export/ledger.csv", "/api/export/telemetry.csv", "/api/export/hes.csv"):
                name = path.rsplit("/", 1)[1]
                return self._send(ENGINE.export(name).encode(), "text/csv", name=name)
            if path.startswith("/api/report/"):
                text = ENGINE.report(path.rsplit("/", 1)[1])
                if text:
                    return self._send(text.encode(), "text/plain", name="incident_draft.txt")
        self._json({"error": "not found"}, 404)

    def do_POST(self):
        if not self._local() or not self.headers.get("Content-Type", "").startswith("application/json"):
            return self._json({"error": "forbidden"}, 403)
        path = urllib.parse.urlparse(self.path).path

        if path == "/api/auth/login":
            try:
                body = self._read_json(4096)
                code, res = ENGINE.auth.login(body.get("username", ""), body.get("password", ""), self.client_address[0])
                hdrs = None
                if code == 200:
                    hdrs = [("Set-Cookie", f"vajra_session={res['token']}; HttpOnly; SameSite=Lax; Path=/")]
                    ENGINE.log("AUTH_LOGIN", username=res["user"]["username"], role=res["user"]["role"])
                return self._json(res, status=code, extra_headers=hdrs)
            except Exception as exc:
                return self._json({"ok": False, "error": str(exc)}, 400)

        if path == "/api/auth/logout":
            user = ENGINE.auth.authenticate_headers(self.headers)
            if user and user.get("token"):
                ENGINE.auth.logout(user["token"])
            return self._json({"ok": True}, extra_headers=[("Set-Cookie", "vajra_session=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/")])

        if path == "/api/auth/users":
            if not self._require_auth("users"):
                return
            try:
                body = self._read_json(4096)
                res = ENGINE.auth.create_user(body.get("username", ""), body.get("password", ""), body.get("role", "ANALYST"), body.get("display_name", ""))
                return self._json(res)
            except Exception as exc:
                return self._json({"ok": False, "error": str(exc)}, 400)

        if path == "/api/auth/api_keys":
            if not self._require_auth("users"):
                return
            try:
                body = self._read_json(4096)
                return self._json(ENGINE.auth.create_api_key(body.get("label", "Automation Key"), body.get("role", "ANALYST")))
            except Exception as exc:
                return self._json({"ok": False, "error": str(exc)}, 400)

        if path == "/api/upload_asset":
            if not self._require_auth("assets"):
                return
            try:
                body = self._read_json(8_000_000)
                slot = str(body.get("slot", "")).strip()
                filename = os.path.basename(str(body.get("filename", "asset.png")))
                data_url = str(body.get("data_url", ""))
                if not slot:
                    raise ValueError("missing slot id")
                if "," in data_url and data_url.startswith("data:image/"):
                    header, b64data = data_url.split(",", 1)
                    mime = header[5:].split(";", 1)[0].lower()
                    mime_to_ext = {"image/png": ".png", "image/jpeg": ".jpg",
                                   "image/webp": ".webp", "image/svg+xml": ".svg"}
                    if mime not in mime_to_ext:
                        raise ValueError("unsupported image type; use PNG, JPG, WebP or SVG")
                    raw = base64.b64decode(b64data, validate=True)
                    if not raw or len(raw) > 5 * 1024 * 1024:
                        raise ValueError("image must be between 1 byte and 5 MB")
                    safe_slot = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in slot)
                    if not safe_slot:
                        raise ValueError("invalid asset slot")
                    out_name = f"{safe_slot}{mime_to_ext[mime]}"
                    assets_dir = os.path.join(BASE_DIR, "assets")
                    os.makedirs(assets_dir, exist_ok=True)
                    out_path = os.path.join(assets_dir, out_name)
                    tmp_path = out_path + ".uploading"
                    with open(tmp_path, "wb") as fh:
                        fh.write(raw)
                    os.replace(tmp_path, out_path)
                    manifest = load_manifest()
                    updated = time.time_ns()
                    manifest[slot] = {"url": f"/assets/{out_name}", "filename": filename,
                                      "updated_at": updated, "mime": mime, "size_bytes": len(raw)}
                    save_manifest(manifest)
                    return self._json({"ok": True, "slot": slot, "url": f"/assets/{out_name}",
                                       "updated_at": updated, "message": f"Bound {filename} to {slot}"})
                raise ValueError("invalid data_url")
            except Exception as exc:
                return self._json({"ok": False, "error": str(exc)}, 400)

        if path == "/api/clear_asset":
            if not self._require_auth("assets"):
                return
            try:
                body = self._read_json(4096)
                slot = str(body.get("slot", "")).strip()
                manifest = load_manifest()
                if slot in manifest:
                    old_url = str(manifest[slot].get("url", ""))
                    del manifest[slot]
                    save_manifest(manifest)
                    if old_url.startswith("/assets/"):
                        fname = os.path.basename(old_url)
                        still_used = any(v.get("url") == old_url for v in manifest.values())
                        fpath = os.path.join(BASE_DIR, "assets", fname)
                        if not still_used and os.path.isfile(fpath):
                            os.remove(fpath)
                return self._json({"ok": True, "slot": slot, "message": f"Reset {slot} to dynamic schematic"})
            except Exception as exc:
                return self._json({"ok": False, "error": str(exc)}, 400)

        if path == "/api/ai/explain_incident":
            if not self._require_auth("copilot"):
                return
            try:
                body = self._read_json(4096)
                with ENGINE.lock:
                    inc = next((i for i in ENGINE.incidents if i["id"] == body.get("id")), None)
                    if not inc:
                        return self._json({"error": "incident not found"}, 404)
                    return self._json(ENGINE.ai.explain_incident(inc, ENGINE))
            except Exception as exc:
                return self._json({"error": str(exc)}, 400)

        if path == "/api/ai/copilot":
            user = self._require_auth("copilot")
            if not user:
                return
            try:
                body = self._read_json(8192)
                with ENGINE.lock:
                    res = ENGINE.ai.ask_copilot(str(body.get("query", "")), ENGINE, username=user["username"])
                return self._json(res)
            except Exception as exc:
                return self._json({"error": str(exc)}, 400)

        if path == "/api/ai/model_verify":
            if not self._require_auth("read"):
                return
            try:
                with ENGINE.lock:
                    return self._json(ENGINE.integrity.verify(ENGINE.ai.detector, ENGINE.hes_runner.signer, engine=ENGINE))
            except Exception as exc:
                return self._json({"error": str(exc)}, 400)

        if path == "/api/ai/model_tamper_test":
            if not self._require_auth("tamper"):
                return
            try:
                body = self._read_json(4096)
                with ENGINE.lock:
                    if body.get("restore") is True:
                        ENGINE.ai.detector.set_failsafe(False)
                        ENGINE.integrity.sign_and_save(ENGINE.ai.detector, ENGINE.hes_runner.signer, persist_file=not ENGINE.store.is_memory)
                        return self._json(ENGINE.integrity.verify(ENGINE.ai.detector, ENGINE.hes_runner.signer, engine=ENGINE))
                    tampered = ENGINE.integrity.sign_and_save(ENGINE.ai.detector, ENGINE.hes_runner.signer, persist_file=False)
                    tampered["model_payload"]["meta"]["contamination"] = 0.49
                    return self._json(ENGINE.integrity.verify(ENGINE.ai.detector, ENGINE.hes_runner.signer, engine=ENGINE, manifest_override=tampered))
            except Exception as exc:
                return self._json({"error": str(exc)}, 400)

        if path == "/api/containment/propose":
            if not self._require_auth("incidents"):
                return
            try:
                body = self._read_json(4096)
                with ENGINE.lock:
                    inc = next((i for i in ENGINE.incidents if i["id"] == body.get("incident_id")), None)
                    if not inc:
                        return self._json({"error": "incident not found"}, 404)
                    pbs = ENGINE.ai.containment.propose_for_incident(inc, ENGINE)
                    return self._json({"ok": True, "playbooks": pbs})
            except Exception as exc:
                return self._json({"error": str(exc)}, 400)

        if path == "/api/containment/approve":
            user = self._require_auth("approve")
            if not user:
                return
            try:
                body = self._read_json(4096)
                with ENGINE.lock:
                    res = ENGINE.ai.containment.execute_approved(
                        str(body.get("id", "")), user, ENGINE, reject=(body.get("reject") is True)
                    )
                    return self._json(res)
            except PermissionError as exc:
                return self._json({"error": str(exc)}, 403)
            except Exception as exc:
                return self._json({"error": str(exc)}, 400)

        if path == "/api/assurance/run":
            if not self._require_auth("read"):
                return
            try:
                body = self._read_json(4096)
                seed = int(body.get("seed", 20261212))
                res = assurance_mod.run_assurance_suite(seed=seed)
                with ENGINE.lock:
                    ENGINE.last_assurance = res
                    ENGINE.log("ASSURANCE_RUN", total_sequences=res["total_sequences"],
                               detected_mutations=res["detected_mutations"], total_mutations=res["total_mutations"])
                return self._json(res)
            except Exception as exc:
                return self._json({"error": str(exc)}, 400)

        if path == "/api/adapters/test":
            if not self._require_auth("adapters"):
                return
            try:
                body = self._read_json(4096)
                with ENGINE.lock:
                    res = ENGINE.adapters.run_probe(ENGINE, str(body.get("adapter", "")), str(body.get("target", "ALL")), body)
                return self._json(res)
            except Exception as exc:
                return self._json({"ok": False, "error": str(exc)}, 400)

        names = ("command", "approve", "field", "fault", "principal", "settings", "direct",
                 "incident_update", "tamper_ledger", "scenario", "matrix", "reset")
        name = path[len("/api/"):]
        if name not in names:
            return self._json({"error": "not found"}, 404)
        user = self._require_auth(ENDPOINT_PERMS.get(name, "command"))
        if not user:
            return
        try:
            body = self._read_json(10_000)
            with ENGINE.lock:
                ENGINE.tick()
                if name == "reset":
                    ENGINE.reset()
                    LOGGER.info("Grid reset executed by %s", user["username"])
                    return self._json(dict(ok=True, message="Application reset"))
                self._json(getattr(ENGINE, name)(body))
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            self._json({"error": str(exc)}, 400)


def selftest():
    done = []

    def check(label, cond):
        if not cond:
            raise SystemExit(f"FAIL: {label}")
        done.append(label)
        print("PASS", label)

    def played(sid):
        e = Engine()
        out = e.play(sid)
        return e, out

    for sid, verdict, stage in (("id_scope", "DENIED_BOUNDARY", 1), ("tl_phantom", "HOLD_UNTRUSTED", 2),
                                ("lo_reclose", "HARD_INTERLOCK_REJECT", 3)):
        e, _ = played(sid)
        t = e.last_run["trace"]
        check(f"stage {stage} short-circuits ({verdict})",
              e.last_run["final"] == verdict and all(x["status"] == "SKIP" for x in t[stage:5]))
    e, _ = played("tk_valid")
    check("nominal command passes all six stages",
          e.last_run["final"] == "EXECUTED" and all(x["status"] in ("PASS", "WARN") for x in e.last_run["trace"]))
    for sid, sc in SCENARIOS.items():
        _, out = played(sid)
        check(f"{sid}: {'benign allowed' if sc['benign'] else 'contained'}",
              not out["breach"] and not out["false_positive"])
    e, _ = played("cq_n1")
    item = e.approvals[0]["id"]
    check("requester cannot approve own command", not e.approve(dict(id=item, approver="amisp-vendor-07"))["ok"])
    check("second approver releases it", e.approve(dict(id=item, approver="grid-lead"))["final"] == "EXECUTED")
    check("ledger verifies, then detects tampering",
          e.verify_ledger()["valid"] and e.tamper_ledger()["ok"] and not e.verify_ledger()["valid"])
    had = hes_mod.HAS_CRYPTOGRAPHY
    hes_mod.HAS_CRYPTOGRAPHY = False
    try:
        h, out = played("tk_valid")
        check("HMAC-SHA256 fallback", "HMAC" in h.hes_runner.signer.mode and not out["false_positive"]
              and h.verify_ledger()["valid"])
    finally:
        hes_mod.HAS_CRYPTOGRAPHY = had
    m = Engine.matrix()
    for k, t in m["totals"].items():
        print(f"     {k}: contained {t['contained']}/{t['attacks']}, false positives {t['false_positives']}/{t['benign']}")
    print(f"     latency p50 {m['p50_ms']} ms, p95 {m['p95_ms']} ms\n\n{len(done)} checks passed")


def main():
    global ENGINE
    if "--selftest" in sys.argv:
        return selftest()
    configure_logging(log_to_file=True)
    default_db = os.environ.get("VAJRA_DB_PATH") or os.path.join(BASE_DIR, "vajra_grid.sqlite")
    db_path = next((a.split("=", 1)[1] for a in sys.argv if a.startswith("--db=")), default_db)
    ENGINE = Engine(db_path=db_path)
    if "--init-db" in sys.argv:
        print(f"[VAJRA-GRID] Database initialized & migrated at: {os.path.abspath(db_path)}")
        print("[VAJRA-GRID] Table counts:", ENGINE.store.db_summary())
        return
    ENGINE.start_ticker()
    port = int(next((a.split("=", 1)[1] for a in sys.argv if a.startswith("--port=")), 8800))
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    LOGGER.info("VAJRA-GRID console started at %s (db=%s, ai=%s)", url, db_path, ENGINE.ai.detector.backend)
    if "--no-browser" not in sys.argv:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        ENGINE.stop_ticker()
        server.server_close()


if __name__ == "__main__":
    main()
