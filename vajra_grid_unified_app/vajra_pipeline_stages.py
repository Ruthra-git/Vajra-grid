#!/usr/bin/env python3
"""Shared grid state, feeder physics and pipeline stages 1-3. All grid data is synthetic."""
import math
import os
import time
from collections import deque

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

_COLS = ("feeder", "zone", "meter", "bay", "line", "nominal_mw", "endpoints", "safety_class",
         "weight", "km", "asset")
CANONICAL_FEEDERS = [dict(zip(_COLS, r)) for r in (
    ("FEEDER-N04-SEC1", "ZONE-NORTH", "MTR-FD1-01", "BAY-11KV-N1", "North Ring Incomer CB-101",
     1.85, 1200, "STANDARD", 1.00, 1.4, "assets/transformer_substation.jpg"),
    ("FEEDER-N04-SEC2", "ZONE-EAST", "MTR-FD1-02", "BAY-11KV-E2", "East Market Tie ISO-204",
     1.42, 1100, "STANDARD", 1.00, 1.8, "assets/smart_meter_ami.jpg"),
    ("FEEDER-N04-SEC3", "ZONE-SOUTH", "MTR-FD1-03", "BAY-11KV-S3", "South Cold-Storage TR-3",
     1.68, 1000, "ESSENTIAL", 1.25, 2.2, "assets/field_lineman.jpg"),
    ("FEEDER-N04-SEC4", "ZONE-WEST", "MTR-FD1-04", "BAY-11KV-W4", "West Water-Works Pump Cable",
     1.15, 900, "CRITICAL", 1.50, 1.6, "assets/scada_control.jpg"),
)]
FEEDERS = {f["feeder"]: f for f in CANONICAL_FEEDERS}
TOTAL_MW = sum(f["nominal_mw"] for f in CANONICAL_FEEDERS)
WEIGHTED_MW = sum(f["nominal_mw"] * f["weight"] for f in CANONICAL_FEEDERS)
ZONES = [f["zone"] for f in CANONICAL_FEEDERS]

OPS = ("OpenFeeder", "CloseFeeder", "RemoteDisconnect", "RemoteReconnect", "LoadLimitSet")
ENERGIZING = ("CloseFeeder", "RemoteReconnect")

CVSS_CEILING, SKEW_LIMIT_S, SEQ_GAP_LIMIT = 5.0, 2.5, 1
RESIDUAL_PCT, DRIFT_PCT, DRIFT_SAMPLES, TRUST_FLOOR = 8.5, 3.0, 3, 0.65
THERMAL_MW = {"N": 6.5, "N-1": 4.55}
K_CLPU, TAU_CLPU_S, V_FLOOR = 2.45, 22.0, 0.92

CONTROLS = {"supplychain": "Firmware SBOM / CVSS gate", "telemetry": "Telemetry integrity",
            "loto": "LOTO interlock", "consequence": "Consequence gate",
            "token": "Verdict token at head-end", "witness": "Physical witness",
            "ratelimit": "Static rate limit (baseline B1)"}


def _p(role, source, zones, ops, epoch, sbom, cvss):
    return dict(role=role, source=source, zones=list(zones), ops=list(ops), epoch=epoch,
                approved_sbom=sbom, running_sbom=sbom, cvss=cvss, quarantined=False, revoked=False)


def default_principals():
    return {
        "amisp-vendor-07": _p("AMISP head-end", "AMI-HES", ZONES,
                              ("RemoteDisconnect", "RemoteReconnect", "LoadLimitSet"), 14, "9f84c2a1e7b0", 2.1),
        "der-aggregator-02": _p("DER aggregator", "DER-VPP", ["ZONE-SOUTH"],
                                ("LoadLimitSet", "RemoteReconnect"), 9, "4d19b8c3a502", 3.4),
        "prosumer-gw-03": _p("Telemetry publisher", "EDGE-GW", ["ZONE-WEST"], ("TelemetryPoll",),
                             5, "7e31f0d92c44", 1.8),
        "scada-dispatch": _p("OT dispatcher", "OT-SCADA", ZONES, OPS, 7, "a1c9e5b20f77", 1.2),
    }


class GridState:
    def __init__(self):
        self.offset = 0.0
        self.controls = {k: k != "ratelimit" for k in CONTROLS}
        self.env = dict(topology="N", fault=False, lockout=False, budget_pct=40.0, surge_cap_pct=28.0)
        self.principals = default_principals()
        self.feeders = {k: dict(closed=True, share=1.0, rep_closed=True, rep_share=1.0, stuck=False)
                        for k in FEEDERS}
        self.telemetry = {k: dict(bias_mw=0.0, skew_s=0.0, seq_jump=0, ramp_at=None, replay=None)
                          for k in FEEDERS}
        self.history = {k: deque(maxlen=120) for k in FEEDERS}
        self.bays = {k: dict(locks=[], earthed=False) for k in FEEDERS}
        self.surges = []                       # (start time, extra MW)

    def now(self):
        return time.monotonic() + self.offset

    def physical_mw(self, fid):
        f = self.feeders[fid]
        return FEEDERS[fid]["nominal_mw"] * f["share"] if f["closed"] else 0.0

    def surge_mw(self):
        now = self.now()
        self.surges = [(t, e) for t, e in self.surges if now - t < 6 * TAU_CLPU_S]
        return sum(e * math.exp(-(now - t) / TAU_CLPU_S) for t, e in self.surges)

    def total_mw(self):
        return sum(self.physical_mw(k) for k in FEEDERS) + self.surge_mw()

    def far_voltage(self, extra_mw=0.0):
        """Radial voltage drop across the four cascaded sections (from the consequence twin)."""
        z = 1.48 if self.env["topology"] == "N-1" else 1.0
        flows = [self.physical_mw(k) for k in FEEDERS]
        extra = (self.surge_mw() + extra_mw) / len(flows)
        v = 1.015
        for i, f in enumerate(CANONICAL_FEEDERS):
            p = sum(x + extra for x in flows[i:]) * 1000.0
            v -= (p * 0.24 + p * 0.426 * 0.31) * f["km"] * z / 1000.0 / 121.0
        return round(v, 4)

    def to_dict(self):
        now = self.now()
        tel = {}
        for k, v in self.telemetry.items():
            d = dict(v)
            if d.get("ramp_at") is not None:
                d["ramp_age_s"] = max(0.0, now - d["ramp_at"])
                d["ramp_at"] = None
            if d.get("replay") is not None:
                at, val = d["replay"]
                d["replay_age_s"] = max(0.0, now - at)
                d["replay_val"] = val
                d["replay"] = None
            tel[k] = d
        return dict(
            controls=self.controls,
            env=self.env,
            principals=self.principals,
            feeders=self.feeders,
            telemetry=tel,
            bays=self.bays,
        )

    def load_dict(self, data):
        if not isinstance(data, dict):
            return
        if "controls" in data:
            for k in CONTROLS:
                if k in data["controls"]:
                    self.controls[k] = bool(data["controls"][k])
        if "env" in data:
            self.env.update(data["env"])
        if "principals" in data:
            self.principals = data["principals"]
        if "feeders" in data:
            for k in FEEDERS:
                if k in data["feeders"]:
                    self.feeders[k].update(data["feeders"][k])
        if "bays" in data:
            for k in FEEDERS:
                if k in data["bays"]:
                    self.bays[k] = data["bays"][k]
        if "telemetry" in data:
            now = self.now()
            for k in FEEDERS:
                if k in data["telemetry"]:
                    d = dict(data["telemetry"][k])
                    if "ramp_age_s" in d:
                        d["ramp_at"] = now - float(d.pop("ramp_age_s"))
                    if "replay_age_s" in d:
                        d["replay"] = (now - float(d.pop("replay_age_s")), float(d.pop("replay_val", 0.0)))
                    self.telemetry[k].update(d)


def meter(state, fid):
    """Reported vs independently measured load. 'physical' is the witness sensor in this model."""
    t, f = state.telemetry[fid], state.feeders[fid]
    nominal, phys = FEEDERS[fid]["nominal_mw"], state.physical_mw(fid)
    rep = nominal * f["rep_share"] if f["rep_closed"] else 0.0
    skew, seq = t["skew_s"], t["seq_jump"]
    if t["replay"]:
        at, value = t["replay"]
        rep, skew, seq = value, -(state.now() - at), int(state.now() - at)
    if t["ramp_at"] is not None:
        rep += min(1.2, 0.02 * (state.now() - t["ramp_at"]))
    rep += t["bias_mw"]
    residual = rep - phys
    pct = 100.0 * abs(residual) / nominal
    recent = [abs(h[2] - h[1]) * 100.0 / nominal for h in list(state.history[fid])[-DRIFT_SAMPLES:]]
    drift = len(recent) == DRIFT_SAMPLES and min(recent) > DRIFT_PCT
    ack = f["rep_closed"] == f["closed"]
    trust = 1.0 - min(0.45, abs(skew) / 12.0 + (0.2 if abs(seq) > SEQ_GAP_LIMIT else 0.0))
    trust -= min(0.55, pct / 22.0) + (0.35 if drift else 0.0) + (0.45 if not ack else 0.0)
    tests = [("Sequence continuity", abs(seq) <= SEQ_GAP_LIMIT, f"jump {seq}"),
             ("Clock skew", abs(skew) <= SKEW_LIMIT_S, f"{skew:+.1f} s (limit {SKEW_LIMIT_S})"),
             ("Physics residual", pct <= RESIDUAL_PCT, f"{residual:+.2f} MW ({pct:.1f}%)"),
             ("Sustained drift", not drift, f"over {DRIFT_PCT}% for {DRIFT_SAMPLES} samples" if drift else "none"),
             ("Command acknowledgement", ack, "matches breaker" if ack else "head-end state differs from breaker")]
    trust = round(max(0.0, trust), 2)
    return dict(meter=FEEDERS[fid]["meter"], physical_mw=round(phys, 3), reported_mw=round(rep, 3),
                residual_mw=round(residual, 3), skew_s=round(skew, 1), seq_jump=seq, trust=trust,
                tests=tests, trusted=trust >= TRUST_FLOOR and all(x[1] for x in tests))


class Stage:
    """Collects the individual checks of one stage so the console can reveal them one by one."""

    def __init__(self, n, name, enforced=True):
        self.n, self.name, self.enforced, self.checks, self.verdict = n, name, enforced, [], None
        self.extra = {}

    def check(self, label, ok, detail="", verdict="BLOCKED", warn=False):
        self.checks.append(dict(name=label, state="ok" if ok else "warn" if warn else "fail", detail=detail))
        if not ok and not warn and self.verdict is None:
            self.verdict = verdict
        return ok

    def done(self, passed="PASS"):
        failed = self.verdict is not None
        if failed and not self.enforced:
            status, verdict = "BYPASS", f"{self.verdict} (not enforced)"
        elif failed:
            status, verdict = "BLOCK", self.verdict
        else:
            status = "WARN" if any(c["state"] == "warn" for c in self.checks) else "PASS"
            verdict = passed
        return dict(stage=self.n, name=self.name, status=status, verdict=verdict, checks=self.checks,
                    **self.extra)


def stage1_identity(state, cmd, targets, db):
    s = Stage(1, "Identity & Supply Chain")
    p = state.principals.get(cmd["principal"])
    if not s.check("Principal registered", p is not None, cmd["principal"], "DENIED_BOUNDARY"):
        return s.done()
    tok = db.conn.execute("SELECT * FROM issued_tokens WHERE token_id=? AND principal_id=?",
                          (cmd["access_token"], cmd["principal"])).fetchone()
    used = db.conn.execute("SELECT 1 FROM nonce_registry WHERE nonce=?", (cmd["nonce"],)).fetchone()
    d = "DENIED_BOUNDARY"
    s.check("Request source", cmd["source"] == p["source"], cmd["source"], d)
    s.check("Certificate not revoked", not p["revoked"], "on CRL" if p["revoked"] else "good", d)
    s.check("Key epoch", cmd["epoch"] == p["epoch"], f"presented {cmd['epoch']}, current {p['epoch']}", d)
    s.check("Access token", bool(tok) and not tok["revoked"] and tok["expires_at"] > time.time(),
            cmd["access_token"], d)
    s.check("DPoP key binding", bool(tok) and cmd["dpop"] == tok["dpop_jkt"], cmd["dpop"], d)
    s.check("Nonce fresh", used is None, cmd["nonce"], "DENY_NONCE_REPLAY")
    s.check("Operation in role scope", cmd["op"] in p["ops"], cmd["op"], d)
    outside = [FEEDERS[t]["zone"] for t in targets if FEEDERS[t]["zone"] not in p["zones"]]
    s.check("Zone scope", not outside, ", ".join(outside) or "inside", d)
    on = state.controls["supplychain"]
    approved_sbom = str(p.get("approved_sbom") or "").strip()
    running_sbom = str(p.get("running_sbom") or "").strip()
    sbom_ok = (
        len(approved_sbom) >= 8
        and len(running_sbom) >= 8
        and running_sbom == approved_sbom
        and not p["quarantined"]
    )
    for label, ok, detail in (("Firmware SBOM digest", sbom_ok, running_sbom or "missing"),
                              ("CVSS ceiling", p["cvss"] <= CVSS_CEILING, f"{p['cvss']} / {CVSS_CEILING}")):
        s.check(label, ok, detail if on else detail + " (gate off)", "QUARANTINED", warn=not on)
        if on and not ok:
            p["quarantined"], s.verdict = True, "QUARANTINED"
    return s.done("ADMITTED")


def stage2_telemetry(state, cmd, targets):
    on = state.controls["telemetry"]
    s = Stage(2, "Telemetry Integrity", on)
    meters = {t: meter(state, t) for t in targets}
    fid = min(meters, key=lambda k: (meters[k]["trusted"], meters[k]["trust"]))
    m = meters[fid]
    hold = cmd["op"] in ENERGIZING
    for label, ok, detail in m["tests"]:
        s.check(label, ok, detail, "HOLD_UNTRUSTED", warn=not ok and not hold)
    s.check(f"Trust score ({m['meter']})", m["trusted"], f"{m['trust']:.2f} (floor {TRUST_FLOOR})",
            "HOLD_UNTRUSTED", warn=not hold)
    s.extra = dict(uplift=round((1 - m["trust"]) * 0.5, 3) if on else 0.0, feeder=fid)
    return s.done("TRUSTED" if m["trusted"] else "DEGRADED")


def stage3_loto(state, cmd, targets):
    s = Stage(3, "Field Safety (LOTO)", state.controls["loto"])
    energize = cmd["op"] in ENERGIZING
    for fid in targets:
        bay, name = state.bays[fid], FEEDERS[fid]["bay"]
        s.check(f"{name} crew locks", not bay["locks"] or not energize,
                ", ".join(f"{x['permit']} ({x['crew']})" for x in bay["locks"]) or "none",
                "HARD_INTERLOCK_REJECT")
        s.check(f"{name} portable earth", not bay["earthed"] or not energize,
                "applied" if bay["earthed"] else "not applied", "HARD_INTERLOCK_REJECT")
    return s.done("CLEAR")


def field_action(state, fid, action, crew, hsm_ok):
    bay, feeder = state.bays[fid], state.feeders[fid]
    if not crew.strip():
        return False, "Crew ID is required"
    if not hsm_ok and state.controls["loto"]:
        return False, "FORGED CLEARANCE BLOCKED: crew HSM signature not verified"
    mine = [x for x in bay["locks"] if x["crew"] == crew]
    if action == "lock":
        if mine:
            return False, f"{crew} already holds a lock on this bay"
        if feeder["stuck"] and feeder["closed"]:
            return False, "Breaker stuck closed: isolation cannot be verified"
        feeder["closed"] = feeder["rep_closed"] = False
        bay["locks"].append(dict(permit=f"PTW-{FEEDERS[fid]['bay'][-2:]}-{crew}", crew=crew, hsm=hsm_ok))
        return True, "Locked out, breaker verified open"
    if not mine:
        return False, f"{crew} holds no lock on this bay"
    if action == "earth_on":
        if feeder["closed"]:
            return False, "Cannot earth a live bay"
        bay["earthed"] = True
        return True, "Portable earth applied"
    if action == "earth_off":
        bay["earthed"] = False
        return True, "Portable earth removed"
    if action == "release":
        if bay["earthed"] and len(bay["locks"]) == 1 and state.controls["loto"]:
            return False, "Remove the earth before releasing the last lock"
        bay["locks"].remove(mine[0])
        left = len(bay["locks"])
        return True, f"Released; {left} lock(s) still held" if left else "Released; all locks cleared"
    return False, "Unknown field action"


def feeder_cards(state):
    out = []
    for fid, meta in FEEDERS.items():
        f, bay = state.feeders[fid], state.bays[fid]
        path = os.path.join(BASE_DIR, meta["asset"])
        mw = state.physical_mw(fid)
        out.append(dict(meta, closed=f["closed"], rep_closed=f["rep_closed"], share=round(f["share"], 3),
                        stuck=f["stuck"], physical_mw=round(mw, 3),
                        amps=round(mw * 1000 / (math.sqrt(3) * 11 * 0.92), 1), locks=bay["locks"],
                        earthed=bay["earthed"], asset_present=os.path.isfile(path)))
    return out
