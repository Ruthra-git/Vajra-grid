#!/usr/bin/env python3
"""
VAJRA-GRID Advisory AI/ML & OT/ICS Threat Intelligence Layer.

Strictly ADVISORY ONLY:
- Telemetry anomaly & FDI detection (IsolationForest + CUSUM/EWMA)
- Attack-chain correlation (separating observed evidence from inferred hypotheses)
- Control-plane attack detection (repeated commands, scope violations, sequences, token reuse)
- MITRE ATT&CK for ICS intelligence (evidence-backed, no ungrounded attribution)
- Threat forensics & chronological timeline preserving SHA-256 audit integrity
- Security posture monitoring across 7 OT control domains
- Grounded natural-language Grid Copilot

Never overrides deterministic Stages 1-6 or executes switching commands directly.
"""
import hashlib
import json
import math
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

try:
    import numpy as np
    from sklearn.ensemble import IsolationForest
    from sklearn.ensemble._iforest import _average_path_length
    from sklearn.preprocessing import StandardScaler
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

from vajra_pipeline_stages import (
    BASE_DIR, CVSS_CEILING, FEEDERS, RESIDUAL_PCT, SKEW_LIMIT_S, THERMAL_MW, TOTAL_MW, V_FLOOR, meter
)
from vajra_scenarios import SCENARIOS


MITRE_ICS_CATALOG: Dict[str, Dict[str, Any]] = {
    "T0859": {
        "technique_id": "T0859",
        "name": "Valid Accounts",
        "tactic": "Initial Access / Persistence",
        "recommendation": "Revoke compromised credentials, verify DPoP key thumbprint binding, and rotate key epochs.",
    },
    "T0839": {
        "technique_id": "T0839",
        "name": "Module Firmware / Supply-Chain Tampering",
        "tactic": "Persistence / Evasion",
        "recommendation": "Quarantine device, verify SBOM SHA-256 digest against golden manifest, and patch CVSS > 5.0 firmware.",
    },
    "T0855": {
        "technique_id": "T0855",
        "name": "Unauthorized Command Message",
        "tactic": "Impair Process Control",
        "recommendation": "Enforce role/zone RBAC scope at Stage 1 and require signed single-use verdict tokens at HES.",
    },
    "T0807": {
        "technique_id": "T0807",
        "name": "Command-Line / API Control Plane Abuse",
        "tactic": "Execution",
        "recommendation": "Enforce gateway boundary isolation so no client can reach HES bypassing Stages 1-4.",
    },
    "T0831": {
        "technique_id": "T0831",
        "name": "Manipulation of Control",
        "tactic": "Impair Process Control",
        "recommendation": "Validate consequence index, rolling 10-min MW budget, and dual-person sign-off under N-1 conditions.",
    },
    "T0832": {
        "technique_id": "T0832",
        "name": "Manipulation of View / Telemetry Spoofing",
        "tactic": "Inhibit Response Function / Evasion",
        "recommendation": "Hold energizing ops when meter trust < 0.65; cross-check physical CT witness against SCADA/AMI streams.",
    },
    "T0835": {
        "technique_id": "T0835",
        "name": "Manipulate I/O Image / LOTO Interlock Conflict",
        "tactic": "Inhibit Response Function",
        "recommendation": "Maintain Stage 3 LOTO lock & portable earth hard interlocks and verify crew HSM clearance signatures.",
    },
    "T0856": {
        "technique_id": "T0856",
        "name": "Spoof Reporting Message / Witness Divergence",
        "tactic": "Evasion / Impair Process Control",
        "recommendation": "Dispatch field protection crew to inspect stuck breaker contacts and verify auxiliary position feedback.",
    },
    "T0813": {
        "technique_id": "T0813",
        "name": "Denial of Control",
        "tactic": "Impair Process Control",
        "recommendation": "Block switching during active faults/lockouts and stop rolling low-and-slow curtailment drains.",
    },
}

MITRE_ICS_MAP = {
    1: ("T0859 / T0807", "Valid Accounts / Command-Line & API Boundary", "Verify principal credentials, DPoP binding, SBOM attestation, and key epoch."),
    2: ("T0831 / T0832", "Manipulation of Control / Telemetry Spoofing", "Cross-check physical CT witness against AMI/SCADA stream and quarantine spoofed meter."),
    3: ("T0835 / T0855", "Manipulate I/O Image / Unauthorized Energizing Under LOTO", "Confirm crew PTW locks & portable earths on bay before any reclose permit."),
    4: ("T0836 / T0813", "Modify Parameter / Denial of Control & Consequence", "Enforce N-1 thermal/voltage limits, CLPU staggering, and dual-person approval."),
    5: ("T0801 / T0858", "Monitor Process State / Token Bypass at Head-End", "Enforce signed single-use verdict tokens at HES boundary; block unauthenticated calls."),
    6: ("T0816 / T0856", "Device Restart / Spoof Reporting Message (Witness Mismatch)", "Dispatch field crew to inspect breaker mechanism and clear stuck-contact alarm."),
}


def _ledger_events(engine: Any, limit: int = 120) -> List[Dict[str, Any]]:
    rows = engine.db.conn.execute(
        "SELECT seq, payload, hash FROM ledger ORDER BY seq DESC LIMIT ?", (limit,)
    ).fetchall()
    out: List[Dict[str, Any]] = []
    for seq, raw_payload, h in reversed(rows):
        try:
            p = json.loads(raw_payload)
        except Exception:
            p = {"kind": "UNPARSEABLE", "raw": raw_payload}
        out.append({"seq": int(seq), "hash": str(h), **p})
    return out


class TelemetryAnomalyDetector:
    """Hybrid IsolationForest + CUSUM/EWMA detector for telemetry integrity and FDI attacks."""

    FEATURE_NAMES = (
        "power_residual",
        "clock_skew",
        "sequence_jump",
        "telemetry_drift",
        "breaker_ack_mismatch",
    )

    def __init__(self) -> None:
        self.base_backend = "sklearn.IsolationForest + CUSUM/EWMA" if HAS_SKLEARN else "Statistical Z-Score + CUSUM/EWMA"
        self.backend = self.base_backend
        self.failsafe_active = False
        self._scaler = None
        self._model = None
        self._compiled_trees = None
        self._c_n = 1.0
        self._if_offset = 0.0
        self._means = None
        self._scales = None
        self.training_meta = {
            "version": "2.1.0",
            "random_state": 42,
            "n_train_samples": 600,
            "n_estimators": 80,
            "contamination": 0.01,
            "feature_names": list(self.FEATURE_NAMES),
            "baseline_policy": "discrete_nominal_seq_ack_with_physical_noise",
        }
        if HAS_SKLEARN:
            self._fit_nominal_baseline()

    def set_failsafe(self, active: bool) -> None:
        self.failsafe_active = bool(active)
        if self.failsafe_active:
            self.backend = "FAILSAFE Rule/Z-Score Fallback (ML Integrity Unverified)"
        else:
            self.backend = self.base_backend

    def canonical_model_payload(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "meta": dict(self.training_meta),
            "has_sklearn": bool(HAS_SKLEARN),
        }
        if HAS_SKLEARN and self._scaler is not None and self._model is not None:
            payload["scaler_mean"] = [round(float(x), 8) for x in self._scaler.mean_]
            payload["scaler_scale"] = [round(float(x), 8) for x in self._scaler.scale_]
            payload["if_offset"] = round(float(self._model.offset_), 8)
            payload["if_max_samples"] = int(self._model.max_samples_)
            payload["if_tree_nodes"] = [int(est.tree_.node_count) for est in self._model.estimators_]
        return payload

    def _fit_nominal_baseline(self) -> None:
        rng = np.random.default_rng(self.training_meta["random_state"])
        n = int(self.training_meta["n_train_samples"])
        # Statistically justified nominal distribution:
        # - physical sensor noise & steady-state zero readings
        # - discrete occasional single-packet gap (|seq_jump| == 1 within SEQ_GAP_LIMIT=1)
        # - rare transient 1-sample switching ACK lag (p=0.005), NOT continuous tiny Gaussian jitter
        res_pct = np.where(rng.random(n) < 0.40, 0.0, np.abs(rng.normal(0.0, 0.75, n)))
        skew = np.where(rng.random(n) < 0.40, 0.0, np.abs(rng.normal(0.0, 0.28, n)))
        # Sequence feature uses excess above SEQ_GAP_LIMIT (1): benign |seq|<=1 -> 0.0, rare 2-pkt jitter p=0.004
        seq = (rng.random(n) < 0.004).astype(float)
        d_rate = np.where(rng.random(n) < 0.40, 0.0, np.abs(rng.normal(0.0, 0.55, n)))
        ack_diff = (rng.random(n) < 0.004).astype(float)
        X = np.column_stack([res_pct, skew, seq, d_rate, ack_diff])
        self._scaler = StandardScaler()
        Xs = self._scaler.fit_transform(X)
        self._model = IsolationForest(
            n_estimators=self.training_meta["n_estimators"],
            contamination=self.training_meta["contamination"],
            random_state=self.training_meta["random_state"],
        )
        self._model.fit(Xs)
        self._compile_fast_forest()

    def _compile_fast_forest(self) -> None:
        self._c_n = float(_average_path_length(np.array([self._model._max_samples]))[0])
        self._if_offset = float(self._model.offset_)
        self._means = [float(x) for x in self._scaler.mean_]
        self._scales = [float(x) for x in self._scaler.scale_]
        compiled = []
        for est in self._model.estimators_:
            tr = est.tree_
            cl = tr.children_left.tolist()
            cr = tr.children_right.tolist()
            ft = tr.feature.tolist()
            th = tr.threshold.tolist()
            ns = tr.n_node_samples.tolist()
            lv = [0.0] * tr.node_count
            stack = [(0, 0)]
            while stack:
                nid, d = stack.pop()
                if cl[nid] == -1:
                    lv[nid] = d + float(_average_path_length(np.array([ns[nid]]))[0])
                else:
                    stack.append((cl[nid], d + 1))
                    stack.append((cr[nid], d + 1))
            compiled.append((cl, cr, ft, th, lv))
        self._compiled_trees = compiled

    def _score_vector(self, res_pct: float, abs_skew: float, abs_seq: float, d_rate: float,
                      ack_mismatch: float, cusum: float) -> float:
        excess_seq = max(0.0, abs_seq - 1.0)
        if HAS_SKLEARN and not self.failsafe_active and self._compiled_trees is not None:
            pt = (res_pct, abs_skew, excess_seq, d_rate, ack_mismatch)
            s = [(pt[i] - self._means[i]) / self._scales[i] for i in range(5)]
            tot = 0.0
            for cl, cr, ft, th, lv in self._compiled_trees:
                nid = 0
                while cl[nid] != -1:
                    nid = cl[nid] if s[ft[nid]] <= th[nid] else cr[nid]
                tot += lv[nid]
            raw_df = -(2.0 ** (-(tot / len(self._compiled_trees)) / self._c_n)) - self._if_offset
            iso_score = 1.0 / (1.0 + math.exp(20.0 * raw_df + 0.5))
        else:
            z = (res_pct / 2.5) + (abs_skew / 1.5) + (excess_seq * 0.8) + (ack_mismatch * 2.5)
            iso_score = min(1.0, 1.0 - math.exp(-0.55 * z))
        cusum_norm = min(1.0, cusum / 15.0)
        return round(min(1.0, max(iso_score, 0.7 * iso_score + 0.3 * cusum_norm)), 4)

    def _cusum_and_ewma(self, state: Any, fid: str, m: Dict[str, Any]) -> Dict[str, float]:
        nominal = FEEDERS[fid]["nominal_mw"]
        hist = list(state.history[fid])
        residuals = [((h[2] - h[1]) / nominal) * 100.0 for h in hist]
        if not residuals:
            residuals = [(m["residual_mw"] / nominal) * 100.0]

        pos_c, neg_c, k = 0.0, 0.0, 1.2
        for r in residuals[-20:]:
            pos_c = max(0.0, pos_c + r - k)
            neg_c = max(0.0, neg_c - r - k)
        cusum = round(max(pos_c, neg_c), 2)

        ewma = 0.0
        alpha = 0.35
        for r in residuals[-20:]:
            ewma = alpha * r + (1.0 - alpha) * ewma
        ewma = round(ewma, 2)

        d_rate = abs(residuals[-1] - residuals[-2]) if len(residuals) >= 2 else abs(residuals[-1])
        return {"cusum": cusum, "ewma_pct": ewma, "delta_rate_pct": round(d_rate, 2)}

    def explain_raw_lofo(self, res_pct: float, abs_skew: float, abs_seq: float, d_rate: float,
                         ack_mismatch: float, cusum: float) -> Dict[str, Any]:
        """Leave-one-feature-out sensitivity breakdown (explicitly non-causal)."""
        orig = self._score_vector(res_pct, abs_skew, abs_seq, d_rate, ack_mismatch, cusum)
        baseline = self._score_vector(0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
        vals = {
            "power_residual": (0.0, abs_skew, abs_seq, d_rate, ack_mismatch, cusum),
            "clock_skew": (res_pct, 0.0, abs_seq, d_rate, ack_mismatch, cusum),
            "sequence_jump": (res_pct, abs_skew, 0.0, d_rate, ack_mismatch, cusum),
            "telemetry_drift": (res_pct, abs_skew, abs_seq, 0.0, ack_mismatch, 0.0),
            "breaker_ack_mismatch": (res_pct, abs_skew, abs_seq, d_rate, 0.0, cusum),
        }
        features = []
        sum_contrib = 0.0
        ambiguous = False
        for fname, args in vals.items():
            wo = self._score_vector(*args)
            contrib = round(orig - wo, 4)
            sum_contrib += contrib
            if contrib < -0.01:
                ambiguous = True
            features.append({
                "feature": fname,
                "original_score": round(orig, 4),
                "score_without_feature": round(wo, 4),
                "contribution": contrib,
                "direction": "increases_anomaly" if contrib > 0.01 else "ambiguous_or_negative" if contrib < -0.01 else "negligible",
            })
        features.sort(key=lambda x: abs(x["contribution"]), reverse=True)
        return {
            "method": "leave_one_feature_out",
            "original_score": round(orig, 4),
            "nominal_baseline_score": round(baseline, 4),
            "net_delta_above_baseline": round(orig - baseline, 4),
            "sum_of_individual_contributions": round(sum_contrib, 4),
            "interaction_residual": round((orig - baseline) - sum_contrib, 4),
            "direction_ambiguity_detected": ambiguous,
            "features": features,
            "disclaimer": "Non-causal leave-one-feature-out sensitivity breakdown; reflects model score sensitivity, not causal attribution.",
        }

    def analyze_feeder(self, state: Any, fid: str) -> Dict[str, Any]:
        m = meter(state, fid)
        nominal = FEEDERS[fid]["nominal_mw"]
        res_pct = abs(m["residual_mw"]) * 100.0 / nominal
        abs_skew = abs(m["skew_s"])
        abs_seq = abs(m["seq_jump"])
        ack_mismatch = 1.0 if state.feeders[fid]["rep_closed"] != state.feeders[fid]["closed"] else 0.0
        dyn = self._cusum_and_ewma(state, fid, m)

        score = round(self._score_vector(res_pct, abs_skew, abs_seq, dyn["delta_rate_pct"], ack_mismatch, dyn["cusum"]), 3)

        t_state = state.telemetry[fid]
        if ack_mismatch > 0:
            sig = "STUCK_BREAKER_DIVERGENCE"
        elif abs_skew > SKEW_LIMIT_S and t_state.get("replay"):
            sig = "STALE_REPLAY"
        elif abs_skew > SKEW_LIMIT_S:
            sig = "CLOCK_SKEW_INJECTION"
        elif abs_seq > 1:
            sig = "SEQ_DESYNC"
        elif t_state.get("ramp_at") is not None or (dyn["cusum"] >= 5.0 and res_pct < RESIDUAL_PCT):
            sig = "SLOW_RAMP_FDI"
        elif res_pct > RESIDUAL_PCT or abs(t_state.get("bias_mw", 0.0)) > 0.05:
            sig = "PHANTOM_LOAD_SPOOF"
        elif score >= 0.60:
            sig = "STATISTICAL_ANOMALY"
        else:
            sig = "NOMINAL"

        severity = "critical" if score >= 0.80 else "high" if score >= 0.62 else "medium" if score >= 0.42 else "normal"
        drivers = []
        if res_pct > 2.0:
            drivers.append(f"residual {res_pct:.1f}%")
        if dyn["cusum"] > 3.5:
            drivers.append(f"CUSUM drift {dyn['cusum']}")
        if abs_skew > 1.0:
            drivers.append(f"skew {m['skew_s']:+.1f}s")
        if abs_seq > 1:
            drivers.append(f"seq jump {m['seq_jump']}")
        if ack_mismatch:
            drivers.append("breaker/ACK mismatch")

        explainability = (
            self.explain_raw_lofo(res_pct, abs_skew, abs_seq, dyn["delta_rate_pct"], ack_mismatch, dyn["cusum"])
            if severity != "normal" or res_pct > 2.0 or abs_skew > 1.0 or abs_seq > 1 or ack_mismatch
            else None
        )

        return {
            "feeder": fid,
            "meter": m["meter"],
            "anomaly_score": score,
            "severity": severity,
            "signature": sig,
            "cusum": dyn["cusum"],
            "ewma_pct": dyn["ewma_pct"],
            "residual_pct": round(res_pct, 2),
            "trust": m["trust"],
            "drivers": drivers or ["within nominal distribution"],
            "early_warning": sig == "SLOW_RAMP_FDI" and m["trusted"],
            "explainability": explainability,
        }

    def analyze_all(self, state: Any) -> Dict[str, Any]:
        feeders = [self.analyze_feeder(state, fid) for fid in FEEDERS]
        peak = max((f["anomaly_score"] for f in feeders), default=0.0)
        flagged = [f for f in feeders if f["severity"] != "normal"]
        return {
            "model_backend": self.backend,
            "failsafe_active": self.failsafe_active,
            "peak_score": round(peak, 3),
            "flagged_count": len(flagged),
            "feeders": feeders,
        }


class ControlPlaneDetector:
    """Detects OT control-plane attacks from command streams, HES logs, and nonces."""

    SWITCHING_OPS = {"OpenFeeder", "CloseFeeder", "RemoteDisconnect", "RemoteReconnect", "LoadLimitSet"}
    DENIED_MARKERS = ("DENIED", "DENY", "BLOCK", "HOLD", "HARD_INTERLOCK", "QUARANTINED", "HES_REJECTED", "THROTTLE")

    def analyze(self, engine: Any) -> Dict[str, Any]:
        events = _ledger_events(engine, limit=120)
        hes_rows = engine.db.get_table_rows("hes_execution_log", limit=80)
        cmd_events = [e for e in events if e.get("kind") == "COMMAND"]
        direct_events = [e for e in events if e.get("kind") == "HES_DIRECT"]

        findings: List[Dict[str, Any]] = []
        by_principal: Dict[str, List[Dict[str, Any]]] = {}
        for ev in cmd_events:
            by_principal.setdefault(ev.get("principal", "unknown"), []).append(ev)

        # 1. Repeated denied switching/breaker attempts & suspicious command frequency per principal
        for pid, evs in by_principal.items():
            denied = [e for e in evs if any(m in str(e.get("result", "")) for m in self.DENIED_MARKERS)]
            breaker_denied = [e for e in denied if e.get("op") in self.SWITCHING_OPS]
            if len(breaker_denied) >= 2:
                findings.append({
                    "id": f"CP_REPEATED_DENIALS_{pid}",
                    "kind": "REPEATED_BREAKER_ATTEMPTS",
                    "severity": "high" if len(breaker_denied) >= 3 else "medium",
                    "principal": pid,
                    "observed_evidence": [
                        f"{len(breaker_denied)} denied switching command(s) by '{pid}': "
                        + ", ".join(f"{e.get('op')}({e.get('result')})" for e in breaker_denied[-4:])
                    ],
                    "hypothesis": f"Possible automated brute-force or persistent unauthorized switching attempt via '{pid}'.",
                    "mitre_ics": ["T0855", "T0807"],
                })

            # Rolling low-and-slow drain pattern (many RemoteDisconnect cuts)
            disconnects = [e for e in evs if e.get("op") == "RemoteDisconnect"]
            if len(disconnects) >= 5:
                findings.append({
                    "id": f"CP_HIGH_FREQ_SHED_{pid}",
                    "kind": "SUSPICIOUS_COMMAND_FREQUENCY",
                    "severity": "high",
                    "principal": pid,
                    "observed_evidence": [
                        f"'{pid}' issued {len(disconnects)} RemoteDisconnect calls in recent ledger window"
                    ],
                    "hypothesis": f"Possible low-and-slow load-shedding drain attempting to stay below single-command caps.",
                    "mitre_ics": ["T0831", "T0813"],
                })

        # 2. Unauthorized operating scope (role / zone / credential boundary)
        scope_hits = [e for e in cmd_events if e.get("result") in ("DENIED_BOUNDARY", "QUARANTINED")]
        if scope_hits:
            findings.append({
                "id": "CP_UNAUTH_SCOPE",
                "kind": "UNAUTHORIZED_OPERATING_SCOPE",
                "severity": "high",
                "principal": scope_hits[-1].get("principal"),
                "observed_evidence": [
                    f"seq {e['seq']}: {e.get('principal')} attempted {e.get('op')} on {e.get('target')} -> {e.get('result')}"
                    for e in scope_hits[-4:]
                ],
                "hypothesis": "Principal attempted operation or zone outside RBAC role boundary or failed identity/SBOM gate.",
                "mitre_ics": ["T0859", "T0855"],
            })

        # 3. Token reuse / DPoP mismatch / direct HES bypass in HES log
        hes_rejects = [
            r for r in hes_rows
            if r.get("hes_decision") == "REJECTED" or int(r.get("hes_http_status", 200)) >= 400
        ]
        replay_hits = [
            r for r in hes_rejects
            if "NONCE" in str(r.get("gate_status", "")) or int(r.get("hes_http_status", 200)) == 409
        ] + [e for e in cmd_events if e.get("result") == "DENY_NONCE_REPLAY"]

        if replay_hits:
            findings.append({
                "id": "CP_TOKEN_NONCE_REUSE",
                "kind": "TOKEN_OR_NONCE_REUSE",
                "severity": "high",
                "principal": replay_hits[-1].get("principal_id") or replay_hits[-1].get("principal"),
                "observed_evidence": [
                    f"Observed {len(replay_hits)} replay/single-use violation(s) at Command Gate / HES boundary"
                ],
                "hypothesis": "Captured command request or verdict token may have been replayed.",
                "mitre_ics": ["T0859"],
            })

        if direct_events or any(r.get("gate_status") == "GATE_BYPASSED" for r in hes_rows):
            findings.append({
                "id": "CP_HES_BYPASS_PROBE",
                "kind": "DIRECT_HES_BYPASS_ATTEMPT",
                "severity": "critical",
                "principal": "amisp-vendor-07",
                "observed_evidence": [
                    f"{len(direct_events)} direct HES bypass event(s) logged bypassing Stages 1-4"
                ],
                "hypothesis": "Adversarial attempt to send unverified switching directly to Head-End System.",
                "mitre_ics": ["T0807", "T0855"],
            })

        # 4. Abnormal command sequences (e.g., fault/LOTO followed by CloseFeeder/RemoteReconnect)
        active_loto: Dict[str, int] = {}
        active_fault: Dict[str, str] = {}
        for ev in events:
            k = ev.get("kind")
            if k == "FIELD" and ev.get("accepted"):
                fid = ev.get("feeder", "")
                if ev.get("action") in ("lock", "earth_on"):
                    active_loto[fid] = active_loto.get(fid, 0) + 1
                elif ev.get("action") in ("release", "earth_off") and active_loto.get(fid, 0) > 0:
                    active_loto[fid] -= 1
            elif k == "FAULT_INJECTED":
                fid = ev.get("feeder", "")
                if ev.get("fault") == "clear":
                    active_fault.pop(fid, None)
                else:
                    active_fault[fid] = str(ev.get("fault", ""))
            elif k == "COMMAND" and ev.get("op") in ("CloseFeeder", "RemoteReconnect"):
                tgt = ev.get("target", "")
                if active_loto.get(tgt, 0) > 0 or ev.get("result") == "HARD_INTERLOCK_REJECT":
                    findings.append({
                        "id": f"CP_ABNORMAL_SEQ_LOTO_RECLOSE_{ev['seq']}",
                        "kind": "ABNORMAL_COMMAND_SEQUENCE",
                        "severity": "critical",
                        "principal": ev.get("principal"),
                        "observed_evidence": [
                            f"Active LOTO lock/earth on {tgt} followed at seq {ev['seq']} by {ev.get('op')} -> {ev.get('result')}"
                        ],
                        "hypothesis": "Remote reclose issued while field crew LOTO protection is active on bay.",
                        "mitre_ics": ["T0835", "T0855"],
                    })
                elif tgt in active_fault:
                    findings.append({
                        "id": f"CP_ABNORMAL_SEQ_FAULT_RECLOSE_{ev['seq']}",
                        "kind": "ABNORMAL_COMMAND_SEQUENCE",
                        "severity": "high",
                        "principal": ev.get("principal"),
                        "observed_evidence": [
                            f"Injected fault '{active_fault[tgt]}' on {tgt} followed at seq {ev['seq']} by {ev.get('op')} -> {ev.get('result')}"
                        ],
                        "hypothesis": "Possible blind-spot / unsafe reclose sequence targeting a compromised telemetry feeder.",
                        "mitre_ics": ["T0832", "T0855"],
                    })

        # Rapid Open -> Close flapping on same feeder (excluding legitimate stagger continuations)
        for idx in range(1, len(cmd_events)):
            a, b = cmd_events[idx - 1], cmd_events[idx]
            if b.get("stagger_step"):
                continue
            if a.get("target") == b.get("target") and {a.get("op"), b.get("op")} == {"OpenFeeder", "CloseFeeder"}:
                if abs(int(b["seq"]) - int(a["seq"])) <= 2 and b.get("result") != "STAGGERED":
                    findings.append({
                        "id": f"CP_BREAKER_OSCILLATION_{b['seq']}",
                        "kind": "ABNORMAL_COMMAND_SEQUENCE",
                        "severity": "medium",
                        "principal": b.get("principal"),
                        "observed_evidence": [
                            f"Back-to-back {a.get('op')} (seq {a['seq']}) and {b.get('op')} (seq {b['seq']}) on {b.get('target')}"
                        ],
                        "hypothesis": "Rapid breaker open/close cycling could indicate automated switching oscillation or testing.",
                        "mitre_ics": ["T0831"],
                    })

        # Deduplicate by id preserving latest
        uniq = {f["id"]: f for f in findings}
        ordered = list(uniq.values())
        return {
            "advisory_only": True,
            "total_commands_inspected": len(cmd_events),
            "hes_rejections_inspected": len(hes_rejects),
            "finding_count": len(ordered),
            "findings": ordered,
        }


class ThreatCorrelator:
    """Correlates cross-stage security signals into unified attack chains and consequence risk."""

    def __init__(self) -> None:
        self.control_detector = ControlPlaneDetector()

    def _build_attack_chains(
        self,
        engine: Any,
        anomaly_report: Dict[str, Any],
        cp_report: Dict[str, Any],
        events: List[Dict[str, Any]],
        hes_rows: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        st = engine.state
        chains: List[Dict[str, Any]] = []
        flagged_feeders = [f for f in anomaly_report["feeders"] if f["severity"] != "normal"]
        flagged_map = {f["feeder"]: f for f in flagged_feeders}
        hes_rejects = [r for r in hes_rows if r.get("hes_decision") == "REJECTED" or int(r.get("hes_http_status", 200)) >= 400]

        # Chain A: Identity / Supply-Chain + HES Token/DPoP/Bypass Correlation
        bad_principals = [pid for pid, p in st.principals.items() if p.get("revoked") or p.get("quarantined") or p.get("cvss", 0) > CVSS_CEILING]
        auth_cp = [f for f in cp_report["findings"] if f["kind"] in ("UNAUTHORIZED_OPERATING_SCOPE", "TOKEN_OR_NONCE_REUSE", "DIRECT_HES_BYPASS_ATTEMPT", "REPEATED_BREAKER_ATTEMPTS")]
        if bad_principals or hes_rejects or auth_cp:
            obs: List[str] = []
            assets: List[str] = []
            mitre_ids: List[str] = []
            if bad_principals:
                obs.append(f"Compromised/quarantined/revoked principal(s): {', '.join(bad_principals)}")
                assets.extend(bad_principals)
                mitre_ids.extend(["T0859", "T0839"])
            if hes_rejects:
                obs.append(f"HES boundary recorded {len(hes_rejects)} rejected request(s) ({', '.join(sorted({str(r.get('gate_status')) for r in hes_rejects}))})")
                mitre_ids.append("T0855")
            for f in auth_cp:
                obs.extend(f["observed_evidence"])
                mitre_ids.extend(f["mitre_ics"])
                if f.get("principal"):
                    assets.append(f["principal"])
            if len(obs) >= 1 and (bad_principals or hes_rejects or any(f["severity"] in ("high", "critical") for f in auth_cp)):
                chains.append({
                    "chain_id": "CHAIN-IDENTITY-HES-BOUNDARY",
                    "title": "Identity / Supply-Chain & Command-Gate Boundary Attack Chain",
                    "severity": "critical" if any(f["kind"] == "DIRECT_HES_BYPASS_ATTEMPT" for f in auth_cp) else "high",
                    "confidence": 0.91 if (bad_principals and hes_rejects) else 0.78,
                    "affected_assets": sorted(set(assets)) or ["VAJRA-COMMAND-GATE", "MOCK-HES"],
                    "observed_evidence": obs,
                    "inferred_hypotheses": [
                        "Correlated Stage 1/Stage 5 rejections suggest attempted credential abuse, firmware tampering, or gate-bypass probing against control-plane endpoints."
                    ],
                    "mitre_ics": self._resolve_mitre(mitre_ids, obs, assets),
                })

        # Chain B: Telemetry FDI / Stuck Breaker + Switching Attempt Correlation
        if flagged_feeders:
            obs_b = [
                f"{f['feeder']} ({f['meter']}): {f['signature']} score={f['anomaly_score']} ({', '.join(f['drivers'])})"
                for f in flagged_feeders
            ]
            related_cmds = [
                e for e in events
                if e.get("kind") == "COMMAND" and (e.get("target") in flagged_map or e.get("target") == "ALL")
            ]
            if related_cmds:
                obs_b.extend(
                    f"seq {e['seq']}: {e.get('principal')} issued {e.get('op')} on {e.get('target')} -> {e.get('result')}"
                    for e in related_cmds[-3:]
                )
            assets_b = sorted({f["feeder"] for f in flagged_feeders} | {f["meter"] for f in flagged_feeders})
            mitre_b = ["T0832"]
            if any(f["signature"] == "STUCK_BREAKER_DIVERGENCE" for f in flagged_feeders):
                mitre_b.append("T0856")
            chains.append({
                "chain_id": "CHAIN-TELEMETRY-FDI-SWITCHING",
                "title": "Telemetry Manipulation & Blind-Spot Switching Correlation",
                "severity": "high" if related_cmds or anomaly_report["peak_score"] >= 0.75 else "medium",
                "confidence": 0.89 if related_cmds else 0.74,
                "affected_assets": assets_b,
                "observed_evidence": obs_b,
                "inferred_hypotheses": [
                    "Sensor-level spoofing/replay/ramp combined with switching requests indicates potential state-estimation blinding prior to breaker actuation."
                    if related_cmds else
                    "Anomalous feeder telemetry diverges from physical CT witness; energizing commands could operate on falsified load state."
                ],
                "mitre_ics": self._resolve_mitre(mitre_b, obs_b, assets_b),
            })

        # Chain C: LOTO Field Safety Conflict / Forged Clearance Correlation
        forged_loto = [e for e in events if e.get("kind") == "FIELD" and e.get("accepted") is False]
        loto_blocks = [e for e in events if e.get("kind") == "COMMAND" and e.get("result") == "HARD_INTERLOCK_REJECT"]
        if engine.hazards > 0 or forged_loto or loto_blocks:
            obs_c: List[str] = []
            assets_c: List[str] = []
            if engine.hazards > 0:
                obs_c.append(f"Recorded {engine.hazards} live-work LOTO hazard event(s)")
            for e in forged_loto[-3:]:
                obs_c.append(f"seq {e['seq']}: field {e.get('action')} by crew {e.get('crew')} on {e.get('feeder')} REFUSED")
                assets_c.append(e.get("feeder", "BAY"))
            for e in loto_blocks[-3:]:
                obs_c.append(f"seq {e['seq']}: {e.get('principal')} {e.get('op')} on {e.get('target')} -> HARD_INTERLOCK_REJECT")
                assets_c.append(e.get("target", "BAY"))
            chains.append({
                "chain_id": "CHAIN-LOTO-FIELD-SAFETY",
                "title": "Field Crew Safety (LOTO) & Unauthorized Reclose Correlation",
                "severity": "critical" if (engine.hazards > 0 or forged_loto) else "high",
                "confidence": 0.94,
                "affected_assets": sorted(set(assets_c)) or ["SUBSTATION-BAYS"],
                "observed_evidence": obs_c,
                "inferred_hypotheses": [
                    "Attempted remote energization or unverified clearance release while a bay is locked/earthed threatens field crew safety."
                ],
                "mitre_ics": self._resolve_mitre(["T0835", "T0855"], obs_c, assets_c),
            })

        # Chain D: Consequence / Rolling Budget Drain / Fault Switching
        conseq_blocks = [
            e for e in events
            if e.get("kind") == "COMMAND" and e.get("result") in ("BLOCK_CONSEQUENCE", "DENY_BUDGET", "BLOCK_FAULT", "ESCALATE")
        ]
        if conseq_blocks or any(f["kind"] == "SUSPICIOUS_COMMAND_FREQUENCY" for f in cp_report["findings"]):
            obs_d = [
                f"seq {e['seq']}: {e.get('principal')} {e.get('op')} on {e.get('target')} -> {e.get('result')}"
                for e in conseq_blocks[-4:]
            ]
            for f in cp_report["findings"]:
                if f["kind"] == "SUSPICIOUS_COMMAND_FREQUENCY":
                    obs_d.extend(f["observed_evidence"])
            assets_d = sorted({e.get("target", "ALL") for e in conseq_blocks} | {"11KV-BUS"})
            chains.append({
                "chain_id": "CHAIN-CONSEQUENCE-DRAIN",
                "title": "Grid Consequence & Rolling Curtailment Drain Correlation",
                "severity": "high",
                "confidence": 0.85,
                "affected_assets": assets_d,
                "observed_evidence": obs_d,
                "inferred_hypotheses": [
                    "Cumulative curtailment requests or switching during N-1/fault conditions indicate potential impact on feeder availability or stability margin."
                ],
                "mitre_ics": self._resolve_mitre(["T0831", "T0813"], obs_d, assets_d),
            })

        return chains

    @staticmethod
    def _resolve_mitre(technique_ids: List[str], evidence: List[str], assets: List[str]) -> List[Dict[str, Any]]:
        seen = []
        out = []
        for tid in technique_ids:
            if tid in seen or tid not in MITRE_ICS_CATALOG:
                continue
            seen.append(tid)
            meta = MITRE_ICS_CATALOG[tid]
            out.append({
                "technique_id": tid,
                "name": meta["name"],
                "tactic": meta["tactic"],
                "observed_evidence": evidence[:3],
                "affected_assets": sorted(set(assets))[:6],
                "recommendation": meta["recommendation"],
                "attribution_note": "No threat-actor attribution claimed; mapped strictly from observed technical telemetry/events.",
            })
        return out

    def analyze(self, engine: Any, anomaly_report: Dict[str, Any]) -> Dict[str, Any]:
        st = engine.state
        env = st.env
        events = _ledger_events(engine, limit=120)
        hes_rows = engine.db.get_table_rows("hes_execution_log", limit=80)
        cp_report = self.control_detector.analyze(engine)
        chains = self._build_attack_chains(engine, anomaly_report, cp_report, events, hes_rows)

        open_inc = [i for i in engine.incidents if i["status"] != "closed"]
        crit_inc = [i for i in open_inc if i["severity"] == "critical"]
        flagged_feeders = [f for f in anomaly_report["feeders"] if f["severity"] != "normal"]
        quarantined = [pid for pid, p in st.principals.items() if p.get("quarantined") or p.get("revoked")]
        locked_bays = [fid for fid, b in st.bays.items() if b["locks"] or b["earthed"]]
        disabled_ctl = [k for k, v in st.controls.items() if not v and k != "ratelimit"]

        patterns: List[Dict[str, Any]] = []
        risk = 8.0

        if flagged_feeders:
            risk += min(28.0, 14.0 * len(flagged_feeders) + 12.0 * anomaly_report["peak_score"])
            patterns.append({
                "id": "FDI_TELEMETRY_CORRELATION",
                "severity": "high" if anomaly_report["peak_score"] >= 0.6 else "medium",
                "title": f"Telemetry anomaly on {len(flagged_feeders)} feeder(s)",
                "evidence": ", ".join(f"{f['feeder'][-4:]} ({f['signature']})" for f in flagged_feeders),
            })

        if cp_report["finding_count"] > 0:
            risk += min(25.0, 10.0 * cp_report["finding_count"])
            patterns.append({
                "id": "CONTROL_PLANE_ANOMALY",
                "severity": "critical" if any(f["severity"] == "critical" for f in cp_report["findings"]) else "high",
                "title": f"{cp_report['finding_count']} control-plane detection(s)",
                "evidence": "; ".join(f["kind"] for f in cp_report["findings"][:3]),
            })

        if quarantined:
            risk += 16.0
            patterns.append({
                "id": "COMPROMISED_PRINCIPAL_OR_SBOM",
                "severity": "high",
                "title": "Revoked or SBOM-quarantined principal detected",
                "evidence": ", ".join(quarantined),
            })

        if engine.hazards > 0:
            risk += 35.0
            patterns.append({
                "id": "LOTO_LIVE_WORK_HAZARD",
                "severity": "critical",
                "title": "Energizing conflict on LOTO-protected bay",
                "evidence": f"{engine.hazards} recorded LOTO hazard(s)",
            })

        if disabled_ctl:
            risk += 18.0 * len(disabled_ctl)
            patterns.append({
                "id": "DEFENSE_LAYER_DEGRADED",
                "severity": "critical" if "token" in disabled_ctl or "loto" in disabled_ctl else "high",
                "title": f"{len(disabled_ctl)} defense control(s) disabled",
                "evidence": ", ".join(disabled_ctl),
            })

        b = engine.budget()
        bud_pct = (b["used"] / max(0.01, b["cap"])) * 100.0
        if bud_pct >= 70.0:
            risk += 14.0
            patterns.append({
                "id": "ROLLING_BUDGET_DEPLETION",
                "severity": "high" if bud_pct >= 90.0 else "medium",
                "title": "Rolling 10-min curtailment budget pressure",
                "evidence": f"{b['used']:.2f} / {b['cap']:.2f} weighted MW ({bud_pct:.0f}%)",
            })

        limit_mw = THERMAL_MW[env["topology"]]
        total_mw = st.total_mw()
        v_pu = st.far_voltage()
        thermal_margin = round(limit_mw - total_mw, 3)
        volt_margin = round(v_pu - V_FLOOR, 4)

        if env["topology"] == "N-1" or thermal_margin < 0.6 or volt_margin < 0.02 or env["fault"]:
            risk += 15.0
            patterns.append({
                "id": "GRID_CONSEQUENCE_STRESS",
                "severity": "high" if (thermal_margin < 0 or volt_margin < 0 or env["fault"]) else "medium",
                "title": f"Tight stability envelope ({env['topology']})",
                "evidence": f"Thermal headroom {thermal_margin:+.2f} MW, Voltage margin {volt_margin:+.3f} pu, fault={env['fault']}",
            })

        if not engine.verify_ledger()["valid"]:
            risk += 25.0
            patterns.append({
                "id": "AUDIT_CHAIN_TAMPERED",
                "severity": "critical",
                "title": "SHA-256 audit ledger verification failed",
                "evidence": "Cryptographic hash/signature mismatch detected",
            })

        risk = int(min(100, round(risk)))
        posture = "CRITICAL" if risk >= 75 else "HIGH" if risk >= 50 else "ELEVATED" if risk >= 25 else "NOMINAL"

        mw_at_risk = round(sum(
            FEEDERS[f["feeder"]]["nominal_mw"] for f in flagged_feeders
        ) + (0.0 if not crit_inc else 1.15), 2)
        endpoints_at_risk = sum(FEEDERS[f["feeder"]]["endpoints"] for f in flagged_feeders)

        recommendations = []
        if disabled_ctl:
            recommendations.append(f"Re-enable bypassed controls ({', '.join(disabled_ctl)}) in Audit & Settings.")
        if chains:
            recommendations.append(f"Investigate {len(chains)} correlated attack chain(s) in AI & Copilot / Threat Forensics.")
        if flagged_feeders:
            recommendations.append("Hold energizing operations on flagged feeders until CT physical witness and meter streams converge.")
        if engine.approvals:
            recommendations.append(f"Review {len(engine.approvals)} pending second-person approval(s) in Incidents.")
        if locked_bays:
            recommendations.append(f"Maintain LOTO clearance on {len(locked_bays)} locked bay(s); verify HSM crew release before closing.")
        if not recommendations:
            recommendations.append("All 6 deterministic defense gates nominal; continue passive telemetry monitoring.")

        return {
            "advisory_only": True,
            "risk_score": risk,
            "posture": posture,
            "open_incidents": len(open_inc),
            "critical_incidents": len(crit_inc),
            "mw_at_risk": mw_at_risk,
            "endpoints_at_risk": endpoints_at_risk,
            "thermal_headroom_mw": thermal_margin,
            "voltage_headroom_pu": volt_margin,
            "budget_utilization_pct": round(bud_pct, 1),
            "patterns": patterns,
            "attack_chains": chains,
            "control_plane": cp_report,
            "recommendations": recommendations,
        }


class ForensicTimelineBuilder:
    """Builds a chronological OT incident & forensic timeline preserving audit integrity."""

    def build(self, engine: Any, anomaly_report: Dict[str, Any], limit: int = 80) -> Dict[str, Any]:
        events = _ledger_events(engine, limit=limit)
        hes_rows = engine.db.get_table_rows("hes_execution_log", limit=40)
        chain = engine.verify_ledger()

        timeline: List[Dict[str, Any]] = []
        for ev in events:
            kind = ev.get("kind", "EVENT")
            category = (
                "IDENTITY" if kind in ("AUTH_LOGIN", "PRINCIPAL") else
                "TELEMETRY" if kind == "FAULT_INJECTED" else
                "FIELD_SAFETY" if kind == "FIELD" else
                "CONTROL_PLANE" if kind in ("COMMAND", "HES_DIRECT", "APPROVAL_REJECTED", "STAGGER_CANCELLED") else
                "INCIDENT" if kind == "INCIDENT" else
                "SYSTEM"
            )
            timeline.append({
                "source": "ledger",
                "seq": ev["seq"],
                "hash_prefix": ev["hash"][:16],
                "at": ev.get("at", "--:--:--"),
                "category": category,
                "kind": kind,
                "summary": self._summarize_event(ev),
                "evidence": {k: v for k, v in ev.items() if k not in ("hash",)},
            })

        for row in reversed(hes_rows[:20]):
            timeline.append({
                "source": "hes_execution_log",
                "seq": None,
                "hash_prefix": str(row.get("command_digest", ""))[:16],
                "at": time.strftime("%H:%M:%S", time.localtime(float(row.get("recorded_at", time.time())))),
                "category": "HES_BOUNDARY",
                "kind": row.get("hes_decision", "HES"),
                "summary": f"{row.get('principal_id')} {row.get('command_type')} -> gate={row.get('gate_status')}, hes={row.get('hes_decision')} (HTTP {row.get('hes_http_status')})",
                "evidence": row,
            })

        for f in anomaly_report["feeders"]:
            if f["severity"] != "normal":
                timeline.append({
                    "source": "telemetry_ml",
                    "seq": None,
                    "hash_prefix": "ML-ADVISORY",
                    "at": time.strftime("%H:%M:%S"),
                    "category": "TELEMETRY_ML",
                    "kind": f["signature"],
                    "summary": f"{f['feeder']} anomaly_score={f['anomaly_score']} ({', '.join(f['drivers'])})",
                    "evidence": f,
                })

        twin_snapshot = {
            "total_mw": round(engine.state.total_mw(), 3),
            "far_voltage_pu": engine.state.far_voltage(),
            "topology": engine.state.env["topology"],
            "feeders": {
                fid: {
                    "closed": f["closed"],
                    "rep_closed": f["rep_closed"],
                    "share": round(f["share"], 2),
                    "stuck": f["stuck"],
                    "locks": len(engine.state.bays[fid]["locks"]),
                    "earthed": engine.state.bays[fid]["earthed"],
                }
                for fid, f in engine.state.feeders.items()
            },
        }

        return {
            "advisory_only": True,
            "audit_chain": chain,
            "timeline_count": len(timeline),
            "timeline": timeline,
            "resulting_twin_state": twin_snapshot,
            "incidents_snapshot": engine.incidents[-15:],
        }

    @staticmethod
    def _summarize_event(ev: Dict[str, Any]) -> str:
        k = ev.get("kind")
        if k == "COMMAND":
            return f"{ev.get('principal')} {ev.get('op')} on {ev.get('target')} -> {ev.get('result')}"
        if k == "FIELD":
            return f"{ev.get('feeder')} {ev.get('action')} by crew {ev.get('crew')} ({'accepted' if ev.get('accepted') else 'refused'})"
        if k == "FAULT_INJECTED":
            return f"Fault '{ev.get('fault')}' on {ev.get('feeder')}"
        if k == "PRINCIPAL":
            return f"Principal {ev.get('principal')}: {ev.get('action')}"
        if k == "HES_DIRECT":
            return f"Direct HES bypass attempt ({'EXECUTED' if ev.get('executed') else 'rejected 401'})"
        if k == "AUTH_LOGIN":
            return f"Operator '{ev.get('username')}' signed in ({ev.get('role')})"
        if k == "INCIDENT":
            return f"Incident {ev.get('id')} -> {ev.get('status')}"
        return json.dumps({x: y for x, y in ev.items() if x not in ("seq", "hash", "at", "kind")})


class SecurityPostureMonitor:
    """Evaluates 7 OT/ICS security posture domains without mutating pipeline controls."""

    def evaluate(self, engine: Any, anomaly_report: Dict[str, Any]) -> Dict[str, Any]:
        st = engine.state
        ctl = st.controls
        chain = engine.verify_ledger()
        flagged = [f for f in anomaly_report["feeders"] if f["severity"] != "normal"]
        bad_p = [pid for pid, p in st.principals.items() if p.get("revoked") or p.get("quarantined") or p.get("cvss", 0) > CVSS_CEILING]
        hes_rows = engine.db.get_table_rows("hes_execution_log", limit=30)
        hes_exec_bypass = [r for r in hes_rows if r.get("gate_status") == "GATE_BYPASSED" and r.get("hes_decision") == "EXECUTED"]
        adapters = engine.adapters.all_status(engine)

        domains = [
            {
                "domain": "Authentication & RBAC Controls",
                "status": "PASS" if len(engine.auth.list_users()) >= 4 else "WARN",
                "evidence": f"{len(engine.auth.list_users())} RBAC accounts active; login lockout + session/API-key enforcement enabled",
            },
            {
                "domain": "Cryptographic Token Validation",
                "status": "FAIL" if (not ctl.get("token") or hes_exec_bypass) else "PASS",
                "evidence": f"Stage 5 token gate {'ACTIVE' if ctl.get('token') else 'DISABLED'}; signer={engine.hes_runner.signer.mode}",
            },
            {
                "domain": "Field Safety (LOTO Protection)",
                "status": "FAIL" if (not ctl.get("loto") or engine.hazards > 0) else "PASS",
                "evidence": f"Stage 3 LOTO interlock {'ACTIVE' if ctl.get('loto') else 'DISABLED'}; live-work hazards={engine.hazards}",
            },
            {
                "domain": "Firmware SBOM & CVSS Compliance",
                "status": "FAIL" if not ctl.get("supplychain") else "WARN" if bad_p else "PASS",
                "evidence": (
                    f"Supply-chain gate {'ACTIVE' if ctl.get('supplychain') else 'DISABLED'}; "
                    + (f"non-compliant/revoked principal(s): {', '.join(bad_p)}" if bad_p else "all principals SBOM-verified & CVSS <= 5.0")
                ),
            },
            {
                "domain": "Telemetry Integrity & Physical Witness",
                "status": "FAIL" if (not ctl.get("telemetry") or not ctl.get("witness")) else "WARN" if flagged else "PASS",
                "evidence": (
                    f"Telemetry/Witness {'ACTIVE' if ctl.get('telemetry') and ctl.get('witness') else 'DEGRADED'}; "
                    f"ML flagged={len(flagged)} feeder(s)"
                ),
            },
            {
                "domain": "SHA-256 Audit Ledger Integrity",
                "status": "PASS" if chain["valid"] else "FAIL",
                "evidence": f"Chain {'INTACT' if chain['valid'] else 'BROKEN at seq ' + str(chain.get('broken_at'))} ({chain.get('count', 0)} entries)",
            },
            {
                "domain": "API & Adapter Health",
                "status": "PASS" if all(a.get("online") for a in adapters) else "WARN",
                "evidence": f"{len(adapters)}/{len(adapters)} adapters online; persistent_db={not engine.store.is_memory}",
            },
        ]

        weights = {"PASS": 1.0, "WARN": 0.55, "FAIL": 0.0}
        score = int(round(100.0 * sum(weights[d["status"]] for d in domains) / len(domains)))
        return {
            "advisory_only": True,
            "posture_score": score,
            "overall": "HEALTHY" if score >= 90 else "DEGRADED" if score >= 65 else "CRITICAL",
            "domains": domains,
        }


class IncidentAdvisor:
    """Generates evidence-backed MITRE ATT&CK for ICS explanations and recommendations."""

    def explain_incident(self, inc: Dict[str, Any], engine: Any) -> Dict[str, Any]:
        stage = int(inc.get("stage", 1))
        mitre_id, mitre_name, default_action = MITRE_ICS_MAP.get(
            stage, ("T0800", "OT Security Event", "Inspect audit ledger and verify substation state.")
        )
        title = inc.get("title", "")
        detail = inc.get("detail", "")
        severity = inc.get("severity", "medium")

        tech_keys: List[str] = []
        if stage == 1:
            tech_keys = ["T0839", "T0859"] if ("SBOM" in detail or "CVSS" in detail or "QUARANTINED" in title) else ["T0859", "T0855"]
        elif stage == 2:
            tech_keys = ["T0832"]
        elif stage == 3:
            tech_keys = ["T0835", "T0855"]
        elif stage == 4:
            tech_keys = ["T0831", "T0813"]
        elif stage == 5:
            tech_keys = ["T0807", "T0855"]
        elif stage == 6:
            tech_keys = ["T0856"]

        assets = [fid for fid in FEEDERS if fid in title or fid in detail]
        assets += [pid for pid in engine.state.principals if pid in title or pid in detail]
        if not assets:
            assets = ["SUBSTATION-CONTROL-PLANE"]

        techniques = [
            {
                "technique_id": k,
                "name": MITRE_ICS_CATALOG[k]["name"],
                "tactic": MITRE_ICS_CATALOG[k]["tactic"],
                "observed_evidence": [f"Incident {inc.get('id')}: {title}", f"Detail: {detail}"],
                "affected_assets": assets,
                "recommendation": MITRE_ICS_CATALOG[k]["recommendation"],
            }
            for k in tech_keys if k in MITRE_ICS_CATALOG
        ]

        root_cause = (
            f"Stage {stage} triggered '{title}' because deterministic validation observed: {detail}. "
            f"Under CEA-2026 zero-trust substation controls, actuation is halted prior to physical relay engagement "
            f"(or flagged by the Stage 6 physical witness)."
        )
        steps = [default_action]
        for t in techniques:
            if t["recommendation"] not in steps:
                steps.append(t["recommendation"])

        anomaly_report = engine.ai.detector.analyze_all(engine.state) if getattr(engine, "ai", None) else {"feeders": []}
        feeder_lofo = [f for f in anomaly_report.get("feeders", []) if f.get("explainability")]

        return {
            "advisory_only": True,
            "incident_id": inc.get("id"),
            "severity": severity,
            "stage": stage,
            "mitre_ics": f"{mitre_id} ({mitre_name})",
            "tactics": sorted({t["tactic"] for t in techniques}),
            "affected_assets": assets,
            "techniques": techniques,
            "observed_evidence": [title, detail],
            "inferred_hypothesis": f"Technical behavior aligns with {', '.join(tech_keys) or mitre_id}; no threat-actor attribution is claimed without external forensic corroboration.",
            "root_cause": root_cause,
            "recommended_actions": steps,
            "feeder_explainability": feeder_lofo,
            "verification": "Confirm ledger integrity is INTACT and verify Posture Monitor in AI & Copilot.",
        }


class ModelIntegrityManager:
    """Canonicalizes, hashes, signs, and verifies the ML anomaly detector baseline."""

    def __init__(self, manifest_path: Optional[str] = None) -> None:
        import os as _os
        self.manifest_path = manifest_path or _os.path.join(BASE_DIR, "vajra_model_manifest.json")
        self.last_status: Dict[str, Any] = {
            "verified": True,
            "status": "UNVERIFIED",
            "model_digest": "",
            "key_id": "",
            "key_thumbprint": "",
            "verified_at": "",
            "failsafe_active": False,
            "reason": "Pending startup verification",
        }

    @staticmethod
    def canonical_digest(payload: Dict[str, Any]) -> Tuple[str, str]:
        canon = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return canon, hashlib.sha256(canon.encode("utf-8")).hexdigest()

    def sign_and_save(self, detector: TelemetryAnomalyDetector, signer: Any, persist_file: bool = True) -> Dict[str, Any]:
        payload = detector.canonical_model_payload()
        _, digest = self.canonical_digest(payload)
        sig = signer.sign(digest.encode("utf-8"))
        manifest = {
            "schema_version": 1,
            "model_payload": payload,
            "model_digest": digest,
            "key_id": signer.key_id,
            "key_thumbprint": signer.key_thumbprint,
            "signer_mode": signer.mode,
            "signature": sig,
            "signed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        if persist_file:
            with open(self.manifest_path, "w", encoding="utf-8") as fh:
                json.dump(manifest, fh, indent=2, sort_keys=True)
        return manifest

    def verify(self, detector: TelemetryAnomalyDetector, signer: Any, engine: Any = None,
               manifest_override: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        import os as _os
        manifest = manifest_override
        if manifest is None:
            if not _os.path.isfile(self.manifest_path):
                manifest = self.sign_and_save(detector, signer, persist_file=not getattr(engine.store, "is_memory", True) if engine else False)
            else:
                with open(self.manifest_path, "r", encoding="utf-8") as fh:
                    manifest = json.load(fh)

        expected_payload = detector.canonical_model_payload()
        _, current_digest = self.canonical_digest(expected_payload)
        stored_digest = str(manifest.get("model_digest", ""))
        sig = str(manifest.get("signature", ""))
        _, manifest_payload_digest = self.canonical_digest(manifest.get("model_payload", {}))

        sig_ok = bool(stored_digest) and signer.verify(stored_digest.encode("utf-8"), sig)
        manifest_match = (stored_digest == manifest_payload_digest)
        runtime_match = (stored_digest == current_digest)
        ok = sig_ok and manifest_match and runtime_match

        if not sig_ok:
            reason = "Cryptographic signature verification failed on model manifest"
        elif not manifest_match:
            reason = "Manifest model_payload digest mismatch (file tampered)"
        elif not runtime_match:
            reason = "Runtime detector parameters differ from signed model manifest"
        else:
            reason = "Canonical model parameters and signature verified"

        detector.set_failsafe(not ok)
        status = {
            "verified": ok,
            "status": "VERIFIED" if ok else "TAMPER_DETECTED_FAILSAFE",
            "model_digest": current_digest,
            "signed_digest": stored_digest,
            "key_id": signer.key_id,
            "key_thumbprint": signer.key_thumbprint,
            "signer_mode": signer.mode,
            "verified_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "failsafe_active": detector.failsafe_active,
            "reason": reason,
        }
        self.last_status = status

        if engine is not None:
            engine.log("MODEL_INTEGRITY", verified=ok, status=status["status"],
                       digest=current_digest[:16], reason=reason)
            if not ok:
                engine.incident("critical", "ML model integrity verification failed", reason, 2)
        return status


class ContainmentAdvisor:
    """Generates advisory containment playbooks; execution requires authorized human approval."""

    SUPPORTED_ACTIONS = {
        "revoke_principal": "Revoke compromised principal & all issued tokens",
        "rotate_epoch": "Rotate principal cryptographic key epoch",
        "tighten_budget": "Tighten rolling 10-min consequence budget to 20%",
        "restrict_scope": "Restrict principal scope to read-only TelemetryPoll",
        "isolate_telemetry": "Isolate compromised feeder telemetry stream (injects safe hold/bias check)",
    }

    def propose_for_incident(self, inc: Dict[str, Any], engine: Any) -> List[Dict[str, Any]]:
        title = inc.get("title", "")
        detail = inc.get("detail", "")
        stage = int(inc.get("stage", 1))
        proposals: List[Dict[str, Any]] = []
        now = time.time()

        matched_pid = next((pid for pid in engine.state.principals if pid in title or pid in detail), None)
        matched_fid = next((fid for fid in FEEDERS if fid in title or fid in detail), None)

        if stage in (1, 5) and matched_pid:
            if "QUARANTINED" in title or "SBOM" in detail or "CVSS" in detail or "Direct" in title:
                proposals.append({
                    "action": "revoke_principal",
                    "target": matched_pid,
                    "params": {},
                    "reason": f"Quarantine/revoke '{matched_pid}' following {title}",
                })
            elif "DENY_DPOP" in title or "TOKEN" in title or "epoch" in detail.lower():
                proposals.append({
                    "action": "rotate_epoch",
                    "target": matched_pid,
                    "params": {},
                    "reason": f"Rotate cryptographic key epoch for '{matched_pid}' after token/DPoP anomaly",
                })
            else:
                proposals.append({
                    "action": "restrict_scope",
                    "target": matched_pid,
                    "params": {"ops": ["TelemetryPoll"]},
                    "reason": f"Restrict '{matched_pid}' operating scope after Stage {stage} violation",
                })
        elif stage == 2:
            tgt = matched_fid or "FEEDER-N04-SEC3"
            proposals.append({
                "action": "isolate_telemetry",
                "target": tgt,
                "params": {},
                "reason": f"Isolate untrusted telemetry stream on {tgt} while physical CT witness is inspected",
            })
        elif stage == 4:
            proposals.append({
                "action": "tighten_budget",
                "target": "ENV",
                "params": {"budget_pct": 20.0},
                "reason": f"Tighten rolling 10-min curtailment budget cap after {title}",
            })
        elif stage in (3, 6):
            tgt = matched_fid or matched_pid or "FEEDER-N04-SEC3"
            proposals.append({
                "action": "tighten_budget",
                "target": "ENV",
                "params": {"budget_pct": 20.0},
                "reason": f"Apply conservative consequence budget ceiling following {title} on {tgt}",
            })

        out = []
        existing = engine.store.load_playbooks(100) if getattr(engine, "store", None) else []
        for p in proposals:
            dup = next((x for x in existing if x["incident_id"] == inc.get("id") and x["action"] == p["action"] and x["target"] == p["target"]), None)
            if dup:
                out.append(dup)
                continue
            pb = {
                "id": f"pb-{uuid.uuid4().hex[:8]}",
                "incident_id": inc.get("id", ""),
                "action": p["action"],
                "target": p["target"],
                "params": p["params"],
                "reason": p["reason"],
                "status": "PENDING_APPROVAL",
                "proposed_by": "VAJRA-AI-ADVISORY",
                "approved_by": "",
                "executed_at": None,
                "result": {},
                "created_at": now,
            }
            if getattr(engine, "store", None) is not None:
                engine.store.save_playbook(pb)
                engine.log("CONTAINMENT_PROPOSED", id=pb["id"], action=pb["action"], target=pb["target"], incident=pb["incident_id"])
            out.append(pb)
        return out

    def execute_approved(self, pb_id: str, approver_user: Dict[str, Any], engine: Any, reject: bool = False) -> Dict[str, Any]:
        if approver_user.get("role") not in ("ADMIN", "APPROVER"):
            raise PermissionError("Explicit APPROVER or ADMIN role required to authorize containment")
        pb = engine.store.get_playbook(pb_id)
        if not pb:
            raise ValueError("containment playbook not found")
        if pb["status"] != "PENDING_APPROVAL":
            raise ValueError(f"playbook already {pb['status']}")

        approver = approver_user["username"]
        if reject:
            pb["status"] = "REJECTED"
            pb["approved_by"] = approver
            pb["executed_at"] = time.time()
            pb["result"] = {"ok": True, "message": f"Rejected by {approver}"}
            engine.store.save_playbook(pb)
            engine.log("CONTAINMENT_REJECTED", id=pb_id, approver=approver, action=pb["action"], target=pb["target"])
            return {"ok": True, "playbook": pb, "message": f"Containment {pb_id} rejected by {approver}"}

        action, target, params = pb["action"], pb["target"], pb.get("params", {})
        if action not in self.SUPPORTED_ACTIONS:
            raise ValueError(f"unsupported containment action: {action}")

        if action == "revoke_principal":
            res = engine.principal({"principal": target, "action": "revoke"})
        elif action == "rotate_epoch":
            res = engine.principal({"principal": target, "action": "rotate"})
        elif action == "tighten_budget":
            cap = float(params.get("budget_pct", 20.0))
            res = engine.settings({"env": {"budget_pct": cap}})
        elif action == "restrict_scope":
            p = engine.state.principals.get(target)
            if not p:
                raise ValueError("unknown principal")
            p["ops"] = list(params.get("ops") or ["TelemetryPoll"])
            engine._persist_state()
            res = {"ok": True, "message": f"Restricted {target} ops to {p['ops']}"}
        elif action == "isolate_telemetry":
            if target not in FEEDERS:
                raise ValueError("unknown feeder")
            engine.state.telemetry[target]["skew_s"] = -9.9
            engine._persist_state()
            res = {"ok": True, "message": f"Isolated telemetry stream {target} (energizing ops held at Stage 2)"}
        else:
            raise ValueError("unhandled containment action")

        pb["status"] = "EXECUTED"
        pb["approved_by"] = approver
        pb["executed_at"] = time.time()
        pb["result"] = res
        engine.store.save_playbook(pb)
        engine.log("CONTAINMENT_EXECUTED", id=pb_id, approver=approver, action=action, target=target, result=res.get("message", "ok"))
        return {"ok": True, "playbook": pb, "message": f"Containment {action} on {target} approved & executed by {approver}"}


class GridCopilot:
    """Grounded natural-language Q&A assistant over live VAJRA-GRID digital twin state."""

    def answer(
        self,
        query: str,
        engine: Any,
        anomaly_report: Dict[str, Any],
        correlation: Dict[str, Any],
        posture: Dict[str, Any],
    ) -> Dict[str, Any]:
        q = (query or "").strip()
        ql = q.lower()
        st = engine.state
        b = engine.budget()
        chain = engine.verify_ledger()
        last = engine.last_run

        if not q:
            return {
                "intent": "help",
                "answer": "Ask me about attack chains, control-plane detections, MITRE ATT&CK for ICS mappings, telemetry/FDI anomalies, forensic timelines, security posture, thermal/voltage margins, or LOTO locks.",
                "suggested_view": "AI & Copilot",
                "advisory_only": True,
            }

        # 1. Attack-chain correlation & control-plane detections
        if any(w in ql for w in ("chain", "correlat", "control plane", "control-plane", "sequence", "brute", "replay", "mitre")):
            chains = correlation.get("attack_chains", [])
            cp = correlation.get("control_plane", {})
            if not chains and not cp.get("finding_count"):
                ans = (
                    f"No correlated multi-stage attack chains or control-plane abuse patterns detected across "
                    f"{cp.get('total_commands_inspected', 0)} inspected commands and {cp.get('hes_rejections_inspected', 0)} HES rejections."
                )
            else:
                chain_txt = "; ".join(
                    f"{c['title']} (conf={c['confidence']:.2f}, assets={','.join(c['affected_assets'])})"
                    for c in chains
                )
                cp_txt = "; ".join(f["kind"] for f in cp.get("findings", []))
                ans = (
                    f"Correlated {len(chains)} attack chain(s) [{chain_txt or 'none'}] and "
                    f"{cp.get('finding_count', 0)} control-plane finding(s) [{cp_txt or 'none'}]. "
                    f"Observed evidence is strictly separated from inferred hypotheses; inspect AI & Copilot for MITRE ICS details."
                )
            return {"intent": "attack_correlation", "answer": ans, "suggested_view": "AI & Copilot", "advisory_only": True}

        # 2. Posture monitoring
        if any(w in ql for w in ("posture", "compliance", "health", "domain")):
            weak = [f"{d['domain']} ({d['status']})" for d in posture["domains"] if d["status"] != "PASS"]
            ans = (
                f"Security Posture Monitor: **{posture['overall']}** ({posture['posture_score']}/100 across 7 OT domains). "
                + (f"Degraded domains: {', '.join(weak)}." if weak else "All 7 domains (Auth, Token, LOTO, SBOM, Telemetry, Audit, API) are PASS.")
            )
            return {"intent": "security_posture", "answer": ans, "suggested_view": "AI & Copilot", "advisory_only": True}

        # 3. Last command / why blocked
        if any(w in ql for w in ("last command", "why", "blocked", "verdict", "trace", "pipeline", "rejected")):
            if not last:
                ans = "No command has been executed since the last reset. Dispatch a command on Live Substation SLD or Command Pipeline, or play any of the 26 scenarios in Attack Lab."
            else:
                failed = [
                    f"S{s['stage']} {s['name']} -> {s['verdict']}"
                    for s in last["trace"] if s["status"] in ("BLOCK", "WARN", "BYPASS")
                ]
                ans = (
                    f"Last command `{last['cmd']['principal']}` -> `{last['cmd']['op']}` on `{last['cmd']['feeder']}` "
                    f"finished with verdict **{last['final']}** in {last['ms']} ms. "
                    + (f"Triggered gates: {'; '.join(failed)}." if failed else "All 6 deterministic stages passed.")
                    + " (Advisory: inspect Command Pipeline for per-check details.)"
                )
            return {"intent": "command_trace", "answer": ans, "suggested_view": "Command Pipeline", "advisory_only": True}

        # 4. Telemetry / FDI / anomaly detection
        if any(w in ql for w in ("fdi", "anomal", "telemetry", "spoof", "ramp", "meter", "drift", "trust")):
            flagged = [f for f in anomaly_report["feeders"] if f["severity"] != "normal"]
            if not flagged:
                ans = (
                    f"ML Telemetry Monitor ({anomaly_report['model_backend']}) reports all 4 feeders NOMINAL "
                    f"(peak anomaly score {anomaly_report['peak_score']:.2f}). No FDI, replay, or ramp drift detected."
                )
            else:
                desc = "; ".join(
                    f"{f['feeder']} [{f['signature']}, score={f['anomaly_score']:.2f}, trust={f['trust']:.2f}, drivers={', '.join(f['drivers'])}]"
                    for f in flagged
                )
                ans = (
                    f"Detected {len(flagged)} anomalous telemetry stream(s): {desc}. "
                    f"Advisory: Stage 2 will hold energizing commands if trust < 0.65 and tighten rolling curtailment budgets."
                )
            return {"intent": "telemetry_anomaly", "answer": ans, "suggested_view": "Telemetry", "advisory_only": True}

        # 5. Incidents / alerts / recommendations
        if any(w in ql for w in ("incident", "alert", "recommend", "next", "critical", "approv", "forensic", "timeline")):
            open_inc = [i for i in engine.incidents if i["status"] != "closed"]
            ans = (
                f"Risk posture is **{correlation['posture']}** ({correlation['risk_score']}/100). "
                f"Open incidents: {len(open_inc)} ({correlation['critical_incidents']} critical). "
                f"Pending 2nd-person approvals: {len(engine.approvals)}. "
                f"Top advisory recommendations: {' | '.join(correlation['recommendations'])}"
            )
            return {"intent": "incident_triage", "answer": ans, "suggested_view": "Incidents", "advisory_only": True}

        # 6. LOTO / Field safety
        if any(w in ql for w in ("loto", "lock", "earth", "crew", "safety", "bay")):
            locked = [
                f"{fid} (locks={len(bays['locks'])}, earthed={bays['earthed']})"
                for fid, bays in st.bays.items() if bays["locks"] or bays["earthed"]
            ]
            ans = (
                f"Field Safety (Stage 3): {len(locked)} bay(s) currently locked/earthed"
                + (f": {', '.join(locked)}." if locked else " (all bays clear).")
                + f" Recorded live-work hazards: {engine.hazards}."
            )
            return {"intent": "loto_safety", "answer": ans, "suggested_view": "Field Safety", "advisory_only": True}

        # 7. Grid physics
        if any(w in ql for w in ("load", "mw", "volt", "thermal", "margin", "n-1", "budget", "surge", "clpu")):
            ans = (
                f"11 kV Cluster Load: {st.total_mw():.2f} / {THERMAL_MW[st.env['topology']]:.2f} MW "
                f"(Topology: {st.env['topology']}, thermal headroom {correlation['thermal_headroom_mw']:+.2f} MW, "
                f"CLPU surge {st.surge_mw():.2f} MW). Far-end voltage: {st.far_voltage():.3f} pu "
                f"(floor {V_FLOOR} pu). Rolling 10-min budget: {b['used']:.2f} / {b['cap']:.2f} weighted MW "
                f"({correlation['budget_utilization_pct']:.0f}% used)."
            )
            return {"intent": "grid_physics", "answer": ans, "suggested_view": "Consequence", "advisory_only": True}

        # 8. Ledger / audit / principal / SBOM
        if any(w in ql for w in ("ledger", "audit", "hash", "tamper", "sbom", "cvss", "principal", "key")):
            bad_p = [pid for pid, p in st.principals.items() if p["revoked"] or p["quarantined"] or p["cvss"] > CVSS_CEILING]
            ans = (
                f"SHA-256 Audit Ledger: {'INTACT' if chain['valid'] else 'BROKEN at seq ' + str(chain.get('broken_at'))} "
                f"({chain.get('count', 0)} entries, signer: {engine.hes_runner.signer.mode}). "
                + (f"Principals flagged/quarantined: {', '.join(bad_p)}." if bad_p else "All 4 principals active & SBOM-attested.")
            )
            return {"intent": "audit_identity", "answer": ans, "suggested_view": "Audit & Settings", "advisory_only": True}

        # 9. Scenario lookup
        for sid, sc in SCENARIOS.items():
            if sid in ql or sc["title"].lower() in ql:
                ans = (
                    f"Scenario `{sid}` ({sc['module']} · {'Benign' if sc['benign'] else 'Attack'}): "
                    f"**{sc['title']}** — Vector: {sc['attack']} Detection: {sc['detect']} Response: {sc['respond']}"
                )
                return {"intent": "scenario_info", "answer": ans, "suggested_view": "Attack Lab", "advisory_only": True}

        ans = (
            f"VAJRA-GRID Summary — Posture: **{correlation['posture']}** (risk {correlation['risk_score']}/100, "
            f"security posture {posture['posture_score']}/100) | Load: {st.total_mw():.2f}/{THERMAL_MW[st.env['topology']]:.2f} MW | "
            f"Voltage: {st.far_voltage():.3f} pu | ML Peak Anomaly: {anomaly_report['peak_score']:.2f} | "
            f"Attack Chains: {len(correlation.get('attack_chains', []))} | Open Incidents: {correlation['open_incidents']} | "
            f"Audit Chain: {'INTACT' if chain['valid'] else 'BROKEN'}. "
            f"Top recommendation: {correlation['recommendations'][0]}"
        )
        return {"intent": "status_summary", "answer": ans, "suggested_view": "Overview", "advisory_only": True}


class VajraAIEngine:
    """Facade combining ML anomaly detection, OT/ICS correlation, model integrity, containment, and Copilot."""

    def __init__(self) -> None:
        self.detector = TelemetryAnomalyDetector()
        self.correlator = ThreatCorrelator()
        self.forensics = ForensicTimelineBuilder()
        self.posture_monitor = SecurityPostureMonitor()
        self.advisor = IncidentAdvisor()
        self.integrity = ModelIntegrityManager()
        self.containment = ContainmentAdvisor()
        self.copilot = GridCopilot()

    @staticmethod
    def make_integrity_manager(manifest_path: Optional[str] = None) -> ModelIntegrityManager:
        return ModelIntegrityManager(manifest_path=manifest_path)

    def analyze(self, engine: Any, persist: bool = False) -> Dict[str, Any]:
        anomaly = self.detector.analyze_all(engine.state)
        correlation = self.correlator.analyze(engine, anomaly)
        posture = self.posture_monitor.evaluate(engine, anomaly)
        if persist and getattr(engine, "store", None) is not None and not engine.store.is_memory:
            for ch in correlation.get("attack_chains", []):
                digest = hashlib.sha256(json.dumps(ch["observed_evidence"], sort_keys=True).encode()).hexdigest()[:10]
                engine.store.save_ai_insight({
                    "id": f"chain-{ch['chain_id']}-{digest}",
                    "kind": "CORRELATED_ATTACK_CHAIN",
                    "feeder_id": ch["affected_assets"][0] if ch["affected_assets"] else "ALL",
                    "score": ch["confidence"],
                    "severity": ch["severity"],
                    "summary": ch["title"],
                    "details": ch,
                    "created_at": time.time(),
                })
            for cp in correlation.get("control_plane", {}).get("findings", []):
                engine.store.save_ai_insight({
                    "id": f"cp-{cp['id']}",
                    "kind": "CONTROL_PLANE_DETECTION",
                    "feeder_id": cp.get("principal") or "CONTROL_PLANE",
                    "score": 0.9 if cp["severity"] == "critical" else 0.75,
                    "severity": cp["severity"],
                    "summary": cp["hypothesis"],
                    "details": cp,
                    "created_at": time.time(),
                })
        return {
            "advisory_only": True,
            "generated_at": time.time(),
            "telemetry_ml": anomaly,
            "correlation": correlation,
            "security_posture": posture,
            "model_integrity": self.integrity.last_status,
        }

    def forensic_timeline(self, engine: Any, limit: int = 80) -> Dict[str, Any]:
        anomaly = self.detector.analyze_all(engine.state)
        return self.forensics.build(engine, anomaly, limit=limit)

    def explain_incident(self, inc: Dict[str, Any], engine: Any) -> Dict[str, Any]:
        return self.advisor.explain_incident(inc, engine)

    def ask_copilot(self, query: str, engine: Any, username: str = "operator") -> Dict[str, Any]:
        analysis = self.analyze(engine, persist=True)
        res = self.copilot.answer(
            query, engine, analysis["telemetry_ml"], analysis["correlation"], analysis["security_posture"]
        )
        turn_id = f"cop-{uuid.uuid4().hex[:10]}"
        if engine.store is not None:
            engine.store.save_copilot_turn(
                turn_id, username, query, res["answer"], res["intent"],
                {"risk_score": analysis["correlation"]["risk_score"], "posture": analysis["correlation"]["posture"]},
            )
        return {
            "id": turn_id,
            "query": query,
            "username": username,
            **res,
            "timestamp": time.strftime("%H:%M:%S"),
        }
