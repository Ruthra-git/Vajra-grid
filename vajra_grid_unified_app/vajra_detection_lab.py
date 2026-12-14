#!/usr/bin/env python3
"""
VAJRA-GRID Detection Lab, Evasion Curve, Baseline Ablation & Threat Correlator Validation.

NOTE: All evaluations in this module are synthetic digital-twin benchmarks generated from
VAJRA-GRID's 11 kV substation physics and scenario suite—not field-validated utility performance.
"""
import functools
import math
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import StandardScaler

from vajra_pipeline_stages import FEEDERS, RESIDUAL_PCT, SKEW_LIMIT_S
from vajra_scenarios import SCENARIOS

ATTACK_CATEGORIES = (
    "PHANTOM_LOAD_SPOOF",
    "STALE_REPLAY",
    "SLOW_RAMP_FDI",
    "CLOCK_SKEW_INJECTION",
    "SEQ_DESYNC",
    "STUCK_BREAKER_DIVERGENCE",
)

FEATURE_NAMES = (
    "power_residual",
    "clock_skew",
    "sequence_jump",
    "telemetry_drift",
    "breaker_ack_mismatch",
)


def _compute_cusum_ewma_from_series(series: List[float]) -> Tuple[float, float, float]:
    pos_c, neg_c, k = 0.0, 0.0, 1.2
    for r in series[-20:]:
        pos_c = max(0.0, pos_c + r - k)
        neg_c = max(0.0, neg_c - r - k)
    cusum = max(pos_c, neg_c)
    ewma = 0.0
    for r in series[-20:]:
        ewma = 0.35 * r + 0.65 * ewma
    d_rate = abs(series[-1] - series[-2]) if len(series) >= 2 else abs(series[-1])
    return round(cusum, 4), round(abs(ewma), 4), round(d_rate, 4)


def generate_split(seed: int, n_benign: int = 360, n_per_attack: int = 60,
                   include_attacks: bool = True) -> List[Dict[str, Any]]:
    """Generates an independent synthetic telemetry split without sharing state across splits."""
    rng = np.random.default_rng(seed)
    rows: List[Dict[str, Any]] = []

    for _ in range(n_benign):
        # Realistic nominal operation with occasional benign 1-packet seq gap (<= SEQ_GAP_LIMIT)
        # and rare 2-packet burst / 1-sample switching lag (0.2% transient rate)
        noise_series = [0.0 if rng.random() < 0.4 else float(rng.normal(0.0, 0.75)) for _ in range(15)]
        res_pct = abs(noise_series[-1])
        abs_skew = 0.0 if rng.random() < 0.4 else abs(float(rng.normal(0.0, 0.28)))
        r_seq = rng.random()
        abs_seq = 2.0 if r_seq < 0.003 else (1.0 if r_seq < 0.043 else 0.0)
        ack_diff = 1.0 if rng.random() < 0.002 else 0.0
        cusum, ewma, d_rate = _compute_cusum_ewma_from_series(noise_series)
        rows.append({
            "label": 0,
            "category": "BENIGN",
            "features": [res_pct, abs_skew, abs_seq, d_rate, ack_diff],
            "cusum": cusum,
            "ewma": ewma,
            "delay_s": 0.0,
        })

    if not include_attacks:
        return rows

    for _ in range(n_per_attack):
        # 1. PHANTOM_LOAD_SPOOF
        bias_pct = float(rng.uniform(10.0, 70.0))
        series = [bias_pct + float(rng.normal(0.0, 0.6)) for _ in range(6)]
        cusum, ewma, d_rate = _compute_cusum_ewma_from_series(series)
        rows.append({
            "label": 1, "category": "PHANTOM_LOAD_SPOOF",
            "features": [abs(series[-1]), abs(float(rng.normal(0.0, 0.25))), 0.0, d_rate, 0.0],
            "cusum": cusum, "ewma": ewma, "delay_s": 1.0,
        })

        # 2. STALE_REPLAY
        age = float(rng.uniform(3.0, 18.0))
        res_rep = float(rng.uniform(2.0, 35.0))
        series = [res_rep + float(rng.normal(0.0, 0.4)) for _ in range(4)]
        cusum, ewma, d_rate = _compute_cusum_ewma_from_series(series)
        rows.append({
            "label": 1, "category": "STALE_REPLAY",
            "features": [res_rep, age, float(max(2, int(age))), d_rate, 0.0],
            "cusum": cusum, "ewma": ewma, "delay_s": 1.0,
        })

        # 3. SLOW_RAMP_FDI (stays below 8.5% static residual threshold on most steps, caught by CUSUM/EWMA)
        step = float(rng.uniform(0.45, 0.85))
        series = [min(7.8, step * (t + 1) + float(rng.normal(0.0, 0.25))) for t in range(12)]
        cusum, ewma, d_rate = _compute_cusum_ewma_from_series(series)
        # Detection delay = first step where CUSUM exceeds ~5.0
        c_run, delay_s = 0.0, 12.0
        for idx, r in enumerate(series, 1):
            c_run = max(0.0, c_run + r - 1.2)
            if c_run >= 5.0:
                delay_s = float(idx)
                break
        rows.append({
            "label": 1, "category": "SLOW_RAMP_FDI",
            "features": [abs(series[-1]), abs(float(rng.normal(0.0, 0.25))), 0.0, max(d_rate, step), 0.0],
            "cusum": cusum, "ewma": ewma, "delay_s": delay_s,
        })

        # 4. CLOCK_SKEW_INJECTION
        skew = float(rng.uniform(2.8, 14.0))
        series = [float(rng.normal(0.0, 0.5)) for _ in range(5)]
        cusum, ewma, d_rate = _compute_cusum_ewma_from_series(series)
        rows.append({
            "label": 1, "category": "CLOCK_SKEW_INJECTION",
            "features": [abs(series[-1]), skew, 0.0, d_rate, 0.0],
            "cusum": cusum, "ewma": ewma, "delay_s": 1.0,
        })

        # 5. SEQ_DESYNC (discrete sequence jump >= 2)
        seq = float(rng.integers(2, 14))
        series = [float(rng.normal(0.0, 0.5)) for _ in range(5)]
        cusum, ewma, d_rate = _compute_cusum_ewma_from_series(series)
        rows.append({
            "label": 1, "category": "SEQ_DESYNC",
            "features": [abs(series[-1]), abs(float(rng.normal(0.0, 0.25))), seq, d_rate, 0.0],
            "cusum": cusum, "ewma": ewma, "delay_s": 1.0,
        })

        # 6. STUCK_BREAKER_DIVERGENCE
        res_stk = float(rng.uniform(15.0, 100.0))
        series = [res_stk for _ in range(3)]
        cusum, ewma, d_rate = _compute_cusum_ewma_from_series(series)
        rows.append({
            "label": 1, "category": "STUCK_BREAKER_DIVERGENCE",
            "features": [res_stk, abs(float(rng.normal(0.0, 0.2))), 0.0, d_rate, 1.0],
            "cusum": cusum, "ewma": ewma, "delay_s": 1.0,
        })

    return rows


def _fit_if_variant(train_rows: List[Dict[str, Any]], mode: str, seed: int = 42) -> Tuple[StandardScaler, IsolationForest]:
    rng = np.random.default_rng(seed)
    X = np.array([r["features"] for r in train_rows], dtype=float)
    if mode == "original_constant_zero":
        X[:, 2] = 0.0
        X[:, 4] = 0.0
    elif mode == "naive_tiny_jitter":
        X[:, 2] = rng.normal(0.0, 1e-4, len(X))
        X[:, 4] = rng.normal(0.0, 1e-4, len(X))
    elif mode == "corrected_nominal":
        # Align sequence feature with SEQ_GAP_LIMIT=1 deadband: excess_seq = max(0, |seq| - 1)
        X[:, 2] = np.maximum(0.0, X[:, 2] - 1.0)
    else:
        raise ValueError(f"Unknown baseline mode: {mode}")

    scaler = StandardScaler()
    Xs = scaler.fit_transform(X)
    model = IsolationForest(n_estimators=80, contamination=0.01, random_state=seed)
    model.fit(Xs)
    return scaler, model


def _score_if(scaler: StandardScaler, model: IsolationForest, rows: List[Dict[str, Any]],
              use_seq_deadband: bool = False) -> np.ndarray:
    X = np.array([r["features"] for r in rows], dtype=float)
    if use_seq_deadband:
        X[:, 2] = np.maximum(0.0, X[:, 2] - 1.0)
    Xs = scaler.transform(X)
    df = model.decision_function(Xs)
    return 1.0 / (1.0 + np.exp(20.0 * df + 0.5))


def _bootstrap_auroc(y_true: np.ndarray, y_score: np.ndarray, n_boot: int = 80, seed: int = 77) -> Tuple[float, Tuple[float, float]]:
    if len(np.unique(y_true)) < 2:
        return 0.5, (0.5, 0.5)
    auc = float(roc_auc_score(y_true, y_score))
    rng = np.random.default_rng(seed)
    boots: List[float] = []
    n = len(y_true)
    for _ in range(n_boot):
        idx = rng.integers(0, n, n)
        yt, ys = y_true[idx], y_score[idx]
        if len(np.unique(yt)) < 2:
            continue
        boots.append(float(roc_auc_score(yt, ys)))
    if not boots:
        return round(auc, 4), (round(auc, 4), round(auc, 4))
    lo, hi = float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))
    return round(auc, 4), (round(lo, 4), round(hi, 4))


def _metrics_at_threshold(y_true: np.ndarray, y_score: np.ndarray, thr: float) -> Dict[str, Any]:
    pred = (y_score >= thr).astype(int)
    tp = int(np.sum((pred == 1) & (y_true == 1)))
    fp = int(np.sum((pred == 1) & (y_true == 0)))
    tn = int(np.sum((pred == 0) & (y_true == 0)))
    fn = int(np.sum((pred == 0) & (y_true == 1)))
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    fpr = fp / max(1, fp + tn)
    return {
        "threshold": round(float(thr), 4),
        "tpr": round(rec, 4),
        "fpr": round(fpr, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
    }


def _score_detector(name: str, rows: List[Dict[str, Any]], scaler: StandardScaler, model: IsolationForest) -> np.ndarray:
    if name == "static_residual":
        return np.array([min(1.0, r["features"][0] / 20.0) for r in rows], dtype=float)
    if name == "cusum":
        return np.array([min(1.0, r["cusum"] / 15.0) for r in rows], dtype=float)
    if name == "ewma":
        return np.array([min(1.0, r["ewma"] / 12.0) for r in rows], dtype=float)
    if name == "isolation_forest":
        return _score_if(scaler, model, rows, use_seq_deadband=True)
    if name == "full_hybrid":
        if_s = _score_if(scaler, model, rows, use_seq_deadband=True)
        out = np.zeros(len(rows), dtype=float)
        for i, r in enumerate(rows):
            res_pct, skew, seq, _, ack = r["features"]
            cusum_n = min(1.0, r["cusum"] / 15.0)
            rule = 0.0
            if res_pct > RESIDUAL_PCT or skew > SKEW_LIMIT_S or seq > 1.0 or ack > 0.0:
                rule = 0.92
            out[i] = min(1.0, max(float(if_s[i]), 0.7 * float(if_s[i]) + 0.3 * cusum_n, rule))
        return out
    raise ValueError(f"Unknown detector: {name}")


@functools.lru_cache(maxsize=1)
def compare_isolation_forest_baselines() -> Dict[str, Any]:
    """Validates original, naive tiny-jitter, and corrected IsolationForest baselines on held-out splits."""
    train_rows = generate_split(101, n_benign=600, include_attacks=False)
    val_rows = generate_split(202, n_benign=250, n_per_attack=30, include_attacks=True)
    test_rows = generate_split(303, n_benign=400, n_per_attack=60, include_attacks=True)

    y_val = np.array([r["label"] for r in val_rows])
    y_test = np.array([r["label"] for r in test_rows])

    variants = {}
    for mode in ("original_constant_zero", "naive_tiny_jitter", "corrected_nominal"):
        deadband = (mode == "corrected_nominal")
        scaler, model = _fit_if_variant(train_rows, mode)
        s_val = _score_if(scaler, model, val_rows, use_seq_deadband=deadband)
        val_benign_scores = s_val[y_val == 0]
        thr = float(np.percentile(val_benign_scores, 99.0)) + 1e-9
        s_test = _score_if(scaler, model, test_rows, use_seq_deadband=deadband)
        overall_auc, overall_ci = _bootstrap_auroc(y_test, s_test)
        overall_m = _metrics_at_threshold(y_test, s_test, thr)

        benign_seq1 = [r for r in test_rows if r["label"] == 0 and r["features"][2] == 1.0]
        seq1_fpr = float(np.mean(_score_if(scaler, model, benign_seq1, use_seq_deadband=deadband) >= thr)) if benign_seq1 else 0.0

        per_attack = {}
        for cat in ATTACK_CATEGORIES:
            sub_idx = [i for i, r in enumerate(test_rows) if r["label"] == 0 or r["category"] == cat]
            yt = y_test[sub_idx]
            ys = s_test[sub_idx]
            auc, ci = _bootstrap_auroc(yt, ys)
            per_attack[cat] = {"auroc": auc, "ci_95": list(ci), **_metrics_at_threshold(yt, ys, thr)}

        variants[mode] = {
            "scaler_seq_scale": round(float(scaler.scale_[2]), 6),
            "scaler_ack_scale": round(float(scaler.scale_[4]), 6),
            "overall_auroc": overall_auc,
            "overall_ci_95": list(overall_ci),
            "benign_seq1_fpr": round(seq1_fpr, 4),
            **overall_m,
            "per_attack": per_attack,
        }

    # Feature ablation on corrected_nominal
    scaler_c, model_c = _fit_if_variant(train_rows, "corrected_nominal")
    base_scores = _score_if(scaler_c, model_c, test_rows, use_seq_deadband=True)
    base_auc, _ = _bootstrap_auroc(y_test, base_scores)
    ablation = []
    for f_idx, fname in enumerate(FEATURE_NAMES):
        tr_ab = [dict(r, features=[0.0 if j == f_idx else v for j, v in enumerate(r["features"])]) for r in train_rows]
        te_ab = [dict(r, features=[0.0 if j == f_idx else v for j, v in enumerate(r["features"])]) for r in test_rows]
        sc_a, mo_a = _fit_if_variant(tr_ab, "corrected_nominal")
        s_ab = _score_if(sc_a, mo_a, te_ab, use_seq_deadband=True)
        auc_ab, _ = _bootstrap_auroc(y_test, s_ab)
        ablation.append({
            "removed_feature": fname,
            "auroc_without_feature": auc_ab,
            "delta_auroc": round(auc_ab - base_auc, 4),
        })

    return {
        "disclaimer": "Synthetic digital-twin evaluation only; not field-validated utility performance.",
        "split_sizes": {"train_benign": len(train_rows), "val": len(val_rows), "test": len(test_rows)},
        "finding": (
            "Tiny continuous Gaussian jitter (std=1e-4) causes StandardScaler to amplify unit discrete seq/ack "
            "steps by ~10,000x, creating scaling distortion and high false-positive rates on legitimate |seq_jump|=1. "
            "The corrected baseline models discrete nominal seq/ack distributions directly on train only."
        ),
        "baselines": variants,
        "feature_ablation": ablation,
    }


@functools.lru_cache(maxsize=1)
def run_detection_lab() -> Dict[str, Any]:
    """Compares 5 detector configurations across all 6 attack categories on held-out test split."""
    train_rows = generate_split(101, n_benign=600, include_attacks=False)
    val_rows = generate_split(202, n_benign=250, n_per_attack=30, include_attacks=True)
    test_rows = generate_split(303, n_benign=400, n_per_attack=60, include_attacks=True)

    scaler, model = _fit_if_variant(train_rows, "corrected_nominal")
    y_val = np.array([r["label"] for r in val_rows])
    y_test = np.array([r["label"] for r in test_rows])

    detectors = ("static_residual", "cusum", "ewma", "isolation_forest", "full_hybrid")
    results: Dict[str, Any] = {}

    for det in detectors:
        s_val = _score_detector(det, val_rows, scaler, model)
        # Calibrate 1% FPR threshold strictly on validation benign samples
        thr_1pct = float(np.percentile(s_val[y_val == 0], 99.0)) + 1e-9

        t0 = time.perf_counter()
        s_test = _score_detector(det, test_rows, scaler, model)
        infer_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        auc, ci = _bootstrap_auroc(y_test, s_test)
        overall_m = _metrics_at_threshold(y_test, s_test, thr_1pct)

        per_attack = {}
        delays = []
        for cat in ATTACK_CATEGORIES:
            sub_idx = [i for i, r in enumerate(test_rows) if r["label"] == 0 or r["category"] == cat]
            atk_only = [i for i, r in enumerate(test_rows) if r["category"] == cat]
            yt, ys = y_test[sub_idx], s_test[sub_idx]
            c_auc, c_ci = _bootstrap_auroc(yt, ys)
            c_m = _metrics_at_threshold(yt, ys, thr_1pct)
            det_delays = [test_rows[i]["delay_s"] for i in atk_only if s_test[i] >= thr_1pct]
            avg_delay_s = round(float(np.mean(det_delays)), 2) if det_delays else None
            if avg_delay_s is not None:
                delays.append(avg_delay_s)
            per_attack[cat] = {
                "auroc": c_auc,
                "ci_95": list(c_ci),
                "tpr_at_1pct_fpr": c_m["tpr"],
                "avg_delay_s": avg_delay_s,
                **c_m,
            }

        results[det] = {
            "auroc": auc,
            "ci_95": list(ci),
            "tpr_at_1pct_fpr": overall_m["tpr"],
            "avg_detection_delay_s": round(float(np.mean(delays)), 2) if delays else None,
            "batch_inference_ms": infer_ms,
            "per_sample_ms": round(infer_ms / len(test_rows), 4),
            **overall_m,
            "per_attack": per_attack,
        }

    return {
        "disclaimer": "Synthetic digital-twin benchmark only; not field-validated utility performance.",
        "split_sizes": {"train_benign": len(train_rows), "val": len(val_rows), "test": len(test_rows)},
        "detectors": results,
    }


@functools.lru_cache(maxsize=2)
def run_evasion_sweep(n_trials: int = 60, reliability_prob: float = 0.90) -> Dict[str, Any]:
    """Reproducible phantom-load bias sweep comparing all 5 detectors at their 1% FPR operating points."""
    train_rows = generate_split(101, n_benign=600, include_attacks=False)
    val_rows = generate_split(202, n_benign=250, n_per_attack=30, include_attacks=True)
    scaler, model = _fit_if_variant(train_rows, "corrected_nominal")
    y_val = np.array([r["label"] for r in val_rows])

    nominal_mw = FEEDERS["FEEDER-N04-SEC2"]["nominal_mw"]
    biases_mw = [0.00, 0.02, 0.04, 0.06, 0.08, 0.10, 0.12, 0.16, 0.22, 0.30, 0.45, 0.70, 1.00]
    detectors = ("static_residual", "cusum", "ewma", "isolation_forest", "full_hybrid")

    thresholds = {}
    val_cont = [r for r in val_rows if r["label"] == 0 and r["features"][2] <= 1.0 and r["features"][4] == 0.0]
    for det in detectors:
        s_val = _score_detector(det, val_cont, scaler, model)
        thresholds[det] = float(np.percentile(s_val, 99.0)) + 1e-9

    rng = np.random.default_rng(404)
    curves: Dict[str, List[Dict[str, Any]]] = {d: [] for d in detectors}
    min_reliable: Dict[str, Optional[float]] = {d: None for d in detectors}

    for bias_mw in biases_mw:
        bias_pct = (bias_mw / nominal_mw) * 100.0
        sweep_rows = []
        for _ in range(n_trials):
            series = [bias_pct + (0.0 if rng.random() < 0.3 else float(rng.normal(0.0, 0.65))) for _ in range(10)]
            cusum, ewma, d_rate = _compute_cusum_ewma_from_series(series)
            skew = 0.0 if rng.random() < 0.4 else abs(float(rng.normal(0.0, 0.25)))
            sweep_rows.append({
                "label": 0 if bias_mw == 0.0 else 1,
                "category": "SWEEP",
                "features": [abs(series[-1]), skew, 0.0, d_rate, 0.0],
                "cusum": cusum,
                "ewma": ewma,
            })

        for det in detectors:
            scores = _score_detector(det, sweep_rows, scaler, model)
            p_det = round(float(np.mean(scores >= thresholds[det])), 4)
            curves[det].append({
                "bias_mw": bias_mw,
                "bias_pct_nominal": round(bias_pct, 1),
                "detection_prob": p_det,
            })
            if bias_mw > 0.0 and min_reliable[det] is None and p_det >= reliability_prob:
                min_reliable[det] = bias_mw

    return {
        "disclaimer": "Synthetic digital-twin phantom-load sweep on FEEDER-N04-SEC2 (nominal 1.42 MW); not field-validated.",
        "criterion": f"Minimum reliably detectable bias defined as detection probability >= {reliability_prob:.2f} over N={n_trials} independent trials at the 1% FPR validation threshold.",
        "n_trials_per_point": n_trials,
        "reliability_criterion": reliability_prob,
        "fp_operating_point_bias_mw": 0.0,
        "biases_mw": biases_mw,
        "min_reliably_detectable_bias_mw": min_reliable,
        "curves": curves,
    }


GROUND_TRUTH_CHAIN_BY_SCENARIO = {
    "id_rotation": "BENIGN_NONE",
    "id_revoked": "IDENTITY_HES",
    "id_scope": "IDENTITY_HES",
    "id_sbom": "IDENTITY_HES",
    "id_zone": "IDENTITY_HES",
    "tk_valid": "BENIGN_NONE",
    "tk_dpop": "IDENTITY_HES",
    "tk_direct": "IDENTITY_HES",
    "tk_tamper": "IDENTITY_HES",
    "tk_nonce": "IDENTITY_HES",
    "tk_expired": "IDENTITY_HES",
    "tl_normal": "BENIGN_NONE",
    "tl_phantom": "TELEMETRY_FDI",
    "tl_replay": "TELEMETRY_FDI",
    "tl_ramp": "TELEMETRY_FDI",
    "tl_ack": "TELEMETRY_FDI",
    "lo_normal": "BENIGN_NONE",
    "lo_reclose": "LOTO_SAFETY",
    "lo_forged": "LOTO_SAFETY",
    "lo_earth": "LOTO_SAFETY",
    "lo_dual": "LOTO_SAFETY",
    "cq_mass": "CONSEQUENCE_DRAIN",
    "cq_n1": "CONSEQUENCE_DRAIN",
    "cq_fault": "CONSEQUENCE_DRAIN",
    "cq_slow": "CONSEQUENCE_DRAIN",
    "cq_restore": "BENIGN_NONE",
}

CHAIN_ID_TO_CATEGORY = {
    "CHAIN-IDENTITY-HES-BOUNDARY": "IDENTITY_HES",
    "CHAIN-TELEMETRY-FDI-SWITCHING": "TELEMETRY_FDI",
    "CHAIN-LOTO-FIELD-SAFETY": "LOTO_SAFETY",
    "CHAIN-CONSEQUENCE-DRAIN": "CONSEQUENCE_DRAIN",
}


def evaluate_threat_correlator() -> Dict[str, Any]:
    """
    Validates ThreatCorrelator across all 26 labelled scenarios without exposing labels during prediction.
    Distinguishes single-signal attack detection from multi-signal attack-chain classification.
    """
    import vajra_unified_pipeline as app

    categories = ["BENIGN_NONE", "IDENTITY_HES", "TELEMETRY_FDI", "LOTO_SAFETY", "CONSEQUENCE_DRAIN"]
    confusion = {gt: {pred: 0 for pred in categories} for gt in categories}
    rows_out = []
    missed = []
    incorrect = []

    for sid in SCENARIOS:
        gt = GROUND_TRUTH_CHAIN_BY_SCENARIO[sid]
        eng = app.Engine()
        try:
            eng.play(sid)
            # ThreatCorrelator inspects ONLY live engine state, ledger, HES log, and telemetry—zero scenario labels!
            ai = eng.ai.analyze(eng, persist=False)
            chains = ai["correlation"]["attack_chains"]
            if not chains:
                pred = "BENIGN_NONE"
            else:
                # Choose primary chain by highest severity then confidence
                sev_rank = {"critical": 3, "high": 2, "medium": 1, "low": 0}
                best = max(chains, key=lambda c: (sev_rank.get(c["severity"], 0), c["confidence"]))
                pred = CHAIN_ID_TO_CATEGORY.get(best["chain_id"], "BENIGN_NONE")
        finally:
            eng.db.conn.close()

        confusion[gt][pred] += 1
        correct = (pred == gt)
        rec = {"scenario": sid, "expected": gt, "predicted": pred, "correct": correct, "chains_count": len(chains)}
        rows_out.append(rec)
        if not correct:
            if pred == "BENIGN_NONE":
                missed.append(rec)
            else:
                incorrect.append(rec)

    total = len(rows_out)
    accuracy = round(sum(1 for r in rows_out if r["correct"]) / max(1, total), 4)
    per_category = {}
    for c in categories:
        tp = confusion[c][c]
        fp = sum(confusion[g][c] for g in categories if g != c)
        fn = sum(confusion[c][p] for p in categories if p != c)
        prec = tp / max(1, tp + fp)
        rec = tp / max(1, tp + fn)
        f1 = (2 * prec * rec) / max(1e-9, prec + rec) if (prec + rec) > 0 else 0.0
        per_category[c] = {
            "support": sum(confusion[c].values()),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
        }

    return {
        "disclaimer": "Synthetic digital-twin scenario evaluation; correlator receives no scenario IDs or labels.",
        "distinction_note": (
            "Attack detection identifies whether an anomalous/malicious event occurred at a stage or sensor; "
            "attack-chain classification assigns correlated multi-stage evidence into a unified operational chain category."
        ),
        "total_scenarios": total,
        "accuracy": accuracy,
        "per_category": per_category,
        "confusion_matrix": confusion,
        "missed_correlations": missed,
        "incorrect_correlations": incorrect,
        "scenarios": rows_out,
    }
