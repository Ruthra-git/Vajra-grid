# VAJRA-GRID Unified Cyber-Physical Substation Application

VAJRA-GRID is a cyber-physical 11 kV distribution substation operations console, digital twin, and deterministic 6-stage pre-actuation security pipeline paired with an advisory AI/ML intelligence layer, persistent SQLite storage, RBAC authentication, and modular OT/SIEM/HSM integration adapters.

---

## Architecture Overview

| Module | Purpose |
| --- | --- |
| `vajra_unified_pipeline.py` | Unified HTTP server (`127.0.0.1:8800`), 6-stage pipeline orchestrator (`Engine`), consequence gate, hash-chained audit ledger, scenario playback, B0/B1/B2 benchmark, and `--selftest`. |
| `vajra_pipeline_stages.py` | Synthetic 11 kV 4-feeder substation physics (`GridState`, `CANONICAL_FEEDERS`), telemetry `meter()` integrity checks, Stages 1–3, and LOTO crew interlocks. |
| `vajra_token_hes_twin_v2.py` | Ed25519 / HMAC-SHA256 signer, `VajraAuthTwinDB`, `VajraCommandGate`, `MockHeadEndSystem`, and standalone Token+HES Rejection Twin (`127.0.0.1:8765`). |
| `vajra_persistence.py` | Persistent SQLite schema & versioned migrations, operational state snapshotting, persisted signing key seed, PBKDF2-HMAC-SHA256 user auth, sessions, API keys, and RBAC (`AuthManager`). |
| `vajra_ai.py` | **Advisory-only** OT/ICS AI/ML layer: `TelemetryAnomalyDetector` (`sklearn.IsolationForest` + CUSUM/EWMA + LOFO explainability), `ControlPlaneDetector`, `ThreatCorrelator` (attack-chain correlation separating observed evidence from inferred hypotheses), `ForensicTimelineBuilder`, `SecurityPostureMonitor` (7 OT domains), `ModelIntegrityManager` (canonical SHA-256 + Ed25519 signature verification & fail-safe fallback), `ContainmentAdvisor` (human-approved playbooks), `IncidentAdvisor` (MITRE ATT&CK for ICS), and `GridCopilot`. |
| `vajra_detection_lab.py` | Synthetic digital-twin evaluation suite: stratified train/val/test baseline validation, feature ablation, 5-detector benchmark (AUROC + 95% bootstrap CI, TPR@1%FPR, delay), phantom-load evasion curve sweep, and 26-scenario Threat Correlator validation. |
| `vajra_assurance.py` | 7 independent security invariants (`INV-1`..`INV-7`, including independent supply-chain invariant `INV-2`), 2,800 seeded adversarial fuzz sequences, positive/negative/boundary tests, and control mutation harness. |
| `vajra_adapters.py` | Modular external adapters (local simulation + optional SIEM webhook): `IEC61850MMSAdapter`, `DNP3OutstationAdapter`, `SIEMWebhookAdapter`, `HSMKeyProviderAdapter`. |
| `vajra_scenarios.py` | 26 scripted cyber-physical scenarios (21 attacks + 5 benign operations) across 5 security domains. |
| `vajra_console.html` | Single-page operations console (18 views across `MONITOR`, `OPERATE`, `DEFEND`, `SYSTEM`) with interactive 11 kV SLD, oscilloscope charts, Detection Lab & Evasion Curve, Security Assurance, Asset Plug-In Studio, AI & Copilot, Adapters, and auth gate. |
| `tests_vajra.py` | Unit and live HTTP/RBAC/AI/Detection Lab/Model Integrity/Containment/Assurance integration tests. |

> **Advisory & Benchmark Disclaimer:** `vajra_ai.py` is strictly advisory, never executes breaker operations autonomously, and never overrides deterministic Stages 1–6. All Detection Lab and Evasion Curve benchmarks measure synthetic digital-twin performance, not field-validated utility accuracy. Audit logging and CEA-2026 alignment features do not constitute formal regulatory certification.

---

## Installation & Setup

Python **3.9+** is required. Core functionality falls back cleanly to the Python standard library; optional packages unlock native Ed25519 signing, scikit-learn `IsolationForest` anomaly detection, and live SIEM webhooks.

```powershell
cd vajra_grid_unified_app
pip install -r requirements.txt
```

Initialize and migrate the persistent SQLite database (`vajra_grid.sqlite`):

```powershell
python vajra_unified_pipeline.py --init-db
```

---

## Running the Application

### 1. Unified Operations Console (Default Port `8800`)

```powershell
cd vajra_grid_unified_app
python vajra_unified_pipeline.py
```

Open **`http://127.0.0.1:8800/`** (opens automatically unless `--no-browser` is passed).

Optional flags / environment variables:
- `--port=8800` — Custom localhost port
- `--db=vajra_grid.sqlite` or `VAJRA_DB_PATH` — Custom SQLite database path
- `--no-browser` — Do not auto-open browser
- `VAJRA_SIEM_WEBHOOK_URL` — Optional HTTPS webhook endpoint for live CEF/JSON alert delivery (falls back to local SQLite spool when unset)

### 2. Standalone Token & HES Rejection Twin (Port `8765`)

```powershell
cd vajra_grid_unified_app
python vajra_token_hes_twin_v2.py
```

Or CLI vector check:

```powershell
python vajra_token_hes_twin_v2.py --cli
```

---

## Default Demo Credentials (RBAC)

Seeded into SQLite (`users` table) on first startup for lab/demonstration use:

| Username | Password | Role | Capabilities |
| --- | --- | --- | --- |
| `admin` | `vajra-admin-2026` | `ADMIN` | Full control (commands, approvals, faults, settings, reset, user/API-key management) |
| `operator` | `vajra-ops-2026` | `OPERATOR` | Switching commands, LOTO field actions, asset uploads, adapter probes, incident updates |
| `grid-lead` | `vajra-lead-2026` | `APPROVER` | Dual-person approval sign-off, commands, LOTO, incidents, adapters |
| `analyst` | `vajra-sec-2026` | `ANALYST` | Read-only telemetry/ledger/AI views, Grid Copilot, incident notes, CSV exports |

---

## Testing & Verification

Run the built-in 34-check deterministic pipeline & B0/B1/B2 benchmark self-test:

```powershell
cd vajra_grid_unified_app
python vajra_unified_pipeline.py --selftest
```

Run the unit and HTTP/RBAC/AI/persistence/Detection Lab/Assurance integration test suite:

```powershell
cd vajra_grid_unified_app
python -m unittest discover -s . -p "tests_*.py" -v
```

### Reproducible Benchmark & Assurance Commands

```powershell
cd vajra_grid_unified_app
python -c "import json, vajra_detection_lab as dl; print(json.dumps(dl.run_detection_lab()['detectors'], indent=2))"
python -c "import json, vajra_detection_lab as dl; print(json.dumps(dl.run_evasion_sweep()['min_reliably_detectable_bias_mw'], indent=2))"
python -c "import json, vajra_detection_lab as dl; print(json.dumps(dl.evaluate_threat_correlator(), indent=2))"
python -c "import json, vajra_assurance as qa; r=qa.run_assurance_suite(); print(r['total_sequences'], r['all_invariants_passed'], r['detected_mutations'], r['total_mutations'], r['escaped_mutations'])"
```
