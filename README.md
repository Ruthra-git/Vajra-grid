1. **Overview & Live Substation SLD:** Click any circuit breaker (`CB-N1`–`CB-W4`) to run a live 6-stage gated `OpenFeeder`/`CloseFeeder` command and inspect real-time MW/voltage oscilloscope scopes.
2. **Attack Lab:** Click **`RUN FULL BENCHMARK`** to compare `B0` vs `B1` vs `B2 (VAJRA-GRID)` across all 26 cyber-physical scenarios (`21/21` attacks contained, `0/5` false positives) or replay individual attacks.
3. **AI & Copilot:** Inspect **Attack-Chain Correlation** (`Observed Evidence` vs `Inferred Hypotheses`), **7-Domain Security Posture**, **Model Integrity** (try **`SIMULATE MODEL TAMPER`** -> observe fail-safe activation & critical incident -> **`RESTORE SIGNED MODEL`**), **LOFO Feature Contributions**, and ask the **Grid Copilot** natural-language questions.
4. **Incidents (Human-Approved Containment):** Trigger an attack (e.g., `id_sbom` in Attack Lab), open **Incidents**, click **`AI EXPLAIN`** to see MITRE ATT&CK for ICS & LOFO breakdown, and test **Containment Playbook** RBAC approval (blocked `403` for `operator`/`analyst`; authorized for `grid-lead`/`admin`).
5. **Detection Lab:** Click **`RUN DETECTION LAB & EVASION SWEEP`** and **`EVALUATE THREAT CORRELATOR (26 SCENARIOS)`** to view held-out AUROC/bootstrap CIs, the phantom-load evasion curve SVG, baseline ablation, and 26-scenario Correlator accuracy (`100%`).
6. **Security Assurance:** Click **`RUN 2,800-SEQUENCE ASSURANCE & MUTATION SUITE`** to verify all 7 independent invariants and `7/7` (`100%`) disabled-control mutation detection.
---


Hardware file for verification and versatility :
1.** Hardware engineering**: ESP32-S3-based physical interlock PCB with isolated field inputs and secure-element integration.
2. **Electrical simulation**: MATLAB/Simulink feeder digital twin for inrush-current analysis, staggered switching and physical-state verification.
Drive link for hardware work :
**https://drive.google.com/drive/u/0/folders/1UUU7t6BWtVB-SdJwfOCDNap7EwUSTMnP**

## Automated Verification Commands
From `vajra_grid_unified_app/`:
```powershell
# 1. Deterministic 6-stage pipeline self-test (34 checks + B0/B1/B2 matrix)
python vajra_unified_pipeline.py --selftest
# 2. Full unit, AI/ML, Detection Lab, Model Integrity, RBAC, HTTP API & 2,800-sequence Assurance tests (17 tests)
python -m unittest discover -s . -p "tests_*.py" -v
# 3. Standalone Token Gate & HES Rejection Twin CLI (T1-T6 vectors)
python vajra_token_hes_twin_v2.py --cli
```
---
## Repository Structure
```text
Vajra-grid/
├── .gitignore
├── README.md                              # Project overview & Judge Quickstart
└── vajra_grid_unified_app/
    ├── README.md                          # Module & benchmark reference
    ├── requirements.txt                   # Optional cryptography, numpy, scikit-learn, requests
    ├── vajra_unified_pipeline.py          # Unified HTTP server (port 8800) & 6-stage Engine
    ├── vajra_pipeline_stages.py           # 11 kV substation physics, meter(), Stages 1-3, LOTO
    ├── vajra_token_hes_twin_v2.py         # Ed25519/DPoP/Nonce Gate, Mock HES & standalone twin (8765)
    ├── vajra_persistence.py               # SQLite migrations, state snapshotting & RBAC AuthManager
    ├── vajra_ai.py                        # Advisory AI/ML, LOFO, Model Integrity, Containment & Copilot
    ├── vajra_detection_lab.py             # Detection Lab, baseline ablation, Evasion Curve & Correlator eval
    ├── vajra_assurance.py                 # 7 invariants, 2,800-seq fuzzer & 7-control mutation harness
    ├── vajra_adapters.py                  # Simulated IEC 61850, DNP3, HSM & SIEM webhook adapters
    ├── vajra_scenarios.py                 # 26 scripted attack & benign scenarios
    ├── vajra_console.html                 # Unified web operations console
    ├── tests_vajra.py                     # 17 unit & HTTP integration tests
    └── assets/
        └── assets_manifest.json           # Uploaded SLD equipment image manifest
```
