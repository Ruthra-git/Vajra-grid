#!/usr/bin/env python3
"""Comprehensive unit and HTTP integration tests for VAJRA-GRID."""
import base64
import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

import requests

import vajra_assurance as assurance_mod
import vajra_detection_lab as detection_lab_mod
import vajra_unified_pipeline as app
from vajra_scenarios import SCENARIOS


class TestVajraGridCoreAndPersistence(unittest.TestCase):
    def test_telemetry_poll_is_readonly(self):
        eng = app.Engine()
        before = eng.state.physical_mw("FEEDER-N04-SEC4")
        res = eng.command({
            "principal": "prosumer-gw-03",
            "op": "TelemetryPoll",
            "feeder": "FEEDER-N04-SEC4",
            "fraction": 0.5,
        })
        self.assertEqual(res["final"], "EXECUTED")
        self.assertEqual(eng.state.physical_mw("FEEDER-N04-SEC4"), before)

    def test_persistence_across_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "persist_test.sqlite")
            eng1 = app.Engine(db_path=db_path)
            eng1.command({
                "principal": "scada-dispatch",
                "op": "OpenFeeder",
                "feeder": "FEEDER-N04-SEC1",
                "ticket": "CHG-2026-104",
                "fraction": 1.0,
            })
            eng1.field({"feeder": "FEEDER-N04-SEC1", "action": "lock", "crew": "ALPHA", "hsm": True})
            eng1.ai.ask_copilot("Why was the last command executed?", eng1, username="admin")
            count_before = eng1.verify_ledger()["count"]
            self.assertTrue(eng1.verify_ledger()["valid"])
            self.assertFalse(eng1.state.feeders["FEEDER-N04-SEC1"]["closed"])
            eng1.db.conn.close()

            # Simulate restart by instantiating fresh Engine on same SQLite file
            eng2 = app.Engine(db_path=db_path)
            try:
                self.assertFalse(eng2.state.feeders["FEEDER-N04-SEC1"]["closed"])
                self.assertEqual(len(eng2.state.bays["FEEDER-N04-SEC1"]["locks"]), 1)
                chain = eng2.verify_ledger()
                self.assertTrue(chain["valid"])
                # Startup model integrity verification appends 1 MODEL_INTEGRITY record on restart
                self.assertEqual(chain["count"], count_before + 1)
                self.assertGreaterEqual(len(eng2.store.get_copilot_history()), 1)
            finally:
                eng2.db.conn.close()


class TestVajraAILayer(unittest.TestCase):
    def test_anomaly_detection_and_advisory_isolation(self):
        eng = app.Engine()
        nominal = eng.ai.analyze(eng)
        self.assertTrue(nominal["advisory_only"])
        self.assertEqual(nominal["telemetry_ml"]["flagged_count"], 0)

        # Inject phantom load spoof
        eng.fault({"feeder": "FEEDER-N04-SEC2", "kind": "spoof", "value": 0.95})
        spoofed = eng.ai.analyze(eng)
        sec2 = next(f for f in spoofed["telemetry_ml"]["feeders"] if f["feeder"] == "FEEDER-N04-SEC2")
        self.assertEqual(sec2["signature"], "PHANTOM_LOAD_SPOOF")
        self.assertGreater(sec2["anomaly_score"], 0.6)
        self.assertGreater(spoofed["correlation"]["risk_score"], nominal["correlation"]["risk_score"])

    def test_slow_ramp_cusum_detection(self):
        eng = app.Engine()
        eng.fault({"feeder": "FEEDER-N04-SEC1", "kind": "ramp"})
        for _ in range(6):
            eng.state.offset += 1.0
            eng.last_sample = 0.0
            eng.tick()
        analysis = eng.ai.analyze(eng)
        sec1 = next(f for f in analysis["telemetry_ml"]["feeders"] if f["feeder"] == "FEEDER-N04-SEC1")
        self.assertEqual(sec1["signature"], "SLOW_RAMP_FDI")
        self.assertGreater(sec1["cusum"], 3.0)

    def test_incident_advisor_and_copilot(self):
        eng = app.Engine()
        eng.play("id_scope")
        self.assertTrue(len(eng.incidents) >= 1)
        inc = eng.incidents[0]
        self.assertIn("mitre_ics", inc["ai_summary"])
        ans = eng.ai.ask_copilot("Why was the last command blocked?", eng, username="analyst")
        self.assertTrue(ans["advisory_only"])
        self.assertIn("DENIED_BOUNDARY", ans["answer"])

    def test_benign_scenarios_no_false_positives(self):
        for sid in ("tk_valid", "id_rotation", "tl_normal", "lo_normal", "cq_restore"):
            eng = app.Engine()
            try:
                out = eng.play(sid)
                self.assertFalse(out["breach"], sid)
                self.assertFalse(out["false_positive"], sid)
                ai = eng.ai.analyze(eng)
                self.assertEqual(ai["telemetry_ml"]["flagged_count"], 0, sid)
                self.assertEqual(ai["correlation"]["attack_chains"], [], sid)
                self.assertEqual(ai["correlation"]["control_plane"]["finding_count"], 0, sid)
                self.assertEqual(ai["security_posture"]["overall"], "HEALTHY", sid)
            finally:
                eng.db.conn.close()

    def test_correlated_attack_chains_and_mitre_ics(self):
        # 1. Telemetry spoofing + reclose attempt
        eng = app.Engine()
        eng.play("tl_phantom")
        ai = eng.ai.analyze(eng)
        chain_ids = {c["chain_id"] for c in ai["correlation"]["attack_chains"]}
        self.assertIn("CHAIN-TELEMETRY-FDI-SWITCHING", chain_ids)
        ch = next(c for c in ai["correlation"]["attack_chains"] if c["chain_id"] == "CHAIN-TELEMETRY-FDI-SWITCHING")
        self.assertTrue(len(ch["observed_evidence"]) >= 1)
        self.assertTrue(len(ch["inferred_hypotheses"]) >= 1)
        self.assertIn("T0832", [m["technique_id"] for m in ch["mitre_ics"]])
        self.assertIn("No threat-actor attribution claimed", ch["mitre_ics"][0]["attribution_note"])

        # 2. SBOM tamper + direct HES bypass
        eng2 = app.Engine()
        eng2.play("id_sbom")
        eng2.play("tk_direct")
        ai2 = eng2.ai.analyze(eng2)
        cp_kinds = {f["kind"] for f in ai2["correlation"]["control_plane"]["findings"]}
        self.assertIn("DIRECT_HES_BYPASS_ATTEMPT", cp_kinds)
        self.assertIn("UNAUTHORIZED_OPERATING_SCOPE", cp_kinds)
        self.assertIn("CHAIN-IDENTITY-HES-BOUNDARY", {c["chain_id"] for c in ai2["correlation"]["attack_chains"]})
        eng.db.conn.close()
        eng2.db.conn.close()

    def test_replay_loto_and_frequency_detection(self):
        # Token/nonce replay
        eng_r = app.Engine()
        try:
            eng_r.play("tk_nonce")
            ai_r = eng_r.ai.analyze(eng_r)
            self.assertIn("TOKEN_OR_NONCE_REUSE", {f["kind"] for f in ai_r["correlation"]["control_plane"]["findings"]})
        finally:
            eng_r.db.conn.close()

        # LOTO reclose conflict
        eng_l = app.Engine()
        try:
            eng_l.play("lo_reclose")
            ai_l = eng_l.ai.analyze(eng_l)
            self.assertIn("CHAIN-LOTO-FIELD-SAFETY", {c["chain_id"] for c in ai_l["correlation"]["attack_chains"]})
            self.assertIn("ABNORMAL_COMMAND_SEQUENCE", {f["kind"] for f in ai_l["correlation"]["control_plane"]["findings"]})
        finally:
            eng_l.db.conn.close()

        # Low-and-slow disconnect frequency
        eng_f = app.Engine()
        try:
            eng_f.play("cq_slow")
            ai_f = eng_f.ai.analyze(eng_f)
            self.assertIn("SUSPICIOUS_COMMAND_FREQUENCY", {f["kind"] for f in ai_f["correlation"]["control_plane"]["findings"]})
        finally:
            eng_f.db.conn.close()

    def test_forensic_timeline_posture_and_persistent_insights(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "ai_persist.sqlite")
            eng = app.Engine(db_path=db_path)
            eng.play("tl_phantom")
            ai = eng.ai.analyze(eng, persist=True)
            self.assertGreaterEqual(len(ai["security_posture"]["domains"]), 7)
            ft = eng.ai.forensic_timeline(eng)
            self.assertTrue(ft["audit_chain"]["valid"])
            self.assertGreater(ft["timeline_count"], 0)
            self.assertIn("FEEDER-N04-SEC3", ft["resulting_twin_state"]["feeders"])
            eng.db.conn.close()

            # Re-open DB and verify correlation insights persisted
            eng2 = app.Engine(db_path=db_path)
            try:
                saved = eng2.store.get_ai_insights(20)
                kinds = {x["kind"] for x in saved}
                self.assertIn("CORRELATED_ATTACK_CHAIN", kinds)
            finally:
                eng2.db.conn.close()

    def test_lofo_explainability_and_non_causal_disclaimer(self):
        eng = app.Engine()
        try:
            eng.fault({"feeder": "FEEDER-N04-SEC2", "kind": "spoof", "value": 0.90})
            rep = eng.ai.detector.analyze_feeder(eng.state, "FEEDER-N04-SEC2")
            exp = rep["explainability"]
            self.assertIsNotNone(exp)
            self.assertEqual(exp["method"], "leave_one_feature_out")
            self.assertIn("non-causal", exp["disclaimer"].lower())
            fnames = {f["feature"] for f in exp["features"]}
            self.assertEqual(fnames, {"power_residual", "clock_skew", "sequence_jump", "telemetry_drift", "breaker_ack_mismatch"})
            pr = next(f for f in exp["features"] if f["feature"] == "power_residual")
            self.assertGreater(pr["contribution"], 0.1)
        finally:
            eng.db.conn.close()

    def test_model_integrity_verification_and_tamper_failsafe(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "mi_test.sqlite")
            manifest_path = os.path.join(tmp, "model_manifest.json")
            eng = app.Engine(db_path=db_path)
            try:
                ok_res = eng.integrity.verify(eng.ai.detector, eng.hes_runner.signer, engine=eng)
                self.assertTrue(ok_res["verified"])
                self.assertFalse(ok_res["failsafe_active"])

                # Tamper manifest parameters on disk
                with open(eng.integrity.manifest_path, "r", encoding="utf-8") as fh:
                    m = json.load(fh)
                m["model_payload"]["meta"]["contamination"] = 0.35
                with open(eng.integrity.manifest_path, "w", encoding="utf-8") as fh:
                    json.dump(m, fh)

                bad_res = eng.integrity.verify(eng.ai.detector, eng.hes_runner.signer, engine=eng)
                self.assertFalse(bad_res["verified"])
                self.assertTrue(bad_res["failsafe_active"])
                self.assertTrue(eng.verify_ledger()["valid"])
                self.assertTrue(any("model integrity" in i["title"].lower() for i in eng.incidents))
            finally:
                eng.ai.detector.set_failsafe(False)
                eng.db.conn.close()


class TestDetectionLabAndAssurance(unittest.TestCase):
    def test_baseline_validation_and_ablation(self):
        res = detection_lab_mod.compare_isolation_forest_baselines()
        b = res["baselines"]
        self.assertLess(b["naive_tiny_jitter"]["scaler_seq_scale"], 1e-3)
        self.assertGreater(b["naive_tiny_jitter"]["benign_seq1_fpr"], 0.0)
        self.assertEqual(b["corrected_nominal"]["benign_seq1_fpr"], 0.0)
        self.assertGreater(b["corrected_nominal"]["per_attack"]["SEQ_DESYNC"]["auroc"], b["original_constant_zero"]["per_attack"]["SEQ_DESYNC"]["auroc"])
        self.assertEqual(len(res["feature_ablation"]), 5)

    def test_detection_lab_and_evasion_curve(self):
        lab = detection_lab_mod.run_detection_lab()
        self.assertEqual(set(lab["detectors"]), {"static_residual", "cusum", "ewma", "isolation_forest", "full_hybrid"})
        self.assertGreaterEqual(lab["detectors"]["full_hybrid"]["auroc"], 0.99)
        self.assertGreaterEqual(lab["detectors"]["full_hybrid"]["tpr_at_1pct_fpr"], 0.95)
        ev = detection_lab_mod.run_evasion_sweep()
        for det in ("static_residual", "cusum", "ewma", "full_hybrid"):
            self.assertIsNotNone(ev["min_reliably_detectable_bias_mw"][det], det)
            self.assertLessEqual(ev["min_reliably_detectable_bias_mw"][det], 0.20, det)
        self.assertEqual(len(ev["curves"]["isolation_forest"]), len(ev["biases_mw"]))

    def test_correlator_26_scenarios_accuracy(self):
        tc = detection_lab_mod.evaluate_threat_correlator()
        self.assertEqual(tc["total_scenarios"], 26)
        self.assertEqual(tc["accuracy"], 1.0)
        self.assertEqual(tc["missed_correlations"], [])
        self.assertEqual(tc["incorrect_correlations"], [])

    def test_invariant_fuzzing_and_mutation_coverage(self):
        res = assurance_mod.run_assurance_suite(seed=20261212)
        self.assertEqual(res["total_sequences"], 2800)
        self.assertEqual(res["invariants_tested"], 7)
        self.assertTrue(res["all_invariants_passed"], res["invariants"])
        self.assertTrue(res["supply_chain_boundary"]["all_passed"])
        self.assertEqual(res["detected_mutations"], 7)
        self.assertEqual(res["escaped_mutations"], [])


class TestAdaptersAndHTTPAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "http_test.sqlite")
        cls.old_engine = app.ENGINE
        app.ENGINE = app.Engine(db_path=cls.db_path)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        app.ENGINE.db.conn.close()
        app.ENGINE = cls.old_engine
        cls.tmp.cleanup()

    def test_auth_rbac_and_full_api_flow(self):
        # 1. Public endpoints
        h = requests.get(f"{self.base}/api/health", timeout=3)
        self.assertEqual(h.status_code, 200)
        self.assertTrue(h.json()["persistent_db"])

        idx = requests.get(f"{self.base}/", timeout=3)
        self.assertEqual(idx.status_code, 200)
        self.assertIn("VAJRA-GRID", idx.text)

        # 2. Unauthenticated rejected
        self.assertEqual(requests.get(f"{self.base}/api/state", timeout=3).status_code, 401)
        self.assertEqual(requests.post(f"{self.base}/api/command", json={}, timeout=3).status_code, 401)

        # 3. Analyst RBAC (read + copilot ok, command/reset forbidden)
        s_an = requests.Session()
        r = s_an.post(f"{self.base}/api/auth/login", json={"username": "analyst", "password": "vajra-sec-2026"}, timeout=3)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(s_an.get(f"{self.base}/api/state", timeout=3).status_code, 200)
        self.assertEqual(s_an.post(f"{self.base}/api/ai/copilot", json={"query": "thermal margin"}, timeout=3).status_code, 200)
        self.assertEqual(s_an.post(f"{self.base}/api/command", json={"principal": "scada-dispatch", "op": "OpenFeeder", "feeder": "FEEDER-N04-SEC1"}, timeout=3).status_code, 403)
        self.assertEqual(s_an.post(f"{self.base}/api/reset", json={}, timeout=3).status_code, 403)

        # 4. Operator RBAC (command + adapter ok, reset forbidden)
        s_op = requests.Session()
        self.assertEqual(s_op.post(f"{self.base}/api/auth/login", json={"username": "operator", "password": "vajra-ops-2026"}, timeout=3).status_code, 200)
        cmd_res = s_op.post(f"{self.base}/api/command", json={"principal": "scada-dispatch", "op": "OpenFeeder", "feeder": "FEEDER-N04-SEC1", "ticket": "CHG-2026-104"}, timeout=3)
        self.assertEqual(cmd_res.status_code, 200)
        self.assertEqual(cmd_res.json()["final"], "EXECUTED")
        for adapter in ("iec61850_mms", "dnp3_outstation", "siem_webhook", "hsm_provider"):
            pr = s_op.post(f"{self.base}/api/adapters/test", json={"adapter": adapter}, timeout=3)
            self.assertEqual(pr.status_code, 200)
            self.assertTrue(pr.json()["ok"])
        self.assertEqual(s_op.post(f"{self.base}/api/reset", json={}, timeout=3).status_code, 403)

        # 5. Admin RBAC (settings, scenario, asset upload/clear, api key, export, reset)
        s_adm = requests.Session()
        self.assertEqual(s_adm.post(f"{self.base}/api/auth/login", json={"username": "admin", "password": "vajra-admin-2026"}, timeout=3).status_code, 200)
        self.assertEqual(s_adm.get(f"{self.base}/api/ai/analysis", timeout=3).status_code, 200)
        self.assertEqual(s_adm.get(f"{self.base}/api/ai/forensics", timeout=3).status_code, 200)
        self.assertEqual(s_adm.get(f"{self.base}/api/ai/insights", timeout=3).status_code, 200)
        self.assertEqual(s_adm.get(f"{self.base}/api/ai/model_integrity", timeout=3).status_code, 200)
        self.assertEqual(s_adm.get(f"{self.base}/api/ai/detection_lab", timeout=15).status_code, 200)
        self.assertEqual(s_adm.get(f"{self.base}/api/ai/baseline_validation", timeout=15).status_code, 200)
        self.assertEqual(s_adm.get(f"{self.base}/api/ai/evasion_curve", timeout=15).status_code, 200)
        self.assertEqual(s_adm.get(f"{self.base}/api/ai/correlator_eval", timeout=15).status_code, 200)
        self.assertEqual(s_adm.get(f"{self.base}/api/assurance/status", timeout=5).status_code, 200)
        self.assertEqual(s_adm.get(f"{self.base}/api/containment", timeout=3).status_code, 200)
        self.assertEqual(s_adm.get(f"{self.base}/api/adapters/events", timeout=3).status_code, 200)
        self.assertEqual(s_adm.get(f"{self.base}/api/export/ledger.csv", timeout=3).status_code, 200)
        self.assertTrue(s_adm.get(f"{self.base}/api/audit/verify", timeout=3).json()["valid"])

        # Model tamper + restore via HTTP
        t_res = s_adm.post(f"{self.base}/api/ai/model_tamper_test", json={}, timeout=3).json()
        self.assertFalse(t_res["verified"])
        self.assertTrue(t_res["failsafe_active"])
        r_res = s_adm.post(f"{self.base}/api/ai/model_tamper_test", json={"restore": True}, timeout=3).json()
        self.assertTrue(r_res["verified"])
        self.assertFalse(r_res["failsafe_active"])

        # Containment RBAC & Audit Trail test
        s_adm.post(f"{self.base}/api/scenario", json={"id": "id_sbom"}, timeout=5)
        pbs = s_adm.get(f"{self.base}/api/containment", timeout=3).json()["playbooks"]
        self.assertGreater(len(pbs), 0)
        pb_id = pbs[0]["id"]
        # Operator & Analyst must get 403 Forbidden on containment approval!
        self.assertEqual(s_op.post(f"{self.base}/api/containment/approve", json={"id": pb_id}, timeout=3).status_code, 403)
        self.assertEqual(s_an.post(f"{self.base}/api/containment/approve", json={"id": pb_id}, timeout=3).status_code, 403)
        # Approver (grid-lead) can approve & execute
        s_lead = requests.Session()
        self.assertEqual(s_lead.post(f"{self.base}/api/auth/login", json={"username": "grid-lead", "password": "vajra-lead-2026"}, timeout=3).status_code, 200)
        ap_res = s_lead.post(f"{self.base}/api/containment/approve", json={"id": pb_id}, timeout=3)
        self.assertEqual(ap_res.status_code, 200)
        self.assertEqual(ap_res.json()["playbook"]["status"], "EXECUTED")
        self.assertEqual(ap_res.json()["playbook"]["approved_by"], "grid-lead")

        # Asset upload + cleanup
        tiny_svg = base64.b64encode(b'<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"></svg>').decode()
        up = s_adm.post(f"{self.base}/api/upload_asset", json={
            "slot": "TEST_UNIT_SLOT", "filename": "test.svg", "data_url": f"data:image/svg+xml;base64,{tiny_svg}"
        }, timeout=3)
        self.assertEqual(up.status_code, 200)
        cl = s_adm.post(f"{self.base}/api/clear_asset", json={"slot": "TEST_UNIT_SLOT"}, timeout=3)
        self.assertEqual(cl.status_code, 200)

        # API key auth test
        ak = s_adm.post(f"{self.base}/api/auth/api_keys", json={"label": "ci-probe", "role": "ANALYST"}, timeout=3).json()
        self.assertTrue(ak["ok"])
        self.assertEqual(requests.get(f"{self.base}/api/incidents", headers={"X-API-Key": ak["api_key"]}, timeout=3).status_code, 200)

        # Reset
        self.assertEqual(s_adm.post(f"{self.base}/api/reset", json={}, timeout=3).status_code, 200)

    def test_login_rate_limiting(self):
        for _ in range(5):
            r = requests.post(f"{self.base}/api/auth/login", json={"username": "analyst", "password": "wrong"}, timeout=3)
            self.assertEqual(r.status_code, 401)
        locked = requests.post(f"{self.base}/api/auth/login", json={"username": "analyst", "password": "wrong"}, timeout=3)
        self.assertEqual(locked.status_code, 429)


if __name__ == "__main__":
    unittest.main(verbosity=2)
