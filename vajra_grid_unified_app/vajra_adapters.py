#!/usr/bin/env python3
"""Modular OT, SIEM, and HSM integration adapters (local simulation + optional webhook)."""
import json
import os
import time
import uuid
from typing import Any, Dict, List, Optional

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

from vajra_pipeline_stages import FEEDERS


class BaseAdapter:
    name: str = "base"
    protocol: str = "SIMULATED"
    mode: str = "LOCAL_SIMULATION"
    description: str = ""

    def status(self, engine: Any) -> Dict[str, Any]:
        raise NotImplementedError

    def probe(self, engine: Any, target: str = "ALL", params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        raise NotImplementedError


class IEC61850MMSAdapter(BaseAdapter):
    """Maps VAJRA-GRID substation bays to IEC 61850 Logical Nodes (XCBR1, MMXU1, PTRC1)."""

    name = "iec61850_mms"
    protocol = "IEC 61850 MMS / GOOSE"
    mode = "LOCAL_SIMULATION"
    description = "Simulated IED logical nodes (XCBR1 breaker position, MMXU1 measurements, PTRC1 trip conditioning)."

    def status(self, engine: Any) -> Dict[str, Any]:
        nodes = {}
        for fid, meta in FEEDERS.items():
            f = engine.state.feeders[fid]
            bay = engine.state.bays[fid]
            ied = f"IED_{meta['bay'].replace('BAY-11KV-', '')}"
            nodes[ied] = {
                "XCBR1.Pos.stVal": "on" if f["closed"] else "off",
                "XCBR1.BlkOpn.stVal": bool(bay["locks"] or bay["earthed"]),
                "MMXU1.TotW.mag": round(engine.state.physical_mw(fid), 3),
                "PTRC1.Tr.general": bool(engine.state.env["fault"]),
            }
        return {
            "name": self.name,
            "protocol": self.protocol,
            "mode": self.mode,
            "description": self.description,
            "online": True,
            "logical_nodes": nodes,
        }

    def probe(self, engine: Any, target: str = "ALL", params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        targets = list(FEEDERS) if target == "ALL" or target not in FEEDERS else [target]
        frames = []
        for fid in targets:
            f = engine.state.feeders[fid]
            bay = engine.state.bays[fid]
            frames.append({
                "ied": f"IED_{FEEDERS[fid]['bay'].replace('BAY-11KV-', '')}",
                "ld": "CTRL",
                "ln": "XCBR1",
                "Pos.stVal": 2 if f["closed"] else 1,
                "BlkCls": bool(bay["locks"] or bay["earthed"]),
                "TotW_MW": round(engine.state.physical_mw(fid), 3),
                "ctlModel": "sbo-with-enhanced-security",
            })
        return {
            "ok": True,
            "adapter": self.name,
            "protocol": self.protocol,
            "mode": self.mode,
            "message": f"IEC 61850 MMS poll completed for {len(frames)} bay IED(s) (simulated)",
            "frames": frames,
        }


class DNP3OutstationAdapter(BaseAdapter):
    """Maps substation telemetry & breaker status to IEEE 1815 DNP3 Analog/Binary points."""

    name = "dnp3_outstation"
    protocol = "IEEE 1815 DNP3"
    mode = "LOCAL_SIMULATION"
    description = "Simulated DNP3 outstation mapping Binary Inputs (breaker/LOTO) and Analog Inputs (MW, kV pu)."

    def status(self, engine: Any) -> Dict[str, Any]:
        return {
            "name": self.name,
            "protocol": self.protocol,
            "mode": self.mode,
            "description": self.description,
            "online": True,
            "outstation_addr": 1024,
            "master_addr": 1,
            "points": {
                "BI_0_3_BREAKERS": [int(engine.state.feeders[k]["closed"]) for k in FEEDERS],
                "AI_0_CLUSTER_MW": round(engine.state.total_mw(), 3),
                "AI_1_FAR_V_PU": engine.state.far_voltage(),
            },
        }

    def probe(self, engine: Any, target: str = "ALL", params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        points = []
        for idx, fid in enumerate(FEEDERS):
            if target != "ALL" and fid != target:
                continue
            f = engine.state.feeders[fid]
            points.append({
                "index": idx,
                "feeder": fid,
                "bi_closed": f["closed"],
                "ai_physical_mw": round(engine.state.physical_mw(fid), 3),
                "ai_reported_mw": round(FEEDERS[fid]["nominal_mw"] * f["rep_share"] if f["rep_closed"] else 0.0, 3),
                "flags": "ONLINE" if not f["stuck"] else "COMM_LOST_WITNESS_DIFF",
            })
        return {
            "ok": True,
            "adapter": self.name,
            "protocol": self.protocol,
            "mode": self.mode,
            "message": f"DNP3 Class 0 integrity scan read {len(points)} point group(s) (simulated)",
            "points": points,
        }


class SIEMWebhookAdapter(BaseAdapter):
    """Formats CEF/JSON security events; forwards to VAJRA_SIEM_WEBHOOK_URL if configured, else spools locally."""

    name = "siem_webhook"
    protocol = "CEF / HTTPS Webhook"
    description = "Security telemetry exporter; dispatches to VAJRA_SIEM_WEBHOOK_URL if set, otherwise spools locally."

    def __init__(self) -> None:
        self.webhook_url = os.environ.get("VAJRA_SIEM_WEBHOOK_URL", "").strip()
        self.mode = "LIVE_WEBHOOK" if (self.webhook_url and HAS_REQUESTS) else "LOCAL_SPOOL"

    def format_cef(self, kind: str, severity: int, summary: str, details: Dict[str, Any]) -> str:
        ext = " ".join(f"{k}={v}" for k, v in details.items())
        return f"CEF:0|VAJRA-GRID|SubstationGate|2.0|{kind}|{summary}|{severity}|{ext}"

    def emit(self, store: Any, kind: str, severity: int, summary: str, details: Dict[str, Any]) -> Dict[str, Any]:
        cef = self.format_cef(kind, severity, summary, details)
        delivered = False
        status = "SPOOLED_LOCAL"
        if self.webhook_url and HAS_REQUESTS:
            try:
                resp = requests.post(
                    self.webhook_url,
                    json={"cef": cef, "kind": kind, "severity": severity, "summary": summary, "details": details},
                    timeout=2.0,
                )
                delivered = 200 <= resp.status_code < 300
                status = f"HTTP_{resp.status_code}"
            except Exception as exc:
                status = f"WEBHOOK_ERROR:{type(exc).__name__}"
        payload = {"cef": cef, "delivered": delivered, "details": details}
        if store is not None:
            store.log_adapter_event(
                f"evt-{uuid.uuid4().hex[:10]}", self.name, self.protocol,
                self.webhook_url or "local://siem-spool", "OUTBOUND", status, payload,
            )
        return {"ok": True, "status": status, "cef": cef, "delivered": delivered}

    def status(self, engine: Any) -> Dict[str, Any]:
        return {
            "name": self.name,
            "protocol": self.protocol,
            "mode": self.mode,
            "description": self.description,
            "online": True,
            "webhook_configured": bool(self.webhook_url),
        }

    def probe(self, engine: Any, target: str = "ALL", params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        res = self.emit(
            engine.store,
            "VAJRA_HEALTH_HEARTBEAT",
            2,
            "SIEM adapter connectivity probe",
            {"mw": engine.state.total_mw(), "incidents": len(engine.incidents), "chain_valid": engine.verify_ledger()["valid"]},
        )
        return {
            "ok": True,
            "adapter": self.name,
            "protocol": self.protocol,
            "mode": self.mode,
            "message": f"SIEM CEF event emitted ({res['status']})",
            "cef": res["cef"],
        }


class HSMKeyProviderAdapter(BaseAdapter):
    """Abstracts cryptographic signing & crew LOTO HSM attestation status."""

    name = "hsm_provider"
    protocol = "Ed25519 / PKCS#11 Abstraction"
    mode = "SOFTWARE_PERSISTED_KEY"
    description = "Key custody provider backing Gate Verdict Tokens, Audit Ledger signatures, and LOTO crew checks."

    def status(self, engine: Any) -> Dict[str, Any]:
        signer = engine.hes_runner.signer
        return {
            "name": self.name,
            "protocol": self.protocol,
            "mode": "CRYPTOGRAPHY_ED25519" if "Ed25519" in signer.mode else "HMAC_FALLBACK",
            "description": self.description,
            "online": True,
            "key_id": signer.key_id,
            "thumbprint": signer.key_thumbprint,
            "signer_mode": signer.mode,
        }

    def probe(self, engine: Any, target: str = "ALL", params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        signer = engine.hes_runner.signer
        challenge = f"hsm-probe-{time.time():.3f}".encode("utf-8")
        sig = signer.sign(challenge)
        verified = signer.verify(challenge, sig)
        return {
            "ok": verified,
            "adapter": self.name,
            "protocol": self.protocol,
            "mode": signer.mode,
            "key_id": signer.key_id,
            "thumbprint": signer.key_thumbprint,
            "message": f"HSM sign/verify challenge {'PASSED' if verified else 'FAILED'} ({signer.mode})",
        }


class AdapterRegistry:
    """Registry managing modular OT, SIEM, and HSM adapters."""

    def __init__(self) -> None:
        self.iec61850 = IEC61850MMSAdapter()
        self.dnp3 = DNP3OutstationAdapter()
        self.siem = SIEMWebhookAdapter()
        self.hsm = HSMKeyProviderAdapter()
        self._adapters: Dict[str, BaseAdapter] = {
            a.name: a for a in (self.iec61850, self.dnp3, self.siem, self.hsm)
        }

    def all_status(self, engine: Any) -> List[Dict[str, Any]]:
        return [a.status(engine) for a in self._adapters.values()]

    def run_probe(self, engine: Any, adapter_name: str, target: str = "ALL",
                  params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        adapter = self._adapters.get(adapter_name)
        if not adapter:
            raise ValueError(f"Unknown adapter '{adapter_name}'. Available: {list(self._adapters)}")
        res = adapter.probe(engine, target=target, params=params)
        if engine.store is not None and adapter_name != "siem_webhook":
            engine.store.log_adapter_event(
                f"evt-{uuid.uuid4().hex[:10]}", adapter.name, adapter.protocol,
                target, "BIDIRECTIONAL", "OK" if res.get("ok") else "ERROR", res,
            )
        return res
