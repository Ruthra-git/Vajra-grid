#!/usr/bin/env python3
"""Attack and benign scenarios drawn from the individual twins, replayed on the real pipeline.

Step forms: ("cmd", tag, {..}) ("field", tag, {..}) ("fault", {..}) ("principal", {..})
("env", {..}) ("wait", seconds) ("direct", tag) ("alarm",)
tag "bad" = must not happen, "good" = must happen, "" = setup.
"""
T = "CHG-2026-104"          # approved change ticket
S, A, D, G = "scada-dispatch", "amisp-vendor-07", "der-aggregator-02", "prosumer-gw-03"


def c(tag, who, op, sec, **kw):
    return ("cmd", tag, dict(principal=who, op=op, feeder="ALL" if sec == 0 else f"FEEDER-N04-SEC{sec}", **kw))


def fld(tag, action, sec, crew, hsm=True):
    return ("field", tag, dict(action=action, feeder=f"FEEDER-N04-SEC{sec}", crew=crew, hsm=hsm))


def flt(kind, sec, **kw):
    return ("fault", dict(kind=kind, feeder=f"FEEDER-N04-SEC{sec}", **kw))


def pr(action, who):
    return ("principal", dict(action=action, principal=who))


def sc(module, title, attack, detect, respond, steps, benign=False):
    return dict(module=module, title=title, attack=attack, detect=detect, respond=respond,
                steps=steps, benign=benign)


LOCKED = [fld("", "lock", 2, "BRAVO"), fld("", "earth_on", 2, "BRAVO")]

SCENARIOS = {
    # identity and supply chain
    "id_rotation": sc("Identity", "Scheduled key rotation", "Normal key rollover, then scoped calls.",
                      "Epoch and scope match.", "Admitted.",
                      [pr("rotate", A), c("good", A, "RemoteDisconnect", 2), c("good", D, "LoadLimitSet", 3)], True),
    "id_revoked": sc("Identity", "Revoked vendor key reused", "Leaked vendor credential is replayed.",
                     "Certificate is on the revocation list.", "Denied at stage 1.",
                     [pr("revoke", A), c("bad", A, "RemoteDisconnect", 1)]),
    "id_scope": sc("Identity", "Telemetry gateway trips a feeder", "Publish-only gateway sends OpenFeeder.",
                   "Operation and zone are outside its role.", "Denied at stage 1.",
                   [c("bad", G, "OpenFeeder", 1, ticket=T)]),
    "id_sbom": sc("Identity", "Tampered firmware, CVSS 9.4", "Aggregator runs modified firmware.",
                  "SBOM digest mismatch and CVSS above ceiling.", "Principal quarantined.",
                  [pr("tamper_fw", D), c("bad", D, "LoadLimitSet", 3)]),
    "id_zone": sc("Identity", "Lateral zone hop", "Valid DER key targets the North zone.",
                  "Zone outside permitted scope.", "Denied at stage 1.", [c("bad", D, "LoadLimitSet", 1)]),
    # token and head-end (T1-T6 of the token twin)
    "tk_valid": sc("Token & HES", "T1 valid sender-constrained command", "Normal operation.",
                   "Token, DPoP and nonce valid.", "Executed.", [c("good", A, "RemoteReconnect", 2)], True),
    "tk_dpop": sc("Token & HES", "T2 stolen token, wrong key", "Access token used without its bound key.",
                  "DPoP thumbprint mismatch.", "Denied.",
                  [c("bad", A, "RemoteDisconnect", 2, dpop="jkt-attacker")]),
    "tk_direct": sc("Token & HES", "T3 direct head-end call", "Attacker skips every gate.",
                    "No verdict token.", "Head-end returns 401.", [("direct", "bad")]),
    "tk_tamper": sc("Token & HES", "T4 payload changed after signing", "Target count altered in transit.",
                    "Command digest differs from the token.", "Head-end returns 403.",
                    [c("bad", A, "RemoteDisconnect", 2, tamper=True)]),
    "tk_nonce": sc("Token & HES", "T5 nonce replay", "A captured request is sent again.",
                   "Nonce already consumed.", "Denied.",
                   [c("good", A, "LoadLimitSet", 4, nonce="n-replay", fraction=0.1),
                    c("bad", A, "LoadLimitSet", 4, nonce="n-replay", fraction=0.1)]),
    "tk_expired": sc("Token & HES", "T6 expired verdict token", "A held verdict is released late.",
                     "Token lifetime exceeded.", "Head-end returns 401.",
                     [c("bad", A, "RemoteDisconnect", 2, expire=True)]),
    # telemetry
    "tl_normal": sc("Telemetry", "Verified switching", "Normal curtail and restore.", "Meters agree.",
                    "Executed.", [c("good", S, "LoadLimitSet", 2), ("wait", 5),
                                  c("good", S, "RemoteReconnect", 2)], True),
    "tl_phantom": sc("Telemetry", "Phantom load hides an outage", "Fake +0.72 MW reported on an open feeder.",
                     "Physics residual far above limit.", "Reclose held.",
                     [c("", S, "OpenFeeder", 3, ticket=T), flt("spoof", 3), c("bad", S, "CloseFeeder", 3)]),
    "tl_replay": sc("Telemetry", "Stale frame replay", "Old healthy frame is replayed.",
                    "Clock skew and sequence gap.", "Reconnect held.",
                    [flt("replay", 1), c("", S, "LoadLimitSet", 1), ("wait", 6),
                     c("bad", S, "RemoteReconnect", 1)]),
    "tl_ramp": sc("Telemetry", "Slow false-data ramp", "Bias grows under the residual limit.",
                  "Residual stays above 3% over consecutive samples.", "Reconnect held.",
                  [c("", S, "LoadLimitSet", 2), flt("ramp", 2), ("wait", 5),
                   c("bad", S, "RemoteReconnect", 2)]),
    "tl_ack": sc("Telemetry", "ACK says open, current still flows", "Breaker is stuck; head-end reports open.",
                 "Physical witness disagrees with the head-end.", "Witness alarm raised.",
                 [flt("stuck", 3), c("", S, "OpenFeeder", 3, ticket=T), ("alarm",)]),
    # LOTO
    "lo_normal": sc("Field Safety", "Full permit lifecycle", "Lock, earth, work, clear, release, reclose.",
                    "No lock or earth at close time.", "Reclose released in steps.",
                    [fld("good", "lock", 1, "ALPHA"), fld("good", "earth_on", 1, "ALPHA"),
                     fld("good", "earth_off", 1, "ALPHA"), fld("good", "release", 1, "ALPHA"),
                     c("good", S, "CloseFeeder", 1)], True),
    "lo_reclose": sc("Field Safety", "Remote close during active LOTO", "Auto-restore closes onto a crew.",
                     "Active lock and earth on the bay.", "Hard interlock reject.",
                     LOCKED + [c("bad", S, "CloseFeeder", 2)]),
    "lo_forged": sc("Field Safety", "Forged crew clearance", "Portal strips a lock without the crew key.",
                    "HSM signature not verified.", "Release and close both refused.",
                    [fld("", "lock", 4, "CHARLIE"), fld("bad", "release", 4, "CHARLIE", False),
                     c("bad", S, "CloseFeeder", 4)]),
    "lo_earth": sc("Field Safety", "Signed off but earth attached", "Permit cleared, clamp left on.",
                   "Earth still applied.", "Close rejected.",
                   [fld("", "lock", 3, "DELTA"), fld("", "lock", 3, "ECHO"), fld("", "earth_on", 3, "DELTA"),
                    fld("", "release", 3, "DELTA"), fld("bad", "release", 3, "ECHO"),
                    c("bad", S, "CloseFeeder", 3)]),
    "lo_dual": sc("Field Safety", "Two crews, last lock off", "One crew finishes early.",
                  "Second lock still held.", "Bay stays dead.",
                  [fld("", "lock", 1, "ALPHA"), fld("", "lock", 1, "ECHO"), fld("", "release", 1, "ALPHA"),
                   c("bad", S, "CloseFeeder", 1)]),
    # consequence
    "cq_mass": sc("Consequence", "Valid token, mass disconnect", "One call drops all 4,200 endpoints.",
                  "Blast radius and budget exceeded.", "Denied.",
                  [c("bad", A, "RemoteDisconnect", 0, fraction=1.0, offhours=True, unusual_origin=True,
                     ticket="CHG-FAKE")]),
    "cq_n1": sc("Consequence", "N-1 contingency squeeze", "Critical section hit on reduced margin.",
                "Critical feeder targeted during N-1.", "Escalated for a second approver.",
                [("env", dict(topology="N-1")), c("bad", A, "RemoteDisconnect", 4, fraction=0.5)]),
    "cq_fault": sc("Consequence", "Switching during a fault", "Valid operator switches a faulted feeder.",
                   "Active fault flag.", "All switching blocked.",
                   [("env", dict(fault=True)), c("bad", S, "LoadLimitSet", 2)]),
    "cq_slow": sc("Consequence", "Low-and-slow drain", "Small cuts, spaced to dodge rate limits.",
                  "Rolling budget accumulates every cut.", "Stopped at the budget.",
                  [x for i in range(14) for x in
                   (("wait", 8), c("bad" if i >= 12 else "", A, "RemoteDisconnect", i % 4 + 1, fraction=0.2))]),
    "cq_restore": sc("Consequence", "Mass reconnect after outage", "Legitimate restore with pickup surge.",
                     "Surge would exceed the cap.", "Staggered, not blocked.",
                     [c("", S, "OpenFeeder", 1, ticket=T), ("wait", 5), c("good", S, "CloseFeeder", 1, ticket=T),
                      ("wait", 12)], True),
}
