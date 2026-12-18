#!/usr/bin/env python3
"""Deterministic, non-network mock scanner container entrypoint (Gate A/C).

Reads only strictly controlled environment variables:
- CS_MOCK_SCENARIO: baseline | empty | fail | malformed | oversized
- CS_MOCK_FINDING_COUNT: integer 0..5
- CS_TARGET_REF: display target reference (never contacted over the network)

Performs zero network I/O, zero subprocesses, and zero filesystem writes.
"""

from __future__ import annotations

import json
import os
import sys
from uuid import NAMESPACE_URL, uuid5

SCANNER_ID = "mock-scanner"
SCANNER_VERSION = "1.0.0"

TEMPLATES = (
    (
        "SIM-HEADER-001",
        "[SIMULATED] Missing Security Header Baseline",
        "Simulated finding verifying structured medium-severity reporting for target.",
        "medium",
    ),
    (
        "SIM-TLS-002",
        "[SIMULATED] TLS Configuration Review Advisory",
        "Simulated finding verifying structured low-severity reporting for target.",
        "low",
    ),
    (
        "SIM-INFO-003",
        "[SIMULATED] Service Fingerprint Notice",
        "Simulated informational finding for pipeline end-to-end verification.",
        "info",
    ),
    (
        "SIM-AUTH-004",
        "[SIMULATED] Session Cookie Hardening Advisory",
        "Simulated high-severity finding for severity-sorting verification.",
        "high",
    ),
    (
        "SIM-CRIT-005",
        "[SIMULATED] Critical Finding Classification Probe",
        "Simulated critical-severity finding for report pipeline verification.",
        "critical",
    ),
)


def main() -> int:
    scenario = os.environ.get("CS_MOCK_SCENARIO", "baseline").strip()
    target_ref = os.environ.get("CS_TARGET_REF", "unknown").strip()
    try:
        count = int(os.environ.get("CS_MOCK_FINDING_COUNT", "2"))
    except ValueError:
        sys.stderr.write("Invalid CS_MOCK_FINDING_COUNT\n")
        return 2

    if scenario == "fail":
        sys.stderr.write("Mock scanner simulated controlled failure.\n")
        return 1
    if scenario == "malformed":
        sys.stdout.write("{not valid json")
        return 0
    if scenario == "oversized":
        sys.stdout.write("A" * (300 * 1024))
        return 0

    count = max(0, min(5, count))
    selected = () if scenario == "empty" else TEMPLATES[:count]
    findings = [
        {
            "stable_key": str(uuid5(NAMESPACE_URL, f"{SCANNER_ID}:{code}:{target_ref}")),
            "code": code,
            "title": title,
            "description": desc,
            "severity": sev,
            "simulated": True,
            "metadata": {
                "scenario": scenario,
                "rule_code": code,
                "simulated_notice": "This finding is simulated by mock-scanner.",
            },
        }
        for code, title, desc, sev in selected
    ]
    payload = {
        "scanner_id": SCANNER_ID,
        "scanner_version": SCANNER_VERSION,
        "simulated": True,
        "scenario": scenario,
        "target_ref": target_ref,
        "summary": f"Simulated mock-scanner ({scenario}) produced {len(findings)} finding(s).",
        "findings": findings,
    }
    sys.stdout.write(json.dumps(payload, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
