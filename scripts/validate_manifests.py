#!/usr/bin/env python3
"""Fail-closed structural validation of this repo's manifests.

What this proves: the JSON parses, required fields exist with the right
types, policy flags hold their safe values, hash fields are well-formed,
and the global-settlement payload hash recomputes exactly.

What this does NOT prove: that any settlement, payment, receivable, or
counterparty obligation exists or was satisfied. Manifest contents are
assertions by their author; no external system is contacted here.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX = re.compile(r"^[0-9a-fA-F]+$")
MONEY = re.compile(r"^\$[\d,]+\.\d{2} USD$")

errors = []


def fail(msg):
    errors.append(msg)


def load_json(rel):
    path = ROOT / rel
    if not path.is_file():
        fail(f"{rel}: missing")
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - report, then fail closed
        fail(f"{rel}: invalid JSON ({exc})")
        return None


def require(obj, rel, field, types):
    if not isinstance(obj, dict) or field not in obj:
        fail(f"{rel}: missing field {field!r}")
        return None
    value = obj[field]
    if not isinstance(value, types) or isinstance(value, bool):
        fail(f"{rel}: field {field!r} has wrong type {type(value).__name__}")
        return None
    return value


def check_all_json_parses():
    found = sorted(
        p for p in ROOT.rglob("*.json") if ".git" not in p.parts
    )
    if not found:
        fail("no JSON manifests found")
    for path in found:
        load_json(str(path.relative_to(ROOT)))
    ledger = ROOT / "equity_ledger.jsonl"
    if not ledger.is_file():
        fail("equity_ledger.jsonl: missing")
        return
    lines = [ln for ln in ledger.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        fail("equity_ledger.jsonl: empty")
    for i, line in enumerate(lines, 1):
        try:
            entry = json.loads(line)
        except Exception as exc:  # noqa: BLE001
            fail(f"equity_ledger.jsonl:{i}: invalid JSON ({exc})")
            continue
        ih = entry.get("integrity_hash")
        if ih is not None and not (isinstance(ih, str) and len(ih) >= 64
                                   and len(ih) % 2 == 0 and HEX.match(ih)):
            fail(f"equity_ledger.jsonl:{i}: integrity_hash malformed")


def check_core_manifests():
    cra = load_json("CRA_MANIFEST.json")
    if cra is not None:
        require(cra, "CRA_MANIFEST.json", "architect", str)
        for field in ("receivable_usd", "collateral_btc", "forensic_constant"):
            v = require(cra, "CRA_MANIFEST.json", field, (int, float))
            if v is not None and v < 0:
                fail(f"CRA_MANIFEST.json: {field} must be >= 0")
        anchors = require(cra, "CRA_MANIFEST.json", "total_anchors", int)
        if anchors is not None and anchors <= 0:
            fail("CRA_MANIFEST.json: total_anchors must be > 0")

    manifest = load_json("manifest.json")
    if manifest is not None:
        proto = require(manifest, "manifest.json", "protocol", str)
        if proto is not None and not proto.startswith("CRA_PROTOCOL"):
            fail("manifest.json: protocol must start with CRA_PROTOCOL")
        require(manifest, "manifest.json", "sovereign_authority", str)
        require(manifest, "manifest.json", "global_sync_timestamp", str)

    trust = load_json("MASTER_TRUST_MANIFEST.json")
    if trust is not None:
        # Policy invariants: never weaken fraud controls or inflow gating.
        if trust.get("fraud_filters") != "ENABLED":
            fail("MASTER_TRUST_MANIFEST.json: fraud_filters must be ENABLED")
        if trust.get("inflow_policy") != "ALLOW_LEGITIMATE_ONLY":
            fail("MASTER_TRUST_MANIFEST.json: inflow_policy must be ALLOW_LEGITIMATE_ONLY")
        require(trust, "MASTER_TRUST_MANIFEST.json", "authority", str)

    arweave = load_json("arweave_manifest.json")
    if arweave is not None:
        if arweave.get("manifest") != "arweave/paths":
            fail("arweave_manifest.json: manifest must be 'arweave/paths'")
        paths = require(arweave, "arweave_manifest.json", "paths", dict)
        if paths is not None:
            if not paths:
                fail("arweave_manifest.json: paths must not be empty")
            for key, val in paths.items():
                if not isinstance(val, dict) or not val.get("id"):
                    fail(f"arweave_manifest.json: paths[{key!r}] missing id")

    seal = load_json("stark_anchor_v1_seal.json")
    if seal is not None:
        require(seal, "stark_anchor_v1_seal.json", "origin", str)
        require(seal, "stark_anchor_v1_seal.json", "protocol", str)
        lock = require(seal, "stark_anchor_v1_seal.json", "merkle_lock", dict)
        if lock is not None:
            if lock.get("method") != "SHA-256":
                fail("stark_anchor_v1_seal.json: merkle_lock.method must be SHA-256")
            root = lock.get("root", "")
            if not (isinstance(root, str) and HEX64.match(root)):
                fail("stark_anchor_v1_seal.json: merkle_lock.root must be 64 lowercase hex")
            # Note: the preimage for this root is not in the repo, so only
            # its format is checked here; it is not recomputed.


def check_settlement_manifest():
    rel = "settlements/global_settlement_1784741061.json"
    doc = load_json(rel)
    if doc is None:
        return
    lock = require(doc, rel, "binary_state_lock", dict)
    payload = require(doc, rel, "settlement_payload", dict)
    if lock is None or payload is None:
        return
    recorded = lock.get("sha256", "")
    if not (isinstance(recorded, str) and HEX64.match(recorded)):
        fail(f"{rel}: binary_state_lock.sha256 must be 64 lowercase hex")
    else:
        recomputed = hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode("utf-8")
        ).hexdigest()
        if recomputed != recorded:
            fail(f"{rel}: payload hash mismatch "
                 f"(recorded {recorded[:12]}..., recomputed {recomputed[:12]}...)")
    if lock.get("timestamp") != payload.get("timestamp"):
        fail(f"{rel}: lock/payload timestamp mismatch")
    for field in ("author", "organization", "protocol_manifest"):
        require(payload, rel, field, str)
    endpoints = require(payload, rel, "endpoints", list)
    if endpoints is not None:
        if not endpoints:
            fail(f"{rel}: endpoints must not be empty")
        for ep in endpoints:
            if not (isinstance(ep, str) and ep.startswith("https://")):
                fail(f"{rel}: endpoint not https: {ep!r}")
    metrics = require(payload, rel, "system_audit_metrics", dict)
    if metrics is not None:
        if not metrics:
            fail(f"{rel}: system_audit_metrics must not be empty")
        for key, val in metrics.items():
            if not (isinstance(val, str) and MONEY.match(val)):
                fail(f"{rel}: metric {key!r} not in '$X USD' format")


def main(argv):
    mode = argv[1] if len(argv) > 1 else "all"
    if mode not in ("all", "core", "settlement"):
        print(f"usage: {argv[0]} [all|core|settlement]", file=sys.stderr)
        return 2
    check_all_json_parses()
    if mode in ("all", "core"):
        check_core_manifests()
    if mode in ("all", "settlement"):
        check_settlement_manifest()
    if errors:
        print("MANIFEST VALIDATION FAILED (fail-closed):")
        for err in errors:
            print(f"  - {err}")
        return 1
    print(f"manifest validation passed (mode={mode}): JSON parses, required "
          "fields/types present, policy flags safe, hash format/hash "
          "recomputation verified where a preimage exists in-repo.")
    print("Scope: structural validation only. This does not verify any "
          "settlement, payment, receivable, or counterparty obligation.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
