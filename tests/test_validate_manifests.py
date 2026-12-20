import hashlib
import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "validate_manifests", ROOT / "scripts" / "validate_manifests.py"
)
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)


class ValidateManifestsTest(unittest.TestCase):
    def run_validator(self, root, mode="all"):
        vm.ROOT = root
        vm.errors = []
        return vm.main(["validate_manifests.py", mode])

    def test_repo_manifests_pass(self):
        self.assertEqual(self.run_validator(ROOT), 0, vm.errors)

    def copy_repo_manifests(self, tmp):
        for rel in (
            "CRA_MANIFEST.json", "manifest.json", "MASTER_TRUST_MANIFEST.json",
            "arweave_manifest.json", "stark_anchor_v1_seal.json",
            "Deanna_Miller_Trust_Settlement_Terms.json", "equity_ledger.jsonl",
            "settlements/global_settlement_1784741061.json",
        ):
            src = ROOT / rel
            if src.is_file():
                dst = Path(tmp) / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)

    def test_tampered_payload_fails_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.copy_repo_manifests(tmp)
            rel = "settlements/global_settlement_1784741061.json"
            doc = json.loads((Path(tmp) / rel).read_text())
            doc["settlement_payload"]["organization"] = "Tampered"
            (Path(tmp) / rel).write_text(json.dumps(doc))
            self.assertEqual(self.run_validator(Path(tmp), "settlement"), 1)
            self.assertTrue(any("hash mismatch" in e for e in vm.errors))

    def test_disabled_fraud_filters_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.copy_repo_manifests(tmp)
            rel = "MASTER_TRUST_MANIFEST.json"
            doc = json.loads((Path(tmp) / rel).read_text())
            doc["fraud_filters"] = "DISABLED"
            doc["inflow_policy"] = "ALLOW_ALL_UNCONDITIONAL"
            (Path(tmp) / rel).write_text(json.dumps(doc))
            self.assertEqual(self.run_validator(Path(tmp), "core"), 1)
            self.assertTrue(any("fraud_filters" in e for e in vm.errors))

    def test_invalid_json_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.copy_repo_manifests(tmp)
            (Path(tmp) / "manifest.json").write_text("{not json")
            self.assertEqual(self.run_validator(Path(tmp), "core"), 1)

    def test_missing_manifest_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_validator(Path(tmp)), 1)

    def test_hash_formula_matches_recorded(self):
        rel = "settlements/global_settlement_1784741061.json"
        doc = json.loads((ROOT / rel).read_text())
        recomputed = hashlib.sha256(
            json.dumps(doc["settlement_payload"], sort_keys=True).encode()
        ).hexdigest()
        self.assertEqual(recomputed, doc["binary_state_lock"]["sha256"])


if __name__ == "__main__":
    unittest.main()
