#!/usr/bin/env python3
"""Tests for stark_ignite / vault_bootloader / parakeet_engine safety.

Run: python3 -m unittest discover -s tests -v
"""

import base64
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import vault_bootloader  # noqa: E402
import vault_crypto  # noqa: E402
from parakeet_engine import LethalRefinery  # noqa: E402
from vault_crypto import VaultError, decrypt, encrypt  # noqa: E402


def load_ignite():
    spec = importlib.util.spec_from_loader(
        "stark_ignite",
        importlib.machinery.SourceFileLoader(
            "stark_ignite", os.path.join(ROOT, "stark_ignite")),
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


stark_ignite = load_ignite()
CONTRACT = "test-contract-id"


class VaultCryptoTest(unittest.TestCase):
    def test_roundtrip(self):
        payload = encrypt(CONTRACT, b"print('hi')\n")
        self.assertEqual(decrypt(CONTRACT, payload), b"print('hi')\n")

    def test_placeholder_refused(self):
        with self.assertRaises(VaultError):
            decrypt(CONTRACT, vault_crypto.PLACEHOLDER)

    def test_tamper_refused(self):
        raw = bytearray(base64.b64decode(encrypt(CONTRACT, b"secret logic")))
        raw[-1] ^= 0x01
        with self.assertRaises(VaultError):
            decrypt(CONTRACT, base64.b64encode(bytes(raw)).decode())

    def test_wrong_contract_refused(self):
        payload = encrypt(CONTRACT, b"secret logic")
        with self.assertRaises(VaultError):
            decrypt("other-contract", payload)

    def test_missing_contract_refused(self):
        with self.assertRaises(VaultError):
            encrypt("", b"x")
        with self.assertRaises(VaultError):
            decrypt(None, encrypt(CONTRACT, b"x"))


class IgniteBootloaderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.source = os.path.join(self.tmp.name, "parakeet_engine.py")
        self.payload = os.path.join(self.tmp.name, "vault_payload.b64")
        with open(self.source, "w") as handle:
            handle.write("MARKER = 'ran'\n")
        self._old = {k: os.environ.get(k)
                     for k in ("MONETARY_CONTRACT_ID", "VAULT_ALLOW_EXEC")}
        os.environ["MONETARY_CONTRACT_ID"] = CONTRACT
        os.environ.pop("VAULT_ALLOW_EXEC", None)
        self.addCleanup(self._restore)

    def _restore(self):
        for key, value in self._old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def test_ignite_keeps_source_and_bootloader_verifies(self):
        stark_ignite.lock_vault(self.source, self.payload)
        self.assertTrue(os.path.exists(self.source),
                        "source must never be deleted")
        with open(self.source) as handle:
            self.assertEqual(handle.read(), "MARKER = 'ran'\n")
        digest = vault_bootloader.ignite(self.payload)
        self.assertEqual(len(digest), 64)

    def test_ignite_refuses_overwrite_without_force(self):
        stark_ignite.lock_vault(self.source, self.payload)
        with self.assertRaises(VaultError):
            stark_ignite.lock_vault(self.source, self.payload)

    def test_ignite_refuses_protected_output(self):
        with self.assertRaises(VaultError):
            stark_ignite.lock_vault(
                self.source, os.path.join(self.tmp.name, "vault_bootloader.py"))

    def test_missing_payload_placeholder_never_executes(self):
        missing = os.path.join(self.tmp.name, "nope.b64")
        with self.assertRaises(VaultError):
            vault_bootloader.ignite(missing)
        os.environ["VAULT_ALLOW_EXEC"] = "1"
        with self.assertRaises(VaultError):
            vault_bootloader.ignite(missing, execute=True)

    def test_exec_requires_both_gates(self):
        stark_ignite.lock_vault(self.source, self.payload)
        with self.assertRaises(VaultError):
            vault_bootloader.ignite(self.payload, execute=True)
        os.environ["VAULT_ALLOW_EXEC"] = "1"
        vault_bootloader.ignite(self.payload, execute=True)  # both gates: ok

    def test_missing_contract_fails_closed(self):
        os.environ.pop("MONETARY_CONTRACT_ID", None)
        with self.assertRaises(VaultError):
            stark_ignite.lock_vault(self.source, self.payload)
        self.assertFalse(os.path.exists(self.payload))
        with self.assertRaises(VaultError):
            vault_bootloader.ignite(self.payload)


class ParakeetEngineTest(unittest.TestCase):
    def test_extract_and_manifest(self):
        refinery = LethalRefinery("noise 01001000 01101001 end")
        self.assertEqual(refinery.strip_camouflage(), "Hi")
        manifest = json.loads(refinery.build_manifest("Hi"))
        self.assertEqual(manifest["payload"], "Hi")
        self.assertEqual(len(manifest["origin"]), 64)

    def test_nothing_extractable(self):
        self.assertIsNone(LethalRefinery("plain prose only").strip_camouflage())

    def test_empty_manifest_refused(self):
        with self.assertRaises(ValueError):
            LethalRefinery("x").build_manifest("")

    def test_cli_entry_point(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "parakeet_engine.py")],
            input="01001000 01101001", capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["payload"], "Hi")

    def test_cli_empty_input_fails_closed(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "parakeet_engine.py")],
            input="", capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
