#!/usr/bin/env python3
"""Verify (and only on explicit opt-in, run) the encrypted vault payload.

Safety invariants (do not regress):
- The embedded placeholder blob is NEVER decrypted or executed. If no
  payload file exists, this exits nonzero -- fail closed.
- Authentication is verified before decryption (see vault_crypto).
- Default mode is verify-only: decrypt, compile-check, print the SHA-256
  of the recovered source, execute nothing.
- Execution requires BOTH --exec and VAULT_ALLOW_EXEC=1 in the
  environment. Either one alone is refused.
"""

import argparse
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from vault_crypto import PLACEHOLDER, VaultError, decrypt

DEFAULT_PAYLOAD = "vault_payload.b64"

# Retained only so a missing payload file is recognized and refused.
# This placeholder must never reach decrypt/exec as real input;
# vault_crypto.decrypt also rejects it independently.
vault_payload = PLACEHOLDER


def load_payload(path=DEFAULT_PAYLOAD):
    if os.path.exists(path):
        with open(path, "r", encoding="ascii") as handle:
            return handle.read().strip()
    return vault_payload


def ignite(payload_path=DEFAULT_PAYLOAD, execute=False):
    contract_id = os.getenv("MONETARY_CONTRACT_ID")
    if not contract_id:
        raise VaultError("MONETARY_CONTRACT_ID is not set")
    if execute and os.getenv("VAULT_ALLOW_EXEC") != "1":
        raise VaultError("--exec requires VAULT_ALLOW_EXEC=1; refusing to execute")

    payload = load_payload(payload_path)
    plaintext = decrypt(contract_id, payload)  # rejects placeholder/tampering
    try:
        source = plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VaultError("decrypted payload is not UTF-8 source") from exc
    try:
        code = compile(source, "<vault_payload>", "exec")
    except SyntaxError as exc:
        raise VaultError(f"decrypted payload does not compile: {exc}") from exc

    digest = hashlib.sha256(plaintext).hexdigest()
    if not execute:
        print(f"Vault verified. sha256={digest} bytes={len(plaintext)} "
              "(verify-only; nothing executed)")
        return digest
    print(f"Vault verified. sha256={digest} -- executing by explicit opt-in")
    exec(code, {"__name__": "__vault__"})  # noqa: S102 - gated above
    return digest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", default=DEFAULT_PAYLOAD)
    parser.add_argument("--exec", action="store_true", dest="execute",
                        help="execute after verification "
                             "(also requires VAULT_ALLOW_EXEC=1)")
    args = parser.parse_args(argv)
    try:
        ignite(args.payload, execute=args.execute)
    except VaultError as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
