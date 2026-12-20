#!/usr/bin/env python3
"""Extract binary/hex fragments from text and build a JSON manifest.

Entry point: `python3 parakeet_engine.py [file]` reads the file (or stdin)
and prints the manifest. Empty/unextractable input fails closed with a
nonzero exit instead of emitting an empty manifest.
"""

import argparse
import binascii
import hashlib
import json
import re
import sys


class LethalRefinery:
    def __init__(self, data_stream):
        self.raw = data_stream
        self.signature = ";-)"
        self.threshold = 0.85  # Minimum entropy for logic extraction

    def strip_camouflage(self):
        """Reconstruct text from 8-bit binary and 0x hex fragments.

        Returns the recovered string, or None when nothing is extractable.
        """
        binary_fragment = "".join(re.findall(r"[01]{8}", self.raw))
        hex_fragment = "".join(re.findall(r"0x[0-9a-fA-F]{2,}", self.raw))

        parts = []
        if binary_fragment:
            parts.append("".join(
                chr(int(binary_fragment[i:i + 8], 2))
                for i in range(0, len(binary_fragment) - 7, 8)
            ))
        if hex_fragment:
            decoded = self.decode_hex(hex_fragment)
            if decoded:
                parts.append(decoded)
        logic = "".join(parts)
        return logic or None

    def decode_hex(self, hex_data):
        cleaned = hex_data.replace("0x", "")
        if len(cleaned) % 2:
            cleaned = cleaned[:-1]  # drop a dangling nibble, never guess
        if not cleaned:
            return ""
        try:
            return binascii.unhexlify(cleaned).decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            return ""

    def build_manifest(self, logic):
        if not logic:
            raise ValueError("refusing to build a manifest for empty logic")
        manifest = {
            "origin": hashlib.sha256(logic.encode()).hexdigest(),
            "monetary_anchor": "USD_EQUITY_GATE_v5",
            "payload": logic,
            "status": "SOVEREIGN",
        }
        return json.dumps(manifest)

    # Original name kept for compatibility.
    weaponize_equity = build_manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?",
                        help="input file (default: read stdin)")
    args = parser.parse_args(argv)
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8", errors="ignore") as handle:
                data = handle.read()
        except OSError as exc:
            print(f"Error: cannot read {args.file}: {exc}", file=sys.stderr)
            return 1
    else:
        data = sys.stdin.read()
    if not data.strip():
        print("Error: empty input", file=sys.stderr)
        return 1
    refinery = LethalRefinery(data)
    logic = refinery.strip_camouflage()
    if not logic:
        print("Error: no binary/hex fragments extractable", file=sys.stderr)
        return 1
    print(refinery.build_manifest(logic))
    return 0


if __name__ == "__main__":
    sys.exit(main())
