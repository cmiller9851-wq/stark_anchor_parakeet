#!/usr/bin/env python3
"""Commit explicitly named paths without a shell.

Usage:
    python3 stark_push.py "summary" path [path ...]
    python3 stark_push.py          # prompts for summary, then paths

Blanket staging (``git add .``) is intentionally unsupported: every path
must be named, and secret-like paths are refused. Despite the name this
only commits locally, exactly as the original did; it does not push.
"""
import fnmatch
import shlex
import subprocess
import sys
from pathlib import PurePosixPath

_SECRET_PATTERNS = (
    ".env", ".env.*", "*.env", "*.pem", "*.key", "*.p12", "*.pfx",
    "id_rsa*", "id_ed25519*", "id_ecdsa*", "credentials*", "*secret*",
    ".netrc", ".npmrc", ".pypirc",
)
_SECRET_DIRS = {".ssh", ".aws", ".gnupg"}


def _validate_paths(paths):
    if not paths:
        raise ValueError("name at least one path to stage; blanket staging is not supported")
    for raw in paths:
        p = PurePosixPath(raw)
        if raw in (".", "./") or p.is_absolute() or ".." in p.parts:
            raise ValueError(f"refusing blanket/absolute/parent path: {raw!r}")
        if _SECRET_DIRS.intersection(p.parts):
            raise ValueError(f"refusing secret-bearing directory: {raw!r}")
        name = p.name.lower()
        if any(fnmatch.fnmatch(name, pat) for pat in _SECRET_PATTERNS):
            raise ValueError(f"refusing secret-like path: {raw!r}")
    return list(paths)


def _git(*args):
    # argv form, shell=False (default): message/paths are never shell-parsed.
    return subprocess.run(["git", *args], check=True, text=True,
                          capture_output=True)


def push(note, paths):
    note = note.strip()
    if not note or "\x00" in note:
        raise ValueError("commit summary must be non-empty")
    paths = _validate_paths(paths)
    # Refuse to sweep in anything staged before we were invoked.
    prestaged = _git("diff", "--cached", "--name-only").stdout.strip()
    if prestaged:
        raise RuntimeError(
            "index already has staged changes; commit or unstage them first:\n"
            + prestaged)
    signed_note = f"{note} ;-)"
    _git("add", "--", *paths)
    staged = _git("diff", "--cached", "--name-only").stdout.strip()
    if not staged:
        raise RuntimeError("nothing staged; no commit created")
    _git("commit", "-m", signed_note)
    print(f"pushed: {signed_note}")
    return signed_note


if __name__ == "__main__":
    if len(sys.argv) > 1:
        note, paths = sys.argv[1], sys.argv[2:]
    else:
        note = input("summary: ")
        paths = shlex.split(input("Paths to stage (space-separated): "))
    try:
        push(note, paths)
    except (ValueError, RuntimeError) as exc:
        sys.exit(f"error: {exc}")
    except subprocess.CalledProcessError as exc:
        sys.exit(f"git failed: {(exc.stderr or exc.stdout or '').strip()}")
