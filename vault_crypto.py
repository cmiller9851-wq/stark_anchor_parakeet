"""Authenticated vault encryption, standard library only.

Replaces the previous AES-CBC construction (fixed IV, no authentication,
undeclared PyCryptodome dependency). No real payload was ever produced by
the old code -- the bootloader blob was a placeholder -- so there is no
ciphertext compatibility to preserve.

Format (base64 of): MAGIC | salt(16) | nonce(16) | tag(32) | ciphertext
Keys: scrypt(contract_id + hardware fingerprint, salt) -> enc_key | mac_key
Cipher: HMAC-SHA256 counter-mode keystream, encrypt-then-MAC.
Decryption verifies the tag with compare_digest before decrypting and
raises VaultError on any mismatch -- fail closed, never partial plaintext.
"""

import base64
import hashlib
import hmac
import os
import platform

MAGIC = b"SVLT1"
SALT_LEN = 16
NONCE_LEN = 16
TAG_LEN = 32
HEADER_LEN = len(MAGIC) + SALT_LEN + NONCE_LEN + TAG_LEN

PLACEHOLDER = "U2FsdGVkX1+..."


class VaultError(Exception):
    """Any vault failure. Callers must abort, not fall back."""


def hardware_fingerprint():
    # Machine + node only. The old code included sys.version, which made
    # every Python upgrade silently orphan the vault.
    return f"{platform.machine()}\0{platform.node()}"


def _derive_keys(contract_id, salt):
    if not contract_id:
        raise VaultError("MONETARY_CONTRACT_ID is not set")
    material = f"{contract_id}\0{hardware_fingerprint()}".encode("utf-8")
    derived = hashlib.scrypt(
        material, salt=salt, n=2**14, r=8, p=1, dklen=64
    )
    return derived[:32], derived[32:]


def _keystream(enc_key, nonce, length):
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(
            hmac.new(
                enc_key, nonce + counter.to_bytes(8, "big"), hashlib.sha256
            ).digest()
        )
        counter += 1
    return bytes(out[:length])


def _xor(data, stream):
    return bytes(a ^ b for a, b in zip(data, stream))


def encrypt(contract_id, plaintext):
    """Return base64 vault payload for plaintext bytes."""
    if not isinstance(plaintext, (bytes, bytearray)) or not plaintext:
        raise VaultError("refusing to encrypt empty plaintext")
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    enc_key, mac_key = _derive_keys(contract_id, salt)
    ciphertext = _xor(bytes(plaintext), _keystream(enc_key, nonce, len(plaintext)))
    header = MAGIC + salt + nonce
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    return base64.b64encode(header + tag + ciphertext).decode("ascii")


def decrypt(contract_id, payload_b64):
    """Verify and decrypt a base64 vault payload. Raises VaultError."""
    if not payload_b64 or not isinstance(payload_b64, str):
        raise VaultError("vault payload is empty")
    payload_b64 = payload_b64.strip()
    if payload_b64 == PLACEHOLDER or "..." in payload_b64:
        raise VaultError("vault payload is a placeholder; refusing to proceed")
    try:
        raw = base64.b64decode(payload_b64, validate=True)
    except Exception as exc:
        raise VaultError("vault payload is not valid base64") from exc
    if len(raw) <= HEADER_LEN or not raw.startswith(MAGIC):
        raise VaultError("vault payload has an unrecognized format")
    salt = raw[len(MAGIC):len(MAGIC) + SALT_LEN]
    nonce = raw[len(MAGIC) + SALT_LEN:len(MAGIC) + SALT_LEN + NONCE_LEN]
    tag = raw[len(MAGIC) + SALT_LEN + NONCE_LEN:HEADER_LEN]
    ciphertext = raw[HEADER_LEN:]
    enc_key, mac_key = _derive_keys(contract_id, salt)
    expected = hmac.new(
        mac_key, raw[:len(MAGIC) + SALT_LEN + NONCE_LEN] + ciphertext,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(tag, expected):
        raise VaultError("vault authentication failed (wrong key or tampered payload)")
    return _xor(ciphertext, _keystream(enc_key, nonce, len(ciphertext)))
