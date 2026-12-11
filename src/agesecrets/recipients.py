"""Validate native Bech32 and SSH recipients without spawning age."""

import base64
import hashlib
import re
import struct
from dataclasses import dataclass

_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GENERATORS = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_SSH_TYPES = {"ssh-ed25519", "ssh-rsa"}
_NATIVE = {
    "age": (32, "age1"),
    "age1pq": (1216, "age1pq"),
    "age1tagpq": (1249, "age1tagpq"),
    "age1tag": (33, "age1tag"),
}
PQ_KINDS = frozenset({"age1pq", "age1tagpq"})
STANZA_KIND = {
    "mlkem768x25519": "age1pq",
    "X25519": "age1",
    "mlkem768p256tag": "age1tagpq",
    "mlkem768p256tagv2": "age1tagpq",
    "p256tag": "age1tag",
    "p256tagv2": "age1tag",
    "ssh-ed25519": "ssh-ed25519",
    "ssh-rsa": "ssh-rsa",
    "scrypt": "scrypt",
}


@dataclass(frozen=True, slots=True)
class Recipient:
    """The rule recipient and its observable header shape."""

    text: str
    kind: str
    tag: str | None = None


def mixes_pq(kinds: set[str]) -> bool:
    """Return whether both PQ and non-PQ kinds are present."""
    return bool(kinds & PQ_KINDS and kinds - PQ_KINDS)


def _bech32_length(hrp: str, encoded: str) -> int:
    values = [_BECH32.index(char) for char in encoded]
    checksum = 1
    for value in [*(ord(c) >> 5 for c in hrp), 0, *(ord(c) & 31 for c in hrp), *values]:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for i, generator in enumerate(_GENERATORS):
            if (top >> i) & 1:
                checksum ^= generator
    bits = (len(values) - 6) * 5
    padding = bits % 8
    if len(values) < 6 or checksum != 1 or padding >= 5:
        raise ValueError
    if padding and values[-7] & ((1 << padding) - 1):
        raise ValueError
    return bits // 8


def _ssh_recipient(kind: str, encoded: str) -> Recipient:
    blob = base64.b64decode(encoded, validate=True)
    fields: list[bytes] = []
    offset = 0
    while offset < len(blob):
        (size,) = struct.unpack_from(">I", blob, offset)
        offset += 4
        if not size or offset + size > len(blob):
            raise ValueError
        fields.append(blob[offset : offset + size])
        offset += size
    if not fields or fields[0] != kind.encode():
        raise ValueError
    if kind == "ssh-ed25519" and (len(fields) != 2 or len(fields[1]) != 32):
        raise ValueError
    if kind == "ssh-rsa":
        if len(fields) != 3 or any(field[0] >= 128 for field in fields[1:]):
            raise ValueError
        exponent, modulus = (int.from_bytes(field, "big") for field in fields[1:])
        if not 3 <= exponent < 2**24 or exponent % 2 == 0 or modulus.bit_length() < 2048:
            raise ValueError
    tag = base64.b64encode(hashlib.sha256(blob).digest()[:4]).decode().rstrip("=")
    return Recipient(f"{kind} {base64.b64encode(blob).decode()}", kind, tag)


def parse_recipient(text: str) -> Recipient:
    """Normalize and validate a single public recipient without exposing it in errors."""
    text = text.strip()
    try:
        if not text or any(not c.isprintable() and c != "\t" for c in text):
            raise ValueError
        parts = text.split()
        if parts[0] in _SSH_TYPES and len(parts) >= 2:
            return _ssh_recipient(parts[0], parts[1])
        # Bech32 uses the *last* separator, including for the age1pq HRP.
        if text != text.lower() and text != text.upper():
            raise ValueError
        hrp, sep, payload = text.lower().rpartition("1")
        if not sep or not re.fullmatch(r"age(?:1[a-z0-9+-]+)?", hrp):
            raise ValueError
        length = _bech32_length(hrp, payload)
        if hrp not in _NATIVE:
            return Recipient(text.lower(), "plugin")
        expected, kind = _NATIVE[hrp]
        if length == expected:
            return Recipient(text.lower(), kind)
    except (ValueError, struct.error):
        pass
    raise ValueError("Invalid age recipient.")
