"""Read only the public header of binary or armored age ciphertext."""

import base64
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator
    from typing import BinaryIO

_VERSION = b"age-encryption.org/v1"
_BEGIN = b"-----BEGIN AGE ENCRYPTED FILE-----"
_END = b"-----END AGE ENCRYPTED FILE-----"
_SSH = {"ssh-ed25519", "ssh-rsa"}
_MAX_LINE = 8192
_MAX_ARMOR_PREFIX = 1024
_WRAP = 64


@dataclass(frozen=True, slots=True)
class AgeHeader:
    """Non-identifying stanza types and the short tags present on SSH stanzas."""

    armor: bool
    stanza_types: tuple[str, ...]
    ssh_tags: tuple[tuple[str, str], ...]


def _decode(value: bytes) -> bytes:
    raw = base64.b64decode(value + b"=" * (-len(value) % 4), validate=True)
    if base64.b64encode(raw).rstrip(b"=") != value:
        raise ValueError
    return raw


def _binary(stream: "BinaryIO", first: bytes) -> "Iterator[bytes]":
    yield first
    while chunk := stream.readline(_MAX_LINE + 1):
        yield chunk


def _armor(stream: "BinaryIO") -> "Iterator[bytes]":
    pending = b""
    while line := stream.readline(_MAX_LINE + 1):
        encoded = line.rstrip(b"\r\n")
        if encoded == _END:
            if pending:
                yield pending
            return
        if not encoded or len(encoded) > _WRAP:
            raise ValueError
        pending += base64.b64decode(encoded, validate=True)
        while b"\n" in pending:
            decoded, pending = pending.split(b"\n", 1)
            yield decoded + b"\n"
        if len(pending) > _MAX_LINE:
            raise ValueError


def _line(lines: "Iterator[bytes]") -> bytes:
    line = next(lines)
    if len(line) > _MAX_LINE or not line.endswith(b"\n"):
        raise ValueError
    return line[:-1]


def _stanza(line: bytes, lines: "Iterator[bytes]") -> tuple[str, str | None]:
    tokens = line[3:].split(b" ")
    if not all(token and all(33 <= c <= 126 for c in token) for token in tokens):
        raise ValueError
    kind = tokens[0].decode("ascii")
    tag = None
    if kind in _SSH:
        if len(tokens) < 2 or len(_decode(tokens[1])) != 4:
            raise ValueError
        tag = tokens[1].decode("ascii")
    while True:
        body = _line(lines)
        if len(body) > _WRAP:
            raise ValueError
        _decode(body)
        if len(body) < _WRAP:
            return kind, tag


def _parse(lines: "Iterator[bytes]", *, armor: bool) -> AgeHeader:
    if _line(lines) != _VERSION:
        raise ValueError
    types: list[str] = []
    tags: list[tuple[str, str]] = []
    count = 0
    line = _line(lines)
    while line.startswith(b"-> "):
        count += 1
        kind, tag = _stanza(line, lines)
        if not kind.endswith("-grease"):
            types.append(kind)
            if tag is not None:
                tags.append((kind, tag))
        line = _line(lines)
    if not count or not line.startswith(b"--- ") or len(_decode(line[4:])) != 32:
        raise ValueError
    # The rest starts with a 16-byte nonce and contains at least a 16-byte AEAD tag.
    size = 0
    for chunk in lines:
        size += len(chunk)
        if size >= 32:
            return AgeHeader(armor, tuple(types), tuple(tags))
    raise ValueError


def _armor_start(stream: "BinaryIO", line: bytes) -> bool:
    remaining = _MAX_ARMOR_PREFIX
    while line.endswith(b"\n") and not line.decode(errors="replace").strip():
        remaining -= len(line)
        if remaining < 0:
            return False
        line = stream.readline(remaining + len(_BEGIN) + 2)
    return line.removesuffix(b"\n").removesuffix(b"\r") == _BEGIN


def read_header(path: Path) -> AgeHeader:
    """Parse an age header or raise ValueError for a malformed or truncated header."""
    with path.open("rb") as stream:
        first = stream.readline(_MAX_LINE + 1)
        try:
            if _armor_start(stream, first):
                return _parse(_armor(stream), armor=True)
            return _parse(_binary(stream, first), armor=False)
        except (ValueError, StopIteration):
            raise ValueError("Malformed age header.") from None
