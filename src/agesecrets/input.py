"""Input source validation for the non-interactive writer."""

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .errors import AgesecretsError, ExitCode

if TYPE_CHECKING:
    from argparse import Namespace


@dataclass(frozen=True, slots=True)
class SecretInput:
    """One file, stdin stream, or in-memory batch entry."""

    name: str
    path: Path | None = None
    data: bytes | None = None

    def read(self) -> bytes:
        """Read the requested source without echoing its contents or name."""
        if self.data is not None:
            return self.data
        if self.path is not None:
            return self.path.read_bytes()
        return sys.stdin.buffer.read()


def _batch() -> list[SecretInput]:
    try:
        raw = json.loads(sys.stdin.buffer.read())
        if not isinstance(raw, list) or not raw:
            raise ValueError
        inputs = []
        for value in raw:
            if not isinstance(value, dict) or set(value) != {"name", "text"}:
                raise ValueError
            if not isinstance(value["name"], str) or not isinstance(value["text"], str):
                raise ValueError
            inputs.append(SecretInput(value["name"], data=value["text"].encode()))
    except ValueError:
        raise AgesecretsError(
            "invalid_batch", "Expected a JSON array of name/text entries on stdin.", ExitCode.USAGE
        ) from None
    return inputs


def read_sources(args: "Namespace") -> list[SecretInput]:
    """Parse one input mode and read inline batch entries when required."""
    if args.target and (args.stdin or args.from_file is not None):
        return [SecretInput(args.target, path=args.from_file)]
    if args.target is None:
        if args.batch_json == "-":
            return _batch()
        if args.entry:
            inputs = []
            for entry in args.entry:
                name, sep, source = entry.partition("=")
                if not (name and sep and source):
                    break
                inputs.append(SecretInput(name, path=Path(source)))
            else:
                return inputs
    raise AgesecretsError(
        "invalid_source",
        "Use NAME with --stdin or --from-file, or use --entry or --batch-json -.",
        ExitCode.USAGE,
    )
