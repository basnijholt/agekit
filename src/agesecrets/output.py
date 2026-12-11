"""Shared, versioned output for structured commands."""

import json
import os
import sys
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .errors import AgesecretsError, ExitCode

if TYPE_CHECKING:
    from typing import TextIO


@dataclass(frozen=True, slots=True)
class CheckFinding:
    """A stable finding code, safe message, and optional repository file name."""

    code: str
    message: str
    file: str | None = None


@dataclass(frozen=True, slots=True)
class Result:
    """Command data, findings, and a concise human-readable rendering."""

    data: dict[str, object] = field(default_factory=dict)
    warnings: tuple[CheckFinding, ...] = ()
    lines: tuple[str, ...] = ()
    error: AgesecretsError | None = None


def color_enabled(stream: "TextIO | None" = None) -> bool:
    """Use color only on a terminal and when NO_COLOR is absent."""
    return (stream or sys.stdout).isatty() and "NO_COLOR" not in os.environ


def emit_warning(warning: CheckFinding) -> None:
    """Write a warning immediately, independently of structured output."""
    label = "\x1b[33mwarning\x1b[0m" if color_enabled(sys.stderr) else "warning"
    subject = f"{warning.file}: " if warning.file else ""
    print(f"{label}: {subject}{warning.message}", file=sys.stderr, flush=True)


def emit(command: str, result: Result, *, json_output: bool) -> int:
    """Print one envelope or human-friendly output and return its exit code."""
    error = result.error
    if json_output:
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "command": command,
                    "ok": error is None,
                    "data": result.data,
                    "warnings": [
                        {"code": w.code, "message": w.message, "file": w.file}
                        for w in result.warnings
                    ],
                    "error": {"code": error.code, "message": error.message, "hint": error.hint}
                    if error
                    else None,
                }
            )
        )
    else:
        for line in result.lines:
            print(line)
        for warning in result.warnings:
            emit_warning(warning)
        if error:
            label = "\x1b[31merror\x1b[0m" if color_enabled(sys.stderr) else "error"
            print(f"agesecrets: {label}: {error.message}", file=sys.stderr)
            if error.hint:
                print(error.hint, file=sys.stderr)
    return error.exit_code if error else ExitCode.SUCCESS
