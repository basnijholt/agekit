"""Stable, sanitized CLI errors."""

from enum import IntEnum


class ExitCode(IntEnum):
    """Exit codes for agesecrets commands."""

    SUCCESS = 0
    RUNTIME = 1
    USAGE = 2
    CHECK = 3
    AUTH = 4
    DEPENDENCY = 5
    INTERRUPTED = 130


class AgesecretsError(Exception):
    """An error whose fields are safe to report to the user."""

    def __init__(
        self, code: str, message: str, exit_code: ExitCode, hint: str | None = None
    ) -> None:
        """Store a stable code, safe message, and optional remediation hint."""
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.hint = hint
