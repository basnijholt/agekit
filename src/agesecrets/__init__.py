"""Unlock-once tools for working with post-quantum age secrets."""

from .config import RepoConfig
from .errors import AgesecretsError, ExitCode
from .header import AgeHeader, read_header
from .rules import Rule
from .session import KeySession

__version__ = "0.1.0"
__all__ = [
    "AgeHeader",
    "AgesecretsError",
    "ExitCode",
    "KeySession",
    "RepoConfig",
    "Rule",
    "__version__",
    "read_header",
]
