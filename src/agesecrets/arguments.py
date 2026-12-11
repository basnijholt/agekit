"""CLI grammar and Git/exec argument boundaries."""

import argparse
from pathlib import Path
from typing import Never

from . import __version__
from .errors import AgesecretsError, ExitCode

_PASSTHROUGH = {"diff", "git", "exec"}
_VALUES = {
    "--repo",
    "--rules",
    "--identity",
    "--recipient",
    "--locked-key",
    "--op-document",
    "--op-timeout",
}
_FLAGS = {
    "--json",
    "--no-input",
    "--no-op",
    "--op-over-ssh",
    "--write-lock",
    "--skip-empty-recipients",
    "--require-pq",
    "--no-require-pq",
    "--help",
    "-h",
}
_ALIASES = {"list": "status", "verify": "check"}
_STRUCTURED = {"init", "edit", "set", "rekey", "status", "check", "doctor"}


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:  # noqa: ARG002
        # Argument parser diagnostics can quote arbitrary argv (including secrets).
        raise AgesecretsError(
            "arguments",
            "Invalid command arguments.",
            ExitCode.USAGE,
            "See agesecrets --help or agesecrets COMMAND --help.",
        )


def _globals() -> _Parser:
    parser = _Parser(add_help=False, argument_default=argparse.SUPPRESS)
    for flag, help_text in (
        ("--repo", "start discovery from this directory instead of cwd"),
        ("--rules", "explicit rules file (.nix or .toml)"),
        ("--identity", "explicit plaintext or passphrase-encrypted identity"),
        ("--recipient", "personal recipient file, relative to the repository"),
        ("--locked-key", "personal encrypted backup, relative to the repository"),
        ("--op-document", "1Password document title or ID"),
        ("--op-timeout", "1Password command timeout in seconds (default: 30)"),
    ):
        parser.add_argument(flag, help=help_text)
    for flag, help_text in (
        ("--json", "emit one versioned JSON result"),
        ("--no-input", "never attempt interactive authentication"),
        ("--no-op", "do not use the 1Password CLI"),
        ("--op-over-ssh", "allow the 1Password CLI during SSH sessions"),
        ("--write-lock", "enable the optional ciphertext drift manifest"),
        ("--skip-empty-recipients", "skip blank recipient entries on writes"),
    ):
        parser.add_argument(flag, action="store_true", help=help_text)
    parser.add_argument(
        "--require-pq",
        action="store_true",
        dest="require_pq",
        default=argparse.SUPPRESS,
        help="require PQ recipients (default)",
    )
    parser.add_argument(
        "--no-require-pq",
        action="store_false",
        dest="require_pq",
        default=argparse.SUPPRESS,
        help="allow classical-only rules",
    )
    return parser


def _parser() -> argparse.ArgumentParser:
    common = _globals()
    parser = _Parser(
        prog="agesecrets",
        parents=[common],
        allow_abbrev=False,
        description="Unlock once. Manage post-quantum agenix secrets with age and Git.",
        epilog=(
            "Examples: agesecrets status --json · agesecrets set app/token --stdin · "
            "agesecrets edit a b"
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subs = parser.add_subparsers(dest="command", required=True)

    def sub(name: str, description: str, examples: str, *aliases: str) -> argparse.ArgumentParser:
        return subs.add_parser(
            name,
            aliases=list(aliases),
            parents=[common],
            allow_abbrev=False,
            help=description,
            description=description,
            epilog=f"Examples: {examples}",
        )

    init = sub(
        "init",
        "Generate or import a PQ identity and create its passphrase backup.",
        "agesecrets init --name laptop · agesecrets init ./existing.key --no-op",
    )
    init.add_argument("existing", nargs="?", type=Path, metavar="EXISTING_KEY")
    init.add_argument(
        "--name",
        default=argparse.SUPPRESS,
        help="personal key stem (default: configured, discovered, or personal)",
    )
    init.add_argument("--yes", action="store_true", help="allow replacing the recipient or backup")

    edit = sub(
        "edit",
        "Edit one or more secrets after a single unlock.",
        "agesecrets edit pypi/pypirc app/token",
    )
    edit.add_argument("names", nargs="+", metavar="NAME")
    edit.add_argument("--no-diff", action="store_true", help="do not show the decrypted changes")

    writer = sub(
        "set",
        "Encrypt secrets without unlocking an identity.",
        "agesecrets set app/token --stdin · agesecrets set --entry a=./a --entry b=./b "
        "· agesecrets set --batch-json -",
    )
    writer.add_argument("target", nargs="?", metavar="NAME")
    sources = writer.add_mutually_exclusive_group(required=True)
    sources.add_argument(
        "--from-file", type=Path, metavar="PATH", help="read input bytes from a file"
    )
    sources.add_argument("--stdin", action="store_true", help="read raw bytes from stdin")
    sources.add_argument(
        "--entry", action="append", metavar="NAME=PATH", help="read multiple named files"
    )
    sources.add_argument(
        "--batch-json", choices=["-"], help="read a name/text JSON array from stdin"
    )

    rekey = sub(
        "rekey",
        "Re-encrypt existing secrets to their current rules after one unlock.",
        "agesecrets rekey --all · agesecrets rekey --stale-only · agesecrets rekey app/token",
    )
    rekey.add_argument("names", nargs="*", metavar="NAME")
    mode = rekey.add_mutually_exclusive_group()
    mode.add_argument("--all", action="store_true", help="rekey all selected files (the default)")
    mode.add_argument(
        "--stale-only", action="store_true", help="rekey only files with detected drift"
    )

    for item in (init, edit, writer, rekey):
        item.add_argument(
            "--dry-run", action="store_true", help="plan changes without mutating files"
        )

    decrypt = sub(
        "decrypt",
        "Decrypt one secret to an explicit destination.",
        "agesecrets decrypt app/token -o ./token · agesecrets decrypt app/token --stdout",
    )
    decrypt.add_argument("target", metavar="NAME")
    destination = decrypt.add_mutually_exclusive_group(required=True)
    destination.add_argument("--stdout", action="store_true", help="explicitly print plaintext")
    destination.add_argument(
        "-o", "--output", type=Path, metavar="FILE", help="write a new owner-only file"
    )

    status = sub(
        "status",
        "Inspect ciphertext shape and optional lockfile without unlocking.",
        "agesecrets status --json",
        "list",
    )
    check = sub(
        "check",
        "Inspect and authenticate every existing rule file after one unlock.",
        "agesecrets check --strict --identity ./test.key",
        "verify",
    )
    for item in (status, check):
        item.add_argument(
            "--strict", action="store_true", help="also fail on orphan or unverified files"
        )
    sub(
        "doctor",
        "Check tools, Git settings, rules, recipients and backup headers.",
        "agesecrets doctor --json",
    )
    sub(
        "diff",
        "Show decrypted Git diffs with no persistent textconv cache.",
        "agesecrets diff --cached -- secrets/app.age",
    )
    sub(
        "git",
        "Run Git; enable decrypted text conversion only for diff, log, show, blame, and grep.",
        "agesecrets git log -p -- secrets/app.age",
    )
    sub(
        "exec",
        "Run a command with an unlocked identity for its lifetime.",
        "agesecrets exec -- sh -c 'agesecrets diff && agesecrets check'",
    )
    sub(
        "shell", "Open a shell holding an unlocked identity until exit.", "agesecrets shell --no-op"
    )
    return parser


def split_argv(argv: list[str]) -> tuple[list[str], list[str], str]:
    """Separate passthrough tails without mistaking global option values for commands."""
    index = 0
    command = "agesecrets"
    while index < len(argv):
        arg = argv[index]
        flag, sep, _ = arg.partition("=")
        if flag in _VALUES:
            index += 1 if sep else 2
        elif flag in _FLAGS:
            index += 1
        elif command == "agesecrets":
            command = _ALIASES.get(arg, arg)
            if arg in _PASSTHROUGH:
                index += 1
            else:
                if command not in _STRUCTURED | {"decrypt", "shell"}:
                    command = "agesecrets"
                return argv, [], command
        else:
            break
    return argv[:index], argv[index:], command


def parse_args(prefix: list[str], child: list[str]) -> argparse.Namespace:
    """Parse agesecrets's own arguments and preserve the chosen child's argv."""
    args = _parser().parse_args(prefix)
    args.command = _ALIASES.get(args.command, args.command)
    args.json = getattr(args, "json", False)
    if args.command in {"decrypt", "diff", "git", "exec", "shell"} and args.json:
        raise AgesecretsError(
            "json_stream",
            "This command writes an unstructured stream and does not support --json.",
            ExitCode.USAGE,
        )
    if args.command == "exec":
        if child[:1] != ["--"] or not child[1:]:
            raise AgesecretsError(
                "arguments", "Use agesecrets exec -- CMD [ARGS...].", ExitCode.USAGE
            )
        child = child[1:]
    args.child = child
    return args
