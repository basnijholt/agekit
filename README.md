<p align="center">
  <img src="assets/logo.svg" width="128" height="128" alt="agesecrets logo">
</p>

<h1 align="center">agesecrets</h1>

<p align="center">
  <b>Unlock once. Edit, rotate, or review a whole agenix repository.</b>
</p>

<p align="center">
  <a href="https://basnijholt.github.io/agesecrets/">Documentation</a> ·
  <a href="https://github.com/basnijholt/agesecrets/actions/workflows/ci.yml"><img src="https://github.com/basnijholt/agesecrets/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://pypi.org/project/agesecrets/"><img src="https://img.shields.io/pypi/v/agesecrets" alt="PyPI"></a>
</p>

<!-- SECTION:intro:START -->
agesecrets manages `secrets.nix` / `agenix-rules.nix` or `secrets.toml` and the `.age` files they describe. It supports age's hybrid **ML-KEM-768 + X25519** (`age1pq1…`) and **ML-KEM-768 + P-256 tag** (`age1tagpq1…`) recipients. It uses Python 3.11+ and the standard library, with `age` ≥ 1.3 and Git as external tools. Nix is only needed for Nix rules. The 1Password CLI is optional.
<!-- SECTION:intro:END -->

<!-- SECTION:quickstart:START -->
## 30-second start

- **PyPI:** `uv tool install agesecrets` (requires `age` ≥ 1.3 and Git).
- **Nix:** Try `nix run github:basnijholt/agesecrets -- --help`, or install with `nix profile install github:basnijholt/agesecrets`. The Nix package supplies `age` and a Git fallback.
- **Local checkout:** Run `scripts/agesecrets` (requires `uv`, `age` ≥ 1.3, and Git).

Run the commands below from a trusted Git checkout. If using `nix run`, replace `agesecrets` in each command with `nix run github:basnijholt/agesecrets --`.

```sh
agesecrets init --no-op           # Pick and confirm a passphrase.
```

For a new repo, start with a `secrets.nix` like this after `init`:

```nix
{
  "secrets/app/token.age".publicKeys = [ (builtins.readFile ./recipients/personal.txt) ];
  "secrets/app/config.age".publicKeys = [ (builtins.readFile ./recipients/personal.txt) ];
}
```

Or use `secrets.toml` to manage the same files without Nix:

```toml
[files."secrets/app/token.age"]
recipients = [{ file = "recipients/personal.txt" }]

[files."secrets/app/config.age"]
recipients = [{ file = "recipients/personal.txt" }]
```

Then check the setup and write your first secrets:

```sh
agesecrets doctor                 # Check tools, rules, recipients, and Git settings.
agesecrets edit app/token app/config
agesecrets check                  # Authenticate all existing rule files with one unlock.
```
<!-- SECTION:quickstart:END -->

<!-- SECTION:workflow:START -->
```mermaid
flowchart LR
    K[Personal PQ identity] --> P[Public recipient]
    K --> B[Passphrase-encrypted backup]
    K --> O[Optional 1Password document]
    B --> S[Temporary verified session]
    O --> S
    P --> R[Nix or TOML rules]
    R --> C[Ciphertexts]
    S --> C
```
<!-- SECTION:workflow:END -->

<!-- SECTION:commands:START -->
## Commands

| Command | Unlocks | Use it to |
|---|---:|---|
| `init [EXISTING_KEY]` | 0 | Generate or import a PQ key; create the backup with two passphrase prompts. Add `--no-op` to skip 1Password. |
| `set NAME --stdin` | 0 | Encrypt bytes using only public keys. Also supports files and batches. |
| `edit NAME [NAME ...]` | 1 | Edit files with `$VISUAL` / `$EDITOR`. `vi`, Vim, and Neovim start without user config or persistent history; other editors get a warning. `--no-diff` suppresses the final decrypted diff. |
| `rekey [NAME ...]` | 1 | Rotate existing ciphertexts to their current rules and report recipient changes per file. `--stale-only` limits writes to detected drift and warns about skipped unverified ciphertexts. |
| `decrypt NAME --stdout` or `decrypt NAME -o FILE` | 1 | Explicitly release plaintext. File output must be new, is owner-only, and cannot target a managed ciphertext. |
| `diff [GIT_ARGS...]` / `git [GIT_ARGS...]` | 0–1 | Decrypted textconv only for `diff` or `git diff/log/show/blame/grep`. Decrypted diffs reject `--output`. Other Git commands, including `commit -v`, do not unlock. No textconv cache. |
| `status` / `list` | 0 | Inspect public shape and optional lockfile drift. |
| `check` / `verify` | 1 | Inspect and authenticate all existing rule files without printing plaintext. |
| `doctor` | 0 | Diagnose dependencies, Git config, rules, recipients, and ciphertext headers. Warns when no lockfile is present at the repository root. |
| `exec -- CMD [ARGS...]` / `shell` | 1 | Reuse an unlocked identity in a command tree or an interactive shell. |

Use `agesecrets COMMAND --help` for examples and flags. `init`, `edit`, `set`, and `rekey` support `--dry-run`. Targets accept exact rule paths, the `secrets/NAME.age` shortcut, or a unique suffix. Rule paths are relative to the rules file.
<!-- SECTION:commands:END -->

<!-- SECTION:automation:START -->
### Automation

```sh
agesecrets --no-input set app/token --from-file /path/to/input --json
agesecrets --no-input set --entry app/token=/path/to/input --entry app/config=/path/to/config
agesecrets --no-input set --batch-json - --json < batch.json
agesecrets check --no-input --identity /path/to/test.key --json
```

`--batch-json -` accepts `[ {"name": "app/token", "text": "..."} ]` on stdin. Use `--stdin` or `--from-file` for raw bytes. Never put plaintext directly in command arguments. `--no-input` disables 1Password and passphrase prompts; a verified plaintext identity is required for reads. `set` never needs one. Batch validation and encryption finish before any ciphertext is replaced.

Structured commands emit one versioned JSON envelope on stdout. Exit codes: **0** success, **1** runtime, **2** usage/config, **3** check failure, **4** authentication, **5** missing dependency, **130** interrupted. `exec` and `shell` return the child status or **125** if setup fails. Streaming commands (`decrypt`, `diff`, `git`, `exec`, `shell`) do not support JSON.
<!-- SECTION:automation:END -->

<!-- SECTION:discovery:START -->
### Discovery and drift

A unique `keys/<name>-pq.key.age` (or `keys/<name>.key.age`) and `recipients/<name>.txt` pair requires no config. Otherwise, configure `recipient` and `locked_key` in `.agesecrets.toml`. Explicit identity wins over 1Password, which wins over the passphrase backup. `--repo` starts discovery from a directory other than cwd. See [configuration and trust boundaries](docs/design.md#configuration).

Settings resolve as CLI > environment > user config > repository config > defaults. Use `~/.config/agesecrets/config.toml` (or `$XDG_CONFIG_HOME/agesecrets/config.toml` for an absolute `XDG_CONFIG_HOME`) for `identity`, `op_over_ssh`, `skip_empty_recipients`, and `require_pq`; repository config cannot set them or point `rules` outside the checkout or through symlinks. The generic `RULES` environment variable is ignored.

SSH sessions (`SSH_CONNECTION` or `SSH_TTY`) skip 1Password by default. Allow it with `--op-over-ssh`, `AGESECRETS_OP_OVER_SSH=1`, or `op_over_ssh = true` in user config. `--no-op` still wins.

Rules require PQ recipients by default. For intentionally classical-only rules, use `--no-require-pq`, `AGESECRETS_REQUIRE_PQ=false`, or `require_pq = false` in user config. Mixing PQ and classical recipients in a rule is always rejected.

- **`shape_ok`** means stanza count, type, and armor match. Shape alone can miss a same-count recipient rotation.
- **`ok`** adds a matching ciphertext digest and recipient fingerprints recorded at write time. Opt in with `--write-lock` or `lockfile = true`; an existing `agesecrets.lock.json` stays active. No plaintext hashes are recorded.
- **`check`** also authenticates every existing rule file with the session key. It cannot prove that every other listed recipient can decrypt.
<!-- SECTION:discovery:END -->

<!-- SECTION:security:START -->
### Security boundaries

Commit public recipients, rules, ciphertexts, and the optional lockfile. **Never commit plaintext keys or secrets.** Temporary keys and editor files live in a private session directory, preferably in `$XDG_RUNTIME_DIR`. Normal exit and catchable interruptions clean it up; later sessions reap dead sessions. This is not secure erasure. Nix evaluation is restricted, but still trust the checkout, Git config, editor, tools, and any child process you start. Decrypted output can be recorded by a terminal, pager, or caller; use it intentionally.

For multiple commands use `agesecrets exec -- …` or `agesecrets shell`. An authenticated 1Password CLI can also avoid passphrase prompts across invocations. There is no persistent unlocked-key cache.
<!-- SECTION:security:END -->
