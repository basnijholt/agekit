---
icon: lucide/cpu
---

# agesecrets design

## Why direct rule evaluation and age?

Nix is the authority for evaluating agenix rules. agesecrets projects Nix rules with one `nix-instantiate --eval --strict --json` call (or one `nix eval --json` call if the classic binary is absent). Both run in read-only, restricted-eval mode: the rules directory is added to the search path, as is the target’s directory for discovered in-repo symlinks. `NIX_PATH` is cleared, and external URI fetching and import-from-derivation are disabled. Relative imports and reads in those directories still work, including symlinks that stay within them. The evaluators use a dummy store, an unusable user config and cache location, and no flake or fetch-tree features; rules cannot use user registries, store-backed fetches, or native code to bypass those restrictions. Unrelated symlinks such as `result` do not affect evaluation. For TOML rules, agesecrets uses Python's standard-library `tomllib` instead; Nix is not required. Both formats produce the same validated rules. age is the authority for cryptography, passphrase prompts, and authentication, and receives each rule's recipients and `armor` setting.

Wrapping `agenix` would inherit its limitations: [ryantm/agenix#366](https://github.com/ryantm/agenix/pull/366) closed unmerged on 2026-04-03; `agenix -c` is SSH-only, and `ragenix` does not provide PQ support. An agenix rekey evaluates a listing and evaluates recipient and armor attributes per file (2N+1 Nix evaluations). A single projection also exposes blank recipients before encrypting instead of letting an empty input fail late.

<!-- SECTION:checks:START -->
## What the checks prove

| Layer | Evidence | Limit |
|---|---|---|
| `shape_ok` | Binary or armored header, type and count of real stanzas, short SSH recipient tags, rule armor | Shape checks do not match native age recipient identities. Same-count key rotation can be invisible. GREASE stanzas do not contribute to the shape. |
| `ok` | Shape plus matching `agesecrets.lock.json` record | The record is a trusted, committed account of which public inputs produced that ciphertext. It is not a cryptographic proof of the full recipient set. |
| `check` | Shape/drift checks plus authenticated decryption to `/dev/null` | Proves decryptability and integrity for the current identity, not for all recipients. |

`stale` indicates a shape, PQ policy, or recorded recipient mismatch. A matching classic header reports `non_pq_stanza` when PQ is required. `unverified` means the lockfile is active but the entry is missing or the ciphertext digest diverges. `missing` means a rule has no file. `orphan` means an `.age` file under the rules directory has no rule; direct `keys/*.age` backups and the configured backup are excluded. `status --strict` fails for findings or drift. `check` fails for rule issues, missing or stale files, and unsuccessful decryption; `--strict` adds orphan and unverified failures.

Only public metadata enters the lockfile: version 1, a `files` map keyed by repository-relative ciphertext path, SHA-256 of the **ciphertext bytes**, armor flag, and sorted SHA-256 prefixes (16 hex digits) of normalized public recipients. Nested rules share the repository's lockfile without colliding on local filenames. Rules outside the repository require lockfile opt-in to be disabled. Not even a hash of plaintext is safe to publish. Removing the opt-in file and setting disables the lockfile; inspection never creates it.

`doctor` checks that existing managed ciphertexts have PQ recipient stanzas when PQ is required, and validates the repository-root lockfile. It warns (`no_lockfile`) if the lockfile is absent, except when the selected rules are external to the repository. `edit` rejects classical ciphertext before unlocking when PQ is required. To migrate classical ciphertexts, update the rules to PQ and use `rekey --identity OLD_KEY`; the old key must authenticate every selected ciphertext before anything is written. `rekey --stale-only` warns if no lockfile existed at startup, even when `--write-lock` will create one. When tracking is active or `--write-lock` is requested, it names skipped files with no trusted lockfile entry (including when the ciphertext digest has changed). Run `agesecrets rekey` without `--stale-only` to rekey those files, including for same-count rotations that header checks cannot see. Rekey reports recipient deltas only when the tracked digest matches the current ciphertext; otherwise it reports before/after stanza counts marked `untracked`. The JSON `data.changes` array includes `file`, `before`, `after`, `added`, and `removed`; unavailable counts are `null`. Dry runs report the same plan without unlocking or writing.
<!-- SECTION:checks:END -->

<!-- SECTION:configuration:START -->
## Configuration

`--repo` or `AGESECRETS_REPO` sets the discovery directory (default: cwd). The nearest Git root, or the discovery directory if none, contains `.agesecrets.toml` and `agesecrets.lock.json`. A rule's targets are relative to the rules file directory.

Rules precedence: `--rules` > `AGENIX_RULES` > `AGESECRETS_RULES` > user `rules` > repository `.agesecrets.toml` `rules` > local `agenix-rules.nix` > local `secrets.nix` > ancestor `agenix-rules.nix` through the Git root > root `secrets.nix` > local `secrets.toml` > root `secrets.toml`. `RULES` is ignored. Discovery does not look for TOML rules in intermediate ancestors or search above the Git root. An environment or CLI rules/identity path is relative to the discovery directory when not absolute. Relative rules paths in either TOML config are repository-relative. Discovery accepts a symlinked rules file only if its target stays inside the repository. Managed paths remain relative to the selected rules filename’s directory, and Nix can import files beside the target. Outside-repository rules must be selected explicitly via `--rules`, `AGESECRETS_RULES` (or `AGENIX_RULES`), or user config. Repository `.agesecrets.toml` rules paths cannot use symlinks or traverse parent directories.

Other settings take CLI > `AGESECRETS_<SETTING>` > user config > repository `.agesecrets.toml` > defaults. User config is `$XDG_CONFIG_HOME/agesecrets/config.toml` if `XDG_CONFIG_HOME` is absolute, otherwise `~/.config/agesecrets/config.toml`. The file must be regular and owned by the effective user or root, with no group/world write bits; its directories have the same ownership and write restrictions, except for sticky directories such as `/tmp`. The config file and its ancestors may be symlinks if each link is owned by the effective user or root and the resolved regular file and every directory along the way meet the same checks. A user-config `identity` expands `~`; otherwise relative identities are anchored at the user config’s directory, not the repository. The `identity`, `op_over_ssh`, `skip_empty_recipients`, and `require_pq` settings are rejected in repository config. `op_document` (default `age-pq-key`) cannot start with `-`; `op_timeout` defaults to 30 seconds. TOML `name` or `AGESECRETS_NAME` selects a personal stem; `init --name` overrides it. Recipient and locked-key paths are repository-relative, without symlinks. `lockfile = true` enables manifest updates. Skipping blanks requires opt-in and at least one valid recipient left; it never bypasses malformed, duplicate, or mixed PQ/classic recipients.

SSH sessions (`SSH_CONNECTION` or `SSH_TTY`) skip 1Password unless `op_over_ssh` is enabled via `--op-over-ssh`, `AGESECRETS_OP_OVER_SSH=1`, or user config. `no_op` and `no_input` still disable 1Password. `doctor` reports the SSH skip as a non-fatal warning when 1Password is installed and `no_op` is not set.

`require_pq` defaults to true. `age1pq` and `age1tagpq` are both PQ and can share a rule. `--no-require-pq`, `AGESECRETS_REQUIRE_PQ=false`, or `require_pq = false` in user config allows classic-only recipients (including `age1tag`); `--require-pq` forces the default policy back on. Mixed PQ/classical rules remain invalid.

### TOML rules

A `.toml` rules file has a required `[files]` table and an optional `[groups]` table; no other top-level keys are allowed. The extension is matched case-insensitively on the selected filename, not on the target of a rules-file symlink. An empty `[files]` table is valid. Each file uses a canonical `.age` path and has a required `recipients` array and optional boolean `armor` (default `false`). Groups are named recipient arrays that expand in list order. Use the same item syntax in either array:

```toml
[groups]
personal = [{ file = "recipients/personal.txt" }]
server = [{ key = "age1pq1..." }] # Replace with the server's public recipient.
operators = ["personal", "server"]

[files."secrets/app/config.age"]
recipients = ["operators"]
armor = true
```

A string references a group, `{ file = "..." }` reads a regular UTF-8 file containing one public recipient, and `{ key = "..." }` supplies a public recipient inline. As in Nix rules, surrounding whitespace (including a trailing newline) is allowed, but an embedded newline is not. Group references must exist and cannot form cycles, even in unused groups. Expansion preserves repeated recipients so they produce the same findings as Nix rules; a recipient file is read once per evaluation.

Ciphertext and recipient-file paths are relative to the directory of the selected rules filename, not the target directory if the rules file is a symlink. This applies to discovered TOML rules and to symlinks explicitly selected using the CLI, environment, or user config. Ciphertext and recipient-file paths still disallow parent traversal and symlinks.

Unused groups are validated without being expanded. For a file rule, agesecrets visits a shared group at most twice: a third visit cannot add a recipient or change a finding. This keeps validation proportional to the group definitions without imposing a size limit on valid recipient lists.
<!-- SECTION:configuration:END -->

<!-- SECTION:trust:START -->
## Lifecycle and trust

Unlock is lazy. `set`, `status`, `doctor`, and dry runs never unlock. 1Password calls run in detached process groups killed together on timeout or interruption. Retrieval passes the document after `--` and receives the identity via a pipe; a successful but mismatched response is a hard error. `--no-input` suppresses that attempt entirely. SSH sessions also skip 1Password unless `op_over_ssh` is enabled. Passphrase operations require a controlling terminal and restore its settings on interruption. Caller-owned plaintext identities, including imports to `init`, must be owner-only regular files and are never removed by session cleanup.

Session keys, init work files, and edit buffers go under a `0700` PID-tagged directory. `$XDG_RUNTIME_DIR` is preferred, with the platform temporary directory as fallback. Context exit, SIGINT unwinding, SIGTERM and SIGHUP trigger cleanup. Later sessions reap directories owned by the user whose recorded PID is dead, including edit and init residue. SIGKILL, system crashes, storage, swap, or backups are not secure-erasure scenarios. This is not protection from a compromised user account or machine.

Writes validate rule names and reject path traversal, absolute rule targets, and symlinks. Public output files respect the process umask. Replacements sync staged files and, where supported, their parent directories. Files are replaced atomically **per destination**, not as one filesystem transaction. Rekey decrypts all selected files before encryption and replacement, preventing a failed decryption from leaving a partially rekeyed set. I/O failures or concurrent repository modifications during replacement are outside that guarantee. Restricted Nix evaluation is not a sandbox for untrusted checkouts: repository state, rules, Git settings/aliases, the editor, plugins, and spawned commands still need to be trusted. `decrypt -o` stages an owner-only temporary file beside the requested output and syncs it before hard-linking it into place. This publishes only complete files, never replaces an existing entry, and cannot target a managed path. Normal exit and catchable interruptions remove the temporary file; a crash or uncatchable signal may leave an owner-only `.agesecrets-*` file in that destination directory, outside the session reaper.

The editor uses the controlling terminal for input and output, even when agesecrets reports JSON to a file. `vi`, `vim`, and `nvim` skip user startup files and disable persistent undo, backup, swap, and modelines. Other editors get an `editor_unhardened` warning on stderr before launch and in the JSON report when requested. They are trusted to avoid persisting plaintext. Editing authenticates all existing targets before opening the first buffer.

Only `agesecrets diff` and Git's `diff`, `log`, `show`, `blame`, and `grep` commands receive the textconv key and driver. The decrypted `diff`, `log`, `show`, and `blame` wrappers reject Git’s `--output` (and its abbreviations) anywhere in the argument list, even after `--`. Other Git commands run without an unlock or a configured `age` converter; verbose commits retain ordinary text diffs without decrypted content in the commit message. The helper starts Python in isolated mode without site initialization and imports agesecrets from the installed package root. The textconv cache is disabled for all Git passthrough. Git's own arbitrary commands can have side effects; agesecrets does not sandbox them.

Git (including its pager), editors, `exec`, and `shell` share a subprocess supervisor. A background job that needs the terminal can be resumed with `fg`. With a controlling terminal and piped streams, the child stays in the shell’s job group so both the producer and the consumer can use the terminal. Agesecrets forwards TERM/HUP (and SIGINT for Git or when there is no controlling terminal) to the group when it owns it, or only to the direct child when the shell owns the pipeline. It allows a brief shutdown before forcing exit and removing the session key. In a pipeline, the command is responsible for cleaning up its own descendants. Independent process groups, including those that interactive shells create for job control, are also outside the shutdown guarantee.

For cross-run unlock, `exec` and `shell` pass the verified key path and `AGESECRETS_SESSION=1` to descendants, while the parent owns its lifetime. An authenticated 1Password session is the other supported approach. A timed persistent tmpfs cache would reduce prompts across unrelated processes at the cost of longer-lived key exposure and harder invalidation. It is deferred pending a human decision.
<!-- SECTION:trust:END -->

## Class model

```mermaid
classDiagram
    class RepoConfig {
        +Path start
        +Path root
        +Path rules
        +Path identity
        +bool no_input
    }
    class Rule {
        +str name
        +Path path
        +Recipient[] recipients
        +bool armor
        +validate_write()
    }
    class AgeHeader {
        +bool armor
        +str[] stanza_types
        +tuple[] ssh_tags
    }
    class KeySession {
        +identity Path
        +__enter__()
        +__exit__()
    }
    class CheckFinding {
        +str code
        +str message
        +str file
    }
    class Manifest {
        +bool active
        +LockEntry[] entries
    }
    class ExitCode {
        <<enumeration>>
        SUCCESS
        RUNTIME
        USAGE
        CHECK
        AUTH
        DEPENDENCY
        INTERRUPTED
    }
    class AgesecretsError {
        +str code
        +str message
        +str hint
    }
    KeySession --> RepoConfig : settings
    KeySession --> Rule : fallback verification
    Rule ..> AgeHeader : shape comparison
    Rule ..> Manifest : drift comparison
    Rule ..> CheckFinding : issue reporting
    AgesecretsError --> ExitCode
```

## Sequences

### Unlock

```mermaid
sequenceDiagram
    participant C as Command
    participant S as KeySession
    participant O as 1Password
    participant A as age / age-keygen
    C->>S: Enter and request identity
    alt Explicit plaintext identity
        S->>S: Check file ownership and permissions
    else Explicit encrypted identity
        S->>A: Verify TTY, then unlock once
    else op allowed and available
        S->>O: document get (detached, bounded)
        opt op unavailable or fails
            S->>A: Verify TTY, then unlock backup
        end
    else Passphrase fallback
        S->>A: Verify TTY, then unlock backup
    end
    S->>A: Derive public recipient
    S->>S: Compare to configured recipient or rules
    S-->>C: Return verified path, or fail closed
    C->>S: Exit; discard owned key
```

### Edit

```mermaid
sequenceDiagram
    participant C as edit
    participant R as Rules
    participant S as KeySession
    participant A as age
    participant E as Editor
    participant F as Ciphertexts
    C->>R: Evaluate once; validate targets
    C->>S: Request identity once
    C->>A: Authenticate and decrypt all existing targets
    loop Each target
        C->>E: Edit temporary owner-only file
        E-->>C: Return status and edited content
    end
    C->>A: Encrypt changed, accepted edits
    C->>F: Stage ciphertexts, replace per file
    opt TTY and diff enabled
        C->>C: Decrypted diff with same identity
    end
    C->>S: Cleanup
```

### Rekey

```mermaid
sequenceDiagram
    participant C as rekey
    participant R as Rules
    participant S as KeySession
    participant A as age
    participant F as Ciphertexts
    C->>R: Evaluate once; preflight
    C->>S: Request identity once
    loop All selected existing files
        C->>A: Decrypt into memory
    end
    alt Any decryption failed
        C->>S: Cleanup without writing
    else All decryptions succeeded
        C->>A: Encrypt with current rule recipients and armor
        C->>F: Stage all outputs and replace per file
        C->>S: Cleanup
    end
```

### Diff

```mermaid
sequenceDiagram
    participant C as diff / git
    participant S as KeySession
    participant G as Git
    participant T as _textconv
    participant A as age
    C->>S: Request identity once
    C->>G: Ephemeral driver and cachetextconv=false
    loop Each ciphertext revision
        G->>T: Convert file with AGESECRETS_TEXTCONV_KEY
        T->>A: Decrypt without a controlling TTY
        T-->>G: Plaintext or fixed fallback (no diagnostics)
    end
    G-->>C: Exit status; no plaintext notes
    C->>S: Cleanup
```
