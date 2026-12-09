---
icon: lucide/cpu
---

# agesecrets design

## Why direct rule evaluation and age?

Nix is the authority for evaluating agenix rules. agesecrets projects Nix rules with one `nix-instantiate --eval --strict --json` call (or one `nix eval --json` call if the classic binary is absent). For TOML rules, it uses Python's standard-library `tomllib` instead; Nix is not required. Both formats produce the same validated rules. age is the authority for cryptography, passphrase prompts, and authentication, and receives each rule's recipients and `armor` setting.

Wrapping `agenix` would inherit its limitations: [ryantm/agenix#366](https://github.com/ryantm/agenix/pull/366) closed unmerged on 2026-04-03; `agenix -c` is SSH-only, and `ragenix` does not provide PQ support. An agenix rekey evaluates a listing and evaluates recipient and armor attributes per file (2N+1 Nix evaluations). A single projection also exposes blank recipients before encrypting instead of letting an empty input fail late.

<!-- SECTION:checks:START -->
## What the checks prove

| Layer | Evidence | Limit |
|---|---|---|
| `shape_ok` | Binary or armored header, type and count of real stanzas, short SSH recipient tags, rule armor | PQ and X25519 stanzas are anonymous. Same-count key rotation can be invisible. GREASE stanzas do not contribute to the shape. |
| `ok` | Shape plus matching `agesecrets.lock.json` record | The record is a trusted, committed account of which public inputs produced that ciphertext. It is not a cryptographic proof of the full recipient set. |
| `check` | Shape/drift checks plus authenticated decryption to `/dev/null` | Proves decryptability and integrity for the current identity, not for all recipients. |

`stale` indicates a shape or recorded recipient mismatch. `unverified` means the lockfile is active but the entry is missing or the ciphertext digest diverges. `missing` means a rule has no file. `orphan` means an `.age` file under the rules directory has no rule; direct `keys/*.age` backups and the configured backup are excluded. `status --strict` fails for findings or drift. `check` fails for rule issues, missing or stale files, and unsuccessful decryption; `--strict` adds orphan and unverified failures.

Only public metadata enters the lockfile: version 1, a `files` map keyed by repository-relative ciphertext path, SHA-256 of the **ciphertext bytes**, armor flag, and sorted SHA-256 prefixes (16 hex digits) of normalized public recipients. Nested rules share the repository's lockfile without colliding on local filenames. Rules outside the repository require lockfile opt-in to be disabled. Not even a hash of plaintext is safe to publish. Removing the opt-in file and setting disables the lockfile; inspection never creates it.
<!-- SECTION:checks:END -->

<!-- SECTION:configuration:START -->
## Configuration

`--repo` or `AGESECRETS_REPO` sets the discovery directory (default: cwd). The nearest Git root, or the discovery directory if none, contains `.agesecrets.toml` and `agesecrets.lock.json`. A rule's targets are relative to the rules file directory.

Rules precedence: `--rules` > `AGENIX_RULES` > `RULES` > `AGESECRETS_RULES` > `.agesecrets.toml` `rules` > local `agenix-rules.nix` > local `secrets.nix` > ancestor `agenix-rules.nix` through the Git root > root `secrets.nix` > local `secrets.toml` > root `secrets.toml`. Discovery does not look for TOML rules in intermediate ancestors or search above the Git root. Explicit rules paths can be absolute. An environment or CLI rules/identity path is relative to the discovery directory when not absolute; paths configured in `.agesecrets.toml` are relative to the root.

Other settings take CLI, then `AGESECRETS_<SETTING>`, then TOML, then defaults. The common settings are `identity`, `recipient`, `locked_key`, `op_document` (default `age-pq-key`), `op_timeout` (30 seconds), `op_over_ssh`, `no_op`, `no_input`, `write_lock`, and `skip_empty_recipients`. TOML `name` or `AGESECRETS_NAME` selects a personal stem; `init --name` overrides it. Recipient and locked-key paths are repository-relative, without symlinks. `lockfile = true` enables manifest updates. Skipping blanks requires opt-in and at least one valid recipient left; it never bypasses malformed, duplicate, or mixed PQ/classic recipients.

SSH sessions (`SSH_CONNECTION` or `SSH_TTY`) skip 1Password unless `op_over_ssh` is enabled via `--op-over-ssh`, `AGESECRETS_OP_OVER_SSH=1`, or `.agesecrets.toml`. `no_op` and `no_input` still disable 1Password. `doctor` reports the SSH skip as a non-fatal warning when 1Password is installed and `no_op` is not set.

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

Ciphertext and recipient-file paths are relative to the directory of the selected rules filename, not the target directory if the rules file is a symlink. This applies to both discovered and explicitly selected TOML rules. Ciphertext and recipient-file paths still disallow parent traversal and symlinks.

Unused groups are validated without being expanded. For a file rule, agesecrets visits a shared group at most twice: a third visit cannot add a recipient or change a finding. This keeps validation proportional to the group definitions without imposing a size limit on valid recipient lists.
<!-- SECTION:configuration:END -->

<!-- SECTION:trust:START -->
## Lifecycle and trust

Unlock is lazy. `set`, `status`, `doctor`, and dry runs never unlock. 1Password returns the identity via a pipe in a detached process group with a bounded timeout. A successful but mismatched 1Password response is a hard error. `--no-input` suppresses that attempt entirely. SSH sessions also skip 1Password unless `op_over_ssh` is enabled. Passphrase operations require a controlling terminal and restore its settings on interruption. Caller-owned plaintext identities must be owner-only and are never removed by session cleanup.

Each generated session key goes in a `0700` directory with a `0600` file created exclusively and without following a symlink. `$XDG_RUNTIME_DIR` is preferred, with the platform temporary directory as fallback. Context exit, SIGINT unwinding, SIGTERM and SIGHUP trigger cleanup. Later sessions reap directories owned by the user whose recorded PID is dead. SIGKILL, system crashes, storage, swap, or backups are not secure-erasure scenarios. This is not protection from a compromised user account or machine.

Writes validate rule names and reject path traversal, absolute rule targets, and symlinks. Files are replaced atomically **per destination**, not as one filesystem transaction. Rekey decrypts all selected files before encryption and replacement, preventing a failed decryption from leaving a partially rekeyed set. I/O failures or concurrent repository modifications during replacement are outside that guarantee. Nix rules, repository state, Git settings/aliases, the editor (including plugins), age plugins, and any spawned command must be trusted. Plaintext is exposed to the chosen editor, explicit output destinations, and requested decrypted diffs. `decrypt -o` publishes a new owner-only file without replacing any existing entry or targeting a managed path. Git's own arbitrary commands can have side effects; agesecrets does not sandbox them.

The editor uses the controlling terminal for input and output, even when agesecrets reports JSON to a file. Vim and Neovim skip user startup files and disable persistent undo, backup, swap, and modelines. Other editors are trusted to avoid persisting plaintext. Editing authenticates all existing targets before opening the first buffer.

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
