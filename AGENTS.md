# Working on or with agesecrets

agesecrets is a zero-runtime-dependency Python 3.11+ tool for PQ-first repositories with agenix or TOML rules. Let Nix evaluate agenix rules, `tomllib` parse TOML rules, and age handle cryptography. Unlock once per command; only commands that need an identity may unlock. Keep changes local unless the maintainer separately authorizes publication.

**Non-goals:** implementing age cryptography, persistent unlock caching, multi-file filesystem transactions, sandboxing arbitrary Nix/Git/editor/child code, proving every anonymous recipient can decrypt, and secure erasure.

## Hard safety rules

- Use `set --stdin`, `--from-file`, `--entry`, or `--batch-json -` for unattended writes. Do not place plaintext in argv, JSON results, warnings, logs, patches, or fixtures derived from real secrets.
- Use `--no-input` in agents. For a read, provide an authorized owner-only `--identity`; do not discover or read anyone's real keys, key backups, or 1Password contents as part of testing.
- Only `decrypt --stdout`, `decrypt -o FILE`, explicit decrypted Git commands, interactive `edit`, and a trusted child process are intended plaintext sinks. Do not send their output to chat, a log collector, or an artifact.
- Never enable `diff.age.cachetextconv`, persist a textconv configuration, or create Git notes containing plaintext. Do not add plaintext hashes to manifests.
- Nix evaluation is read-only and restricted to the rules directory for local paths, with outside URI fetching and IFD disabled. Still treat rules, Git configuration, tools in `PATH`, editors, and commands run via `exec`/`shell` as trusted. Do not run agesecrets against an untrusted checkout.
- Keep `identity`, `op_over_ssh`, `skip_empty_recipients`, and `require_pq` in CLI flags, environment, or user config (`~/.config/agesecrets/config.toml` or an absolute `$XDG_CONFIG_HOME`). They are rejected in `.agesecrets.toml`, where `rules` also rejects absolute paths, traversal, and symlinks. Use `--rules`, `AGENIX_RULES`, or `AGESECRETS_RULES` to override discovery, not `RULES`.
- Require PQ recipients by default. `age1pq` and `age1tagpq` can coexist in the same rule; use `--no-require-pq` only for deliberately classical-only rules. `doctor` warns about a missing lockfile; use tracked recipient changes from `rekey` to verify same-count rotations.
- Verify with disposable repos and keys on Linux and macOS. Never edit secret infrastructure or push from implementation or tests.

## Invariants enforced by tests

| Invariant | Pytest function |
|---|---|
| Init prompts exactly twice; import preserves the original and makes a matching PQ recipient and armored backup. | [`test_init_two_prompts_and_import_preserves_identity`](tests/test_writes.py#L17) |
| Optional 1Password creation uses the configured document, hides tool output, and retains the imported key. | [`test_init_op_create_uses_configured_document_and_keeps_key`](tests/test_writes.py#L37) |
| All `set` input modes use zero unlocks; plaintext never enters output or the ciphertext-only manifest. | [`test_set_all_input_modes_never_unlock_or_echo_plaintext`](tests/test_writes.py#L55) |
| A bad late target aborts the whole batch; explicitly skipped blanks cannot leave an empty recipient set. | [`test_batch_preflight_and_empty_recipient_opt_in`](tests/test_writes.py#L91) |
| Overlapping file and directory targets are rejected without partial writes, including conflicts with the lockfile. | [`test_batch_preflight_rejects_overlapping_targets`](tests/test_writes.py#L118), [`test_batch_rejects_lockfile_overlap_before_replacing_targets`](tests/test_writes.py#L131) |
| Malformed, newline-containing, duplicate, and mixed PQ/classic keys block affected writes. | [`test_invalid_recipients_block_writes_even_with_skip`](tests/test_writes.py#L147) |
| Multi-file edit unlocks once; 1Password is called once with no prompts; editor plaintext is private. | [`test_multi_edit_one_prompt_and_op_edit_zero_prompts`](tests/test_writes.py#L168) |
| Unchanged, aborted, and removed editor files do not modify ciphertext. | [`test_edits_skip_unchanged_aborted_and_removed_files`](tests/test_writes.py#L201) |
| Interactive edit reuses the same unlock for its final diff and does not create plaintext notes. | [`test_interactive_edit_shows_diff_with_same_unlock`](tests/test_sessions.py#L98) |
| Six-file rekey prompts once, skips missing targets, and rotates access to exactly the new fixture hosts. | [`test_rekey_six_files_one_prompt_and_recipient_rotation`](tests/test_writes.py#L226) |
| Rekey authenticates every selected file before changing any ciphertext or manifest. | [`test_rekey_decrypts_every_target_before_any_write`](tests/test_writes.py#L249) |
| Dry run has no filesystem changes and does not unlock. | [`test_dry_run_never_modifies_files_or_unlocks`](tests/test_writes.py#L263) |
| Diff and log each unlock once, hide age stderr on foreign revisions, work from the launcher, and leave no Git notes even with a globally enabled cache. | [`test_diff_log_and_launcher_use_one_prompt_and_never_write_notes`](tests/test_sessions.py#L32) |
| Git passthrough cannot override the age driver cache setting and non-TTY/NO_COLOR diffs are unstyled, including after a global Git option. | [`test_git_rejects_cache_override_and_suppresses_color_when_piped`](tests/test_sessions.py#L57), [`test_git_diff_with_global_option_suppresses_configured_color`](tests/test_sessions.py#L78) |
| The Git helper only accepts the dedicated textconv key and never gets it from 1Password or an ambient identity. | [`test_textconv_never_uses_ambient_identity_or_op`](tests/test_sessions.py#L331) |
| An exec command tree shares one unlock; child statuses pass through and setup errors return 125. | [`test_exec_shares_one_unlock_with_nested_diff_and_check`](tests/test_sessions.py#L116) |
| A terminal-reading `exec` started in the background can accept input after `fg`. | [`test_background_exec_accepts_terminal_input_after_fg`](tests/test_lifecycle.py#L155) |
| TERM/HUP reaches the command group when agesecrets owns it. Descendants can shut down while the key still exists; unresponsive processes are killed before cleanup. | [`test_exec_cancellation_stops_descendants_before_session_cleanup`](tests/test_lifecycle.py#L59) |
| Without a controlling terminal, SIGINT to agesecrets's process group stops the exec child before removing the session key and returns 130. | [`test_exec_sigint_stops_child_before_session_cleanup_without_tty`](tests/test_lifecycle.py#L109) |
| Git shuts down before the session key is removed, including its pager on TERM and a non-TTY Git command on SIGINT. | [`test_git_pager_stops_before_session_cleanup`](tests/test_lifecycle.py#L188), [`test_git_sigint_stops_git_before_session_cleanup_without_tty`](tests/test_lifecycle.py#L226) |
| Wrong passphrase or mismatched 1Password key fails closed with no changes, fallback, or leaked temp key. | [`test_wrong_passphrase_and_op_fingerprint_fail_without_changes`](tests/test_sessions.py#L143) |
| Interrupting a passphrase prompt during init or unlock restores terminal echo and leaves no temporary keys. | [`test_passphrase_interruption_restores_terminal_echo`](tests/test_lifecycle.py#L30) |
| No-input and missing TTY fail promptly before starting age for a passphrase; no-input never launches 1Password. | [`test_no_input_and_no_tty_fail_before_spawning_age_or_op`](tests/test_sessions.py#L166) |
| SSH connections default to one passphrase prompt instead of 1Password; overrides follow CLI > environment > user config, and `--no-op` still wins. | [`test_exec_1password_defaults_to_local_only`, `test_exec_ssh_1password_override_precedence`](tests/test_sessions.py) |
| Init skips 1Password over SSH unless explicitly allowed. | [`test_init_ssh_1password_policy`](tests/test_sessions.py#L390) |
| A timed-out op child process group is killed before falling back to the passphrase. | [`test_op_timeout_kills_entire_group_and_falls_back`](tests/test_sessions.py#L191) |
| Decrypt requires an explicit destination and preserves the caller-owned owner-only identity. | [`test_decrypt_requires_an_explicit_destination_and_preserves_identity`](tests/test_sessions.py#L222) |
| Decrypt file output refuses to clobber anything or write plaintext to an unwritten rule target. | [`test_decrypt_file_output_is_no_clobber_and_not_a_managed_path`](tests/test_sessions.py#L248) |
| Key and directory permissions are private; live PID dirs survive, stale ones are reaped, and success, SIGINT, and SIGTERM clean up. | [`test_key_permissions_and_cleanup_on_success_sigint_and_sigterm`](tests/test_sessions.py#L270) |
| Public header shape agrees with real age-inspect, including classic and PQ armor and observable SSH tags. | [`test_public_header_agrees_with_real_age_inspect`](tests/test_checks.py#L21) |
| Header-only status detects shape drift and ignores GREASE; it cannot prove integrity. | [`test_status_shape_mismatches_orphans_and_grease`](tests/test_checks.py#L45) |
| The manifest is opt-in, detects same-count rotation, and distinguishes changed ciphertext from verified metadata. | [`test_lock_catches_same_count_rotation_and_ciphertext_drift`](tests/test_checks.py#L83) |
| The manifest uses repository-relative paths: nested and root rules cannot collide, and external rules cannot make entries. | [`test_lock_distinguishes_same_name_in_root_and_nested_rules`](tests/test_checks.py#L112), [`test_rules_outside_repo_work_without_lockfile_but_cannot_use_it`](tests/test_checks.py#L130) |
| Check authenticates every existing file without revealing content and distinguishes check from authentication errors. | [`test_check_json_authenticates_every_file_without_printing_plaintext`](tests/test_checks.py#L145) |
| Doctor catches empty and malformed recipient files, bad backups, attributes, caching, and incompatible or absent age. | [`test_doctor_json_catches_empty_recipients_git_config_and_bad_backup`](tests/test_checks.py#L170) |
| Doctor checks Git's effective diff driver per rule, including nested rules and attribute overrides. | [`test_doctor_checks_effective_diff_attributes_for_each_rule`](tests/test_checks.py#L203) |
| Doctor distinguishes missing 1Password from SSH suppression and reports both as non-fatal warnings. | [`test_doctor_ssh_1password_warning_is_nonfatal`](tests/test_checks.py#L298) |
| Human output respects TTY and NO_COLOR. | [`test_color_follows_tty_and_no_color`](tests/test_checks.py#L225) |
| Rules use documented discovery precedence and do not search above the Git root; the launcher uses caller cwd. | [`test_rules_discovery_precedence_and_launcher_outside_checkout`](tests/test_config.py#L16) |
| Nix evaluates once; fallback happens only if the classic binary is absent. | [`test_nix_evaluates_once_and_falls_back_only_if_missing`](tests/test_config.py#L53) |
| TOML and Nix produce identical rules, recipient findings, and opt-in blank-recipient handling. | [`test_toml_and_nix_rules_are_equivalent`](tests/test_toml_rules.py#L32) |
| Explicit TOML rules override Nix; TOML discovery is a local/root fallback only. | [`test_toml_discovery_respects_explicit_and_nix_precedence`](tests/test_toml_rules.py#L129) |
| A symlinked TOML rule uses the selected filename and its directory except when repository config rejects the symlink. Explicit Nix paths remain resolved. | [`test_symlinked_toml_rules_use_selected_path`, `test_explicit_nix_symlink_keeps_resolved_rule_paths`](tests/test_toml_rules.py), [`test_repo_config_requires_safe_rules_paths`](tests/test_config.py) |
| TOML supports writes, lockfile checks, rekey, decrypt, and Git diagnostics without Nix. Doctor requires Nix only for an existing Nix rules file. | [`test_nix_free_toml_workflow`](tests/test_toml_rules.py#L219), [`test_doctor_skips_nix_only_when_not_needed`](tests/test_toml_rules.py#L271) |
| TOML rejects malformed documents and invalid schemas, including unused cycles, but accepts an empty files table. | [`test_toml_rejects_invalid_schema_even_in_unused_groups`](tests/test_toml_rules.py#L313), [`test_toml_empty_files_table_is_valid`](tests/test_toml_rules.py#L329), [`test_toml_parse_errors_do_not_fall_back_to_nix`](tests/test_toml_rules.py#L355) |
| TOML parser limits return structured errors. Large lists match Nix, and shared groups preserve duplicate findings without flattening. | [`test_toml_parse_errors_do_not_fall_back_to_nix`](tests/test_toml_rules.py#L355), [`test_large_and_repeated_recipient_lists_match_nix`](tests/test_toml_rules.py#L97), [`test_shared_toml_subtrees_are_not_flattened`](tests/test_toml_rules.py#L336) |
| TOML recipient files are safe, regular, readable UTF-8 files even in unused groups, and read at most once per evaluation. Each item supplies at most one recipient. | [`test_toml_recipient_file_errors_in_unused_groups`](tests/test_toml_rules.py#L377), [`test_toml_recipient_file_cache_and_single_key_validation`](tests/test_toml_rules.py#L393) |
| Unsafe rule paths, parent traversal, and symlink components are rejected before writes. | [`test_unsafe_rule_paths_and_symlinks_fail_closed`](tests/test_config.py#L83) |
| Explicit CLI identity overrides ambient identity; configured recipients govern verification. | [`test_explicit_toml_personal_key_and_environment_identity`](tests/test_config.py#L100) |
| --repo resolves targets against the selected rules, not the caller’s files. | [`test_repo_override_targets_rules_not_the_callers_files`](tests/test_config.py#L120) |
| Init honors the configured name and later commands discover its backup. | [`test_init_uses_configured_name_for_later_unlock`](tests/test_writes.py#L289) |
| Vim and Neovim do not persist undo or backup files, even if user config enables them. | [`test_vim_family_edit_disables_user_config_persistence`](tests/test_writes.py#L308) |
| Edit authenticates every existing target before opening the first editor. | [`test_edit_decrypts_every_target_before_launching_editor`](tests/test_writes.py#L327) |
| The editor’s terminal output does not enter captured JSON or stderr. | [`test_editor_terminal_io_stays_out_of_captured_json`](tests/test_lifecycle.py#L279) |
| Both ends of a shell pipeline can read from the terminal. | [`test_exec_pipeline_leaves_terminal_with_shell_job`](tests/test_lifecycle.py#L307), [`test_exec_pipeline_producer_can_read_terminal_stdin`](tests/test_lifecycle.py#L355) |
| Cancellation sent to agesecrets in a pipeline signals the child, not other pipeline members. | [`test_exec_pipeline_cancellation_does_not_signal_consumer`](tests/test_lifecycle.py#L371) |
| Armor accepts bounded leading whitespace, consistent with age. | [`test_armored_header_accepts_bounded_leading_whitespace_like_age`](tests/test_checks.py#L235) |
| Strict inspection excludes the configured backup; doctor inspects the configured recipient. | [`test_inspection_uses_configured_personal_paths`](tests/test_checks.py#L251) |
| SSH RSA recipients below the supported size fail doctor and write preflight. | [`test_undersized_rsa_recipient_fails_doctor_and_write_preflight`](tests/test_checks.py#L272) |
| Both Nix evaluators allow local imports but refuse outside paths, symlink escapes, external fetches, and IFD. | [`test_nix_rules_are_restricted`](tests/test_config.py) |
| Textconv imports the installed helper, not a package in the checkout; only Git `diff`, `log`, `show`, `blame`, and `grep` get a key. | [`test_textconv_imports_installed_package_not_checkout`, `test_verbose_git_commit_does_not_unlock_or_display_plaintext`](tests/test_sessions.py) |
| Init keys and edit buffers share PID-tagged session cleanup. Other than `vi`, `vim`, and `nvim`, editors trigger a plaintext persistence warning. | [`test_edit_buffers_use_private_session_and_warn_for_custom_editor`](tests/test_writes.py), [`test_key_permissions_and_cleanup_on_success_sigint_and_sigterm`](tests/test_sessions.py) |

## Architecture

`arguments` and `cli` own argv and errors; `config` and `rules` own discovery and preflight. `operations` and `checks` compose the `age`, `session`, `gitdiff`, `header`, `manifest`, and `files` adapters. `output` owns structured reporting. See [detailed design](docs/design.md) for rationale and trust boundaries.

```mermaid
classDiagram
    class RepoConfig {
        +Path root
        +Path rules
        +Path identity
        +bool no_input
        +bool require_pq
    }
    class Rule {
        +Path path
        +Recipient[] recipients
        +bool armor
    }
    class KeySession {
        +identity Path
        +temp_dir(prefix)
    }
    class AgeHeader {
        +str[] stanza_types
        +tuple[] ssh_tags
        +bool armor
    }
    class CheckFinding {
        +str code
        +str message
        +str file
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
    KeySession --> RepoConfig
    KeySession --> Rule : verify identity
    Rule ..> AgeHeader : compare shape
    Rule ..> CheckFinding : report drift
    AgesecretsError --> ExitCode
```

### Unlock

```mermaid
sequenceDiagram
    participant C as Command
    participant S as KeySession
    participant O as op
    participant A as age
    C->>S: Request identity
    alt Explicit identity
        S->>S: Validate owner-only file or unlock once via TTY
    else op allowed
        S->>O: Get document with timeout
        opt No key returned
            S->>A: Verify TTY then unlock backup once
        end
    else Passphrase
        S->>A: Verify TTY then unlock backup once
    end
    S->>A: Derive and verify public recipient
    S-->>C: Use same verified path until exit
    C->>S: Discard only owned temporary key
```

### Edit

```mermaid
sequenceDiagram
    participant C as edit
    participant S as KeySession
    participant A as age
    participant E as Editor
    C->>C: Evaluate once; preflight targets
    C->>S: Verify identity once
    C->>A: Authenticate and decrypt all existing targets
    loop Each file
        C->>E: Edit private temporary file
    end
    C->>A: Encrypt changed files
    C->>C: Replace ciphertexts; optional same-session diff
    C->>S: Cleanup
```

### Rekey

```mermaid
sequenceDiagram
    participant C as rekey
    participant S as KeySession
    participant A as age
    C->>C: Evaluate once; preflight recipients
    C->>S: Verify identity once
    loop Every selected existing file
        C->>A: Decrypt to memory
    end
    alt All succeeded
        C->>A: Encrypt with rule recipients and armor
        C->>C: Stage all writes, then replace per file
    else Any failed
        C->>C: Abort without writes
    end
    C->>S: Cleanup
```

### Diff

```mermaid
sequenceDiagram
    participant C as diff / git
    participant S as KeySession
    participant G as Git
    participant T as _textconv
    alt diff / log / show / blame / grep
        C->>S: Verify identity once
        C->>G: Override driver and disable cachetextconv
        loop Each revision
            G->>T: Ciphertext path and dedicated key variable
            T-->>G: Plaintext or fixed fallback
        end
    else Other Git commands
        C->>G: Disable cachetextconv without unlocking
    end
    G-->>C: Child status
    C->>S: Cleanup
```

## JSON and exit codes

For structured commands, stdout is one object:

```json
{
  "schema_version": 1,
  "command": "status",
  "ok": true,
  "data": {"files": [], "lockfile_active": false},
  "warnings": [],
  "error": null
}
```

`data` is command-specific. Each warning is `{ "code": string, "message": string, "file": string | null }`. On failure, `ok` is `false`, and `error` is `{ "code": string, "message": string, "hint": string | null }`. `check` can return file findings even if unlocking fails. Use stable fields and codes, not diagnostic text. `list` and `verify` report canonical names `status` and `check`. The envelope is enforced by `envelope()` in `tests/support.py` across all structured commands.

| Exit | Meaning |
|---:|---|
| 0 | Success |
| 1 | Runtime or I/O error |
| 2 | Bad arguments or configuration |
| 3 | Check, drift, or verification failure |
| 4 | Authentication or unlock failure |
| 5 | Missing or incompatible required external tool |
| 130 | Interrupted |

`exec`/`shell` propagate child exit status (including `128 + signal`), or return `125` on setup failure. `decrypt`, `diff`, `git`, `exec`, and `shell` reject `--json`.

## Verify changes

Use age ≥ 1.3 (including `age-inspect`), Nix, Git, `ssh-keygen`, and `uv`. On Linux, `nix shell nixpkgs#age` provides the age tools; on macOS, verify on a machine on AC power. Tests isolate `HOME`, `TMPDIR`, `XDG_RUNTIME_DIR`, Git configuration, and `PATH`. The stdlib PTY harness drives the real passphrase UI on both platforms. It never consults real keys or runs real 1Password.

```sh
unset VIRTUAL_ENV
uv sync --group dev
uv run pytest -vv --cov=agesecrets --cov-report=term-missing
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
uv run ty check
uv run privata --methods .
uv build
```
