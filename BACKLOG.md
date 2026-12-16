# myminivault Backlog

This file is the project handoff note. Use it to resume work from a fresh chat or a new development session.

## Current Snapshot

- Project path: clone or open the repository root, for example `/tmp/myminivault`
- Stable branch: `main`
- Remote: `origin` -> `https://github.com/olelbis/myminivault.git`
- Current baseline release: `v0.14.0`
- Grouped maintenance release: prepared on 2026-10-20 with Go `1.27.2`, including guided `restore`, file hardening, and non-mutating diagnostics. See `CHANGELOG.md` for release notes. Published package results must be checked from the release workflow.
- Current module requirement: Go `1.27.0`, preferred toolchain `go1.27.5`; workflows and development documentation select Go `1.27.5`.
- Staging/scratch area for validation: `/tmp/myminivault-*`
- Main CLI package: `cmd/vault`
- Runtime vault files are stored under `~/.myminivault/` by default and ignored by Git.
- PRs #18–22 are merged and their branches cleaned up. PR #22 cleanup completed on 2026-11-18 after successful CI and CodeQL upload; local `main` is aligned with `origin/main`.

## Project Assessment

Historical assessment: `8.7 / 10` under the practical project-readiness model after `v0.13.8`. This is not a fresh assessment or an audit result.

`myminivault` is a solid local/personal CLI vault project with a clean release workflow, meaningful smoke tests, GitHub CI across Linux and macOS, release packaging for common Linux/macOS targets, coverage reporting, a formal threat model, a clearer package structure than the original monolith, stronger local security checks, macOS Keychain support for token master-key material, timestamp-aware token sync metadata, tested internal file locking, tested audit logging helpers, tested sync helpers, tested command helpers, tested clipboard helpers, tested export helpers, stronger token helper coverage, and safer alternatives to printing plaintext secrets. It should still be treated as an experimental personal security tool, not as a production-grade password manager.

Main strengths:

- release discipline with Git tags, GitHub releases, a root `VERSION` file, and a changelog
- GitHub CI for formatting, vetting, `staticcheck`, automated tests across Linux and macOS, CodeQL, and `govulncheck`
- release package automation for Linux amd64, Linux arm64, and macOS arm64, including archives, `.deb`, `.rpm`, `.pkg`, checksums, and GitHub artifact attestations
- dedicated runtime directory under `~/.myminivault/` with `MYMINIVAULT_HOME` override
- CI coverage reporting with downloadable artifacts and documented baseline coverage
- formal threat model covering assets, attackers, trust boundaries, data flows, residual risks, and incident response
- focused `internal/...` packages for crypto, config, model, recovery, storage, container parsing, and token logic
- tested `internal/lock` package for advisory file locking
- tested `internal/audit` package for redacted audit log formatting and writes
- tested `internal/sync` package for local shared-vault import, metadata policy, and preview/import invariants
- tested `internal/commands` package for export/import/key validation helpers
- tested `internal/clipboard` package for backend selection and clear-if-unchanged behavior
- tested `internal/export` package for shell export rendering and restrictive file writes
- tested `internal/health` package for non-decrypting runtime metadata compatibility checks
- tested `internal/sensitive` package for checksum-prefixed payload helpers and best-effort byte wiping
- internal package coverage of `86.3%` remeasured on 2026-10-24 with Go `1.27.3`, with an enforced `80.0%` floor
- automated CLI smoke coverage for critical workflows in the top-level `tests` package
- explicit handling for recovery, token sync, locking, backups, export, checksummed payloads, best-effort byte wiping, and password changes
- a handoff backlog that can restart work from a fresh chat

Main risks:

- the project handles real secrets, so the threat model must stay current as behavior changes
- token/shared-vault synchronization is better guarded and more heavily tested than before, but still conceptually complex
- package-level unit coverage is strong across the core internal packages, while `cmd/vault` remains intentionally measured through both focused tests and end-to-end CLI smoke tests
- `cmd/vault` still contains orchestration that may deserve future extraction when it produces a clearer command boundary
- the security model is clearer, but it is still self-reviewed and not an external audit
- macOS and Linux are the active support targets; Windows is intentionally not fully supported until platform-specific locking, ACL, key-storage, packaging, and CI decisions are made
- direct `vault set KEY value` and `vault use-token <token>` remain available for non-sensitive/demo use, but they now warn on `stderr`; stdin/file/fd alternatives remain preferred for real secret values and compact tokens
- sensitive runtime helpers now reject symlinks, use OS-specific no-follow opens on Unix-like systems for checked reads, create key temp/transaction files exclusively, and warn or optionally block many older-valid-vault rollback cases
- authenticated containers detect tampering, rollback-state checks detect many older-valid-vault replacements, guided restore now previews and accepts intentional backup restores with checked no-follow backup reads and exact-byte replacement, and token sync preview/import behavior has invariant coverage

Strategic guidance:

- prefer documentation, security review, and test depth before adding new features
- keep product ideas below hardening work unless they reduce operational risk
- document behavior before changing user-facing semantics
- avoid claiming production security without external review

## Roadmap Overview

Use this section first when resuming work. The detailed backlog below explains each item, but this overview decides what should happen next.

### Immediate Next Work

Updated on 2026-11-18. Claude findings 1–8, grouped Dependabot PRs #17–19, and the critical token/shared-vault follow-up (PR #21) are merged. Local validation and remote CI/security checks passed; internal coverage is 85.8%. Follow this order; historical detail below is not a separate queue.

The critical follow-up reproduced all five original cases against `4ad5efb`, including the previously unconfirmed tombstone resurrection, and implicit key creation during failed reads. It added scoped read mirrors, explicit pending writes, monotonic counters, interruption barriers, snapshot cleanup, safe restore/recovery/rotation, and read-only key/AEAD diagnostics. Upgrade existing token state with authenticated `sync-tokens`; no release is prepared.

1. **Validate native Keychain behavior after the SR-1–SR-3 fixes**
   - The 2026-11-18 [review](docs/token-security-review-2026-11-18.md) found root material in Keychain subprocess arguments (SR-1/P1), colliding relative-runtime Keychain accounts (SR-2/P2, reproduced), and missing durable atomic file-root persistence (SR-3/P2, source finding).
   - Merged in PR #22 (`190c422`, 2026-11-18): in-memory native macOS writes, canonical accounts with read-compatible legacy lookup and authenticated copy/verification, and atomic durable file-root writes. CI/security checks passed and the authorized local/remote branch cleanup is complete. No release is prepared.
   - Local full race suite (35 CLI smoke scenarios), focused regressions, vet, Staticcheck and platform builds passed on 2026-11-18; final internal coverage is 85.4%. Remote CI and Security Scanning also passed.
   - Expanded probe on 2026-11-27: [procedure](docs/keychain-isolated-validation.md) and `tools/keychain-isolated/` implement two-Keychain isolation, locked/no-UI, concurrency, process interruption, ACL helper, manual prompts and cleanup. Offline CGO/Go/Python checks pass; no live access occurred. The dedicated `myminivault-test` account is absent, so live validation awaits its setup and active graphical session. Production storage is unchanged.
   - Review the merged backend and prepare live ACL/prompt validation using an explicitly isolated disposable Keychain and dedicated test account; never use personal items. Keep legacy shared accounts until every dependent runtime has migrated; rotate each migrated runtime to separate inherited root material.
   - Then continue lifecycle review, isolated OS validation, and the per-token design below.
   - Review failure/retry behavior, original reproductions, scope unions, pending-write retention, and restore/recovery/rotation before release.
   - Design an isolated macOS Keychain validation using fake account material. Never access personal vaults or Keychain items. Existing lifecycle tests use an injected store; real macOS ACL behavior remains unverified.
   - Per-token secret/key separation was evaluated and deferred: a shared root still exposes the union of retained read scopes and pending writes. Decide on an explicit capability/key-distribution and pending-write format before implementing stronger cryptographic isolation.
   - Keep public review issue #1, crypto scope, migration policy, reference readers, and compatibility fixtures aligned. Headerless legacy-reader expansion follows security triage. The project remains self-reviewed and unaudited until independent evidence says otherwise.

### Recurring Maintenance

- Triage CI, `staticcheck`, CodeQL, and `govulncheck`; evaluate `gosec` under the documented policy.
- Preserve the internal coverage floor; add tests for identified risk or uncovered behavior rather than chasing a score.
- Rerun parser fuzzing and expand compatibility fixtures when format, KDF metadata, or historical read paths change.
- Revisit crash consistency, rollback, token synchronization, and file replacement when a concrete gap or change warrants it.
- Keep diagnostic commands non-mutating. Both startup and command execution now have CLI regression coverage.

### Decisions To Revisit

- **Distribution signing:** assess what signed tags/checksums or platform signing add beyond current SBOMs, checksums, attestations, and tag-pinned builds, including key custody, cost, and verification instructions. This is not an automatic next implementation.
- **Future format checks:** add diagnostic handling when format evolution introduces a concrete need; unsupported-container rejection already has tests.
- **Import/export and memory exposure:** retain the documented limits and revisit specific improvements when there is a clear use case or measurable mitigation.
- **Windows:** lowest priority; the support decision is already documented. Reopen only with real demand and a platform test plan.

### Completed Hardening Milestones

- **Go toolchain alignment:** CI, security scanning (including govulncheck), release packaging, the README badge, and the development guide now explicitly use Go `1.27.3`, matching the preferred module toolchain. GitHub analyzer execution remains validated by CI.

1. **Deprecated format fixture policy**: completed after the compatibility fixture corpus was made exact with checksum-verified inventory coverage and documented update rules.
2. **Rollback restore staging hardening**: completed after guided restore began rejecting and preserving pre-existing `vault.db.restore.tmp` paths instead of deleting them before exclusive staging.
3. **Container metadata**: completed in `v0.5.0` through `MYMV v2`.
4. **AES-GCM AAD binding**: completed in `v0.5.0` for `MYMV v2`.
5. **Plaintext-output policy**: completed in `v0.6.0`; plaintext terminal/stdout output now requires explicit `--show`, `--stdout`, or `--json`.
6. **Startup runtime permission hardening**: completed in `v0.7.0`; normal startup now tightens existing runtime file permissions to `0600` while `doctor` and `inspect-runtime` stay non-mutating.
7. **Recovery inspect / doctor hardening**: completed in `v0.8.0`; `doctor` now reports recovery freshness and non-decrypting compatibility, and `inspect-runtime` includes a recovery relationship summary.
8. **Token sync policy review**: completed in `v0.9.0`; legacy sync fallback decisions are visible, token sync freshness warnings are clearer, and policy docs include practical examples.
9. **Initial `cmd/vault` cleanup pass**: completed in `v0.10.0`; recovery metadata compatibility moved into `internal/health` with focused tests.
10. **Token CLI split and lock timeout**: completed in `v0.11.0`; token command code is split into focused files and lock acquisition now has a bounded wait.
11. **Static analysis triage**: completed after local `gosec` evaluation, a documented suppress/accept policy in `docs/static-analysis.md`, no-follow token-file reads, bounded conversion clarifications, and local `staticcheck`/test/vet verification.
12. **Storage legacy parse cleanup**: completed in `v0.11.1`; main vault payload parsing now has one tested path for extended and legacy JSON.
13. **Dedicated recovery salt**: completed in `v0.12.0`; new recovery snapshots use a dedicated random salt while legacy shared-salt snapshots remain readable and are refreshed on the next recovery rewrite.
14. **Coverage follow-up**: completed in `v0.13.2`; `internal/token`, `internal/recovery`, `internal/rollback`, and `internal/paths` are all above the `80.0%` package-level target.
15. **Password-command orchestration refactor**: completed in `v0.13.3`; rollback warnings, token import, access metadata, command dispatch, and final save/mirror decisions are separated and covered by focused tests.
16. **Token execution and runtime health refactor**: completed in `v0.13.4`; token command request parsing is centralized and `doctor`/`inspect-runtime` share sensitive runtime-file specs to reduce drift.
17. **Review follow-up hardening pass**: completed after `v0.13.4`; added token sync scenario/property-style tests, rollback block-mode checks, static-analysis tracking, SECURITY updates, migration fixture policy, fixture inventory coverage, and clearer memory-hardening limits.
18. **Command policy thinning pass**: completed after moving password-command audit and shared-vault mirror policy out of `cmd/vault` and into `internal/commands`, keeping CLI handlers focused on orchestration.
19. **Linux token key storage policy**: completed as a deliberate file-backed policy. Linux keeps `vault-token.key` for portable desktop, headless, SSH, container, and CI use; Secret Service detection remains diagnostic only and is reconsidered only if a reliable strategy covers both desktop and headless environments.
20. **Token sync UX follow-up**: completed after JSON token writes began reporting `sync_required: true` and `sync_command: "vault sync-tokens"`; preview/import/delete/conflict invariants already have focused core coverage.
21. **Read-only diagnostics:** completed on `main` in `f6e51eb`; diagnostic startup no longer creates directories, changes permissions, or migrates legacy files. CLI regression tests cover missing and existing runtime directories.

### Later Product Ideas

Product ideas such as `vault run`, profiles, namespaces, a TUI, hooks, and rotating one-time secret tokens stay below the hardening work unless they directly reduce operational risk.

Docs-only maintenance can be done on `main` without creating a new release when it does not change Go code, workflows, generated package contents, CLI-visible behavior, release assets, or version numbers. Prefer a normal commit and push for those changes, then include them in the next functional release notes if they materially clarify user behavior.

Docs-only candidates:

- backlog cleanup, priority ordering, and handoff notes
- README wording, examples, screenshots, and badge explanations
- user manual examples and warnings that describe existing behavior
- development guide workflow notes
- threat model clarifications that do not claim new mitigations
- release-history notes such as documenting that `v0.4.5` supersedes the failed `v0.4.4` package workflow

## What Has Been Done

- Initialized Git for the project.
- Added `.gitignore` for runtime vault files, keys, logs, build output, and `test.txt`.
- Fixed `change-password` so the old password does not immediately overwrite the new save.
- Split `cmd/vault/myminivault.go` into focused files under `cmd/vault`.
- Removed the duplicate root monolith `myv.go`.
- Fixed `delete` so removed keys are not restored from the shared token vault on the next run.
- Changed `.bak` loading so an existing `vault.db` with a wrong password does not fall back to `vault.db.bak`.
- Added `Sync()` before atomic rename for main vault saves.
- Added `README.md` with current usage and feature documentation.
- Added `BACKLOG.md` as a handoff file for future sessions.
- Updated `go.mod` to Go `1.26`.
- Fast-forwarded `main` to the completed split/fix/docs state and pushed it to GitHub.
- Added inter-process file locking via `.myminivault.lock`.
- Merged and deleted completed task branches: `codex/split-monolith`, `codex/file-locking`, `codex/cli-smoke-tests`, and `codex/recovery-hardening`.
- Added automated CLI smoke tests for basic vault commands, wrong-password rejection, and token read/write flows.
- Added automated concurrent lock smoke coverage.
- Hardened recovery key generation to use 32 secure random bytes encoded as grouped base32.
- Made recovery file saves atomic and added unit tests for recovery key validation and recovery file writes.
- Added end-to-end `recover` smoke coverage and fixed piped password input for recovery flows.
- Clarified the main/shared token vault sync policy in code and documentation.
- Added smoke coverage for automatic token-write import by master-password commands.
- Removed the legacy `cmd/splitter` helper after the monolith split was complete.
- Made `export` output shell-safe with POSIX single-quote escaping and added smoke/unit coverage.
- Added `CHANGELOG.md` and adopted Git release tags such as `v0.1.0`, kept in sync with the CLI-visible version.
- Added core unit coverage for crypto, token helpers, key validation, and import parsing.
- Moved crypto helpers into `internal/crypto` with focused English comments.
- Moved config loading and validation into `internal/config` with focused English comments.
- Added automated CLI smoke coverage for `change-password`.
- Moved shared data structures into `internal/model` with compatibility aliases in `cmd/vault`.
- Moved vault load/save, checksum, and atomic write helpers into `internal/storage`.
- Moved token signing, validation, registry, and encrypted shared token vault helpers into `internal/token`.
- Moved recovery key generation, validation, recovery vault decryption, and recovery file writes into `internal/recovery`.
- Renamed `cmd/vault` CLI wrapper files so they are easier to distinguish from similarly named `internal/...` packages.
- Added MIT license, README badges, and a project-local pixel art vault image.
- Added GitHub Actions CI for `gofmt`, `go vet`, and `go test ./...`.
- Added focused Go doc comments for exported internal package identifiers.
- Split documentation into a concise README, `docs/user-manual.md`, and `docs/development.md`.
- Added terminal-style SVG screenshots for quick start, token, and recovery workflows.
- Expanded `docs/development.md` with practical test commands for full, package, focused, verbose, cached, and manual smoke-test runs.
- Added `docs/security.md` with the current security model, non-goals, sensitive assets, runtime-file risks, recovery limits, token boundaries, and compromise guidance.
- Added `docs/token-sync-policy.md` documenting the current automatic token-write import policy, `sync-tokens`, conflict behavior, delete semantics, and deferred decisions.
- Clarified token command output and help text around staged token writes and main-vault import.
- Added package-level tests for `internal/storage`, `internal/token`, and `internal/recovery`.
- Added crypto coverage for tampered ciphertext rejection.
- Fixed legacy vault loading for old JSON payloads longer than the checksum prefix size.
- Added CLI smoke coverage for expired tokens, used-up tokens, token revocation, `list-tokens`, and `token-info`.
- Added CLI smoke coverage for malformed config handling.
- Added a basic import/export round-trip smoke test.
- Added `docs/recovery-policy.md` documenting recovery snapshot behavior, divergence semantics, verifier policy, and rotation caveats.
- Linked the recovery policy from README, user manual, security model, and development docs.
- Added `vault doctor` for local runtime health checks covering config validity, file permissions, locks, backups, recovery files, token files, and logs.
- Hardened sensitive runtime writes to prefer `0600` permissions for main vaults, backups, shared token vaults, and logs.
- Added automated CLI smoke coverage for `vault doctor`.
- Added `audit_log` config support so audit logging can be disabled.
- Reduced audit-log metadata leakage by omitting key names and token identifiers by default.
- Improved import parsing for shell-safe export output with apostrophes and embedded newlines.
- Added `vault doctor` freshness warnings for stale recovery snapshots and shared token vaults newer than the main vault.
- Added per-key sync metadata for main/shared vault updates and delete markers.
- Changed token sync so older shared-vault values do not overwrite newer main-vault values when both sides have metadata.
- Added tests for sync metadata conflict decisions.
- Added `copy <key>` with clipboard warning and TTL-based clearing when supported.
- Added `export --output <file>` to write shell-safe exports directly to a `0600` file.
- Added best-effort core dump disabling on supported Unix-like systems.
- Documented clipboard, export, and runtime memory exposure limits.
- Added GitHub Actions release packaging for Linux amd64, Linux arm64, and macOS arm64 archives.
- Added README and CLI help credits for `olelbis`.
- Expanded GitHub Actions CI to run `gofmt`, `go vet`, and `go test ./...` on Linux and macOS.
- Reworked `docs/security.md` into a formal threat model with assets, attacker assumptions, trust boundaries, data flows, residual risks, and incident response guidance.
- Added CI coverage reporting, a downloadable coverage artifact, coverage notes, and an internal coverage badge.
- Moved file lock handling into `internal/lock` and added unit coverage for permissions, callback errors, and concurrent serialization.
- Moved redacted audit log formatting and writing into `internal/audit` and added unit coverage for formatting, appends, and permissions.
- Moved sync metadata and shared-vault import decision logic into `internal/sync`.
- Moved export/import/key validation helpers into `internal/commands`.
- Moved clipboard backend detection and clear-if-unchanged behavior into `internal/clipboard`.
- Moved shell export rendering and restrictive file writes into `internal/export`.
- Added focused `internal/token` hardening coverage for master-key creation/loading, registry parse errors, encrypted-vault error paths, malformed token parsing, missing token-manager cases, generated token IDs, permission helpers, expiry checks, and max-use checks.
- Moved end-to-end CLI smoke tests into `tests/` and removed stale `cmd/vault` wrapper noise flagged by `gopls`.
- Moved sensitive runtime files into `~/.myminivault/` by default, with `MYMINIVAULT_HOME` override and legacy cwd migration.
- Added `vault inspect-runtime` for active and legacy runtime file inspection without decrypting vault data.
- Documented `vault inspect-runtime` across the README, user manual, security model, development guide, recovery policy, and token sync policy.
- Raised internal package coverage to `83.5%` with focused tests for runtime paths, empty-vault loading, recovery file writes, storage atomic-write behavior, and token vault error paths.
- Fixed token max-use enforcement, token creation limit validation, compact token pattern validation, random-source failure handling, short token-ID cleanup logging, and manual backup retention.
- Added a `vault(1)` man page and expanded release packaging to Linux `.deb`, Linux `.rpm`, macOS `.pkg`, SHA-256 checksum manifests, and GitHub artifact attestations.
- Added a cleartext `MYMV` container header for newly saved encrypted runtime files, with legacy salt-plus-ciphertext read compatibility and non-decrypting format reporting in `vault doctor` and `vault inspect-runtime`.
- Updated coverage baselines to `35.4%` full repository and `82.8%` internal packages after adding `internal/container`.
- Added `token_key_storage` config validation and `vault doctor` OS keychain availability reporting without changing token master-key storage semantics.
- Updated coverage baselines to `35.6%` full repository and `83.0%` internal packages after adding `internal/keychain`.
- Clarified recovery-file plus recovery-key exposure across security, recovery, and user documentation.
- Added an `80.0%` internal package coverage floor to CI.
- Extracted command logging and shared-vault mirror policy helpers from `cmd/vault` orchestration.
- Refined `docs/user-manual.md` with a pre-use checklist, common workflows, and clearer plaintext/recovery/token warnings.
- Raised internal package coverage to `86.7%`, with follow-up tests for every tested internal package that was below `80.0%`.
- Added macOS Keychain storage for token master-key material in `auto`/`keychain` modes, with path-scoped Keychain accounts and file fallback elsewhere.
- Updated coverage baselines to `37.2%` full repository and `86.6%` internal packages after adding macOS Keychain storage.
- Strengthened Linux Secret Service readiness detection to require both DBus and `secret-tool`, while keeping Linux token key storage on the file fallback.
- Added machine-readable JSON output for token commands and third-party subprocess integration examples.
- Updated coverage baselines to `38.3%` full repository and `86.6%` internal packages after adding token JSON unit coverage.
- Fixed review findings in `v0.4.12`: read-only token imports now persist, main vault atomic saves keep the primary file in place until the replacement is ready, failed token commands no longer consume uses, token JSON failures return non-zero exit status, literal `--json` values are preserved for token `set`, and sensitive rewrites force `0600` permissions.
- Updated coverage baselines to `38.9%` full repository and `86.6%` internal packages after the bugfix coverage pass.
- Added recovery doctor/inspect hardening and updated coverage baselines to `41.3%` full repository and `85.6%` internal packages.
- Added token sync legacy-fallback visibility, clearer shared-vault freshness warnings, practical token sync policy examples, and updated coverage baselines to `41.9%` full repository and `85.7%` internal packages.
- Added `internal/health` and moved recovery metadata compatibility checks out of `cmd/vault` doctor orchestration.
- Updated coverage baselines to `42.2%` full repository and `86.0%` internal packages.
- Split `cmd/vault/token_cli.go` into focused token key-storage, execution, and management files.
- Added a bounded vault lock wait so busy locks return a readable timeout instead of hanging indefinitely.
- Updated coverage baselines to `42.5%` full repository and `85.9%` internal packages.
- Consolidated main vault payload parsing in `internal/storage` and added direct tests for extended and legacy JSON formats.
- Updated coverage baselines to `42.6%` full repository and `86.0%` internal packages.
- Updated coverage baselines to `51.1%` full repository and `86.3%` internal packages after focused sync, storage, crypto, token, and token-file parsing tests.
- Added warn-mode rollback-state checks and updated coverage baselines to `44.1%` full repository and `81.2%` internal packages.

## Verification Guide And Historical Results

Latest coverage rerun: 2026-10-24, macOS arm64, explicitly selected `GOTOOLCHAIN=go1.27.3`, with cached test results disabled. Full repository `53.0%`, internal packages `86.3%`, CLI package `29.4%`; unchanged from Go `1.27.2`. Native build and Staticcheck `v0.8.2` also passed. Module/workflow pins are now aligned with `1.27.3`.

The checks below describe the verification process. Historical entries retain their original results; fresh release-preparation measurements from 2026-10-20 are recorded in `docs/coverage.md`: full repository `53.0%`, internal packages `86.3%`, CLI package `29.4%`. Go tests with atomic coverage, both independent readers, and native builds passed with Go `1.27.2`. Release builds inject the version from `VERSION`.

Current automated checks:

```bash
test -z "$(gofmt -l .)"
go vet ./...
go test ./...
go test -covermode=atomic -coverprofile=coverage.out ./...
go test -covermode=atomic -coverprofile=internal-coverage.out ./internal/...
```

GitHub Actions runs the normal checks on Linux and macOS, plus a Linux coverage job that uploads full and internal coverage reports as the `coverage-report` artifact. CI enforces `80.0%` minimum coverage for `./internal/...`.

Package-level coverage now includes:

- `internal/storage`: missing-vault creation, checksum failure, legacy vault JSON, invalid JSON rejection, unexpected container-kind rejection, `.bak` fallback only when primary is missing, recovery snapshot saves, short reads, and atomic write behavior
- `internal/token`: token master key validation and creation, key-file backed encrypted vaults, registry load/save and parse errors, encrypted shared vault tamper rejection and error paths, malformed token parsing, missing token-manager cases, forged token rejection, generated token IDs, permission helpers, expiry/max-use checks, and usage count persistence
- `internal/recovery`: grouped key generation, verifier validation, valid recovery decrypt, wrong-key rejection, checksum failure, invalid JSON rejection, missing verifier rejection, and atomic recovery file writes/replacements
- `internal/crypto`: round trip, wrong key rejection, tampered ciphertext rejection, and short ciphertext rejection
- `internal/sync`: import conflict decisions, delete markers, metadata helpers, and copy behavior
- `internal/commands`: shell-safe export/import parsing and key validation
- `internal/clipboard`: backend detection, command wrapper execution, and best-effort clear-if-unchanged behavior
- `internal/export`: shell export rendering and restrictive file writes
- `internal/container`: MYMV container wrapping, legacy parsing, unsupported header/kind rejection, short data rejection, read errors, and format descriptions
- `internal/keychain`: platform detection, macOS token key load/save/delete command wrapping, missing item handling, invalid key material rejection, and unavailable-backend errors

Manual smoke tests were run in `/private/tmp` with fake data:

- build CLI
- `set`
- `get`
- `delete`
- `get` after delete
- `change-password`
- old password rejected after password change
- new password accepted after password change
- concurrent `set` commands serialized correctly through `.myminivault.lock`

Automated CLI smoke coverage includes:

- basic vault commands, backup, wrong password rejection, and `change-password`
- token create/get/set, automatic token-write import, expired token rejection, used-up token rejection, revocation rejection, token helper behavior, `list-tokens`, and `token-info`
- recovery setup, recovery validation, and master password recovery
- shell-safe export output and export/import round-trip behavior for apostrophes and embedded newlines
- export to `0600` files and clipboard clear behavior
- audit-log redaction, disabled audit logging, malformed config handling, `vault doctor`, and concurrent command serialization through `.myminivault.lock`

## Current Project Layout

```text
assets/
  myminivault-pixel.png README pixel art vault image
  screenshots/          README terminal-style SVG screenshots
cmd/
  vault/
    main.go             CLI dispatch and command flow
    command_policy.go   command logging and shared-vault mirror policy
    commands.go         basic key/value commands, import/export, stats
    config_cli.go       config loading/display
    core_dump_unix.go   best-effort core dump disabling on Unix-like systems
    core_dump_other.go  no-op core dump hook for unsupported systems
    crypto.go           encryption, decryption, random bytes, key derivation
    doctor_cli.go       local runtime health checks
    recovery_cli.go     recovery and password-change flows
    storage_bridge.go   main vault load/save wrappers
    sync.go             main/shared vault synchronization
    sync_metadata.go    per-key sync update/delete metadata helpers
    token_execute_cli.go token command execution and JSON/plaintext output policy
    token_key_cli.go     token master-key storage and keychain selection
    token_manage_cli.go  token creation, revocation, listing, audit status
    types.go            compatibility aliases for shared data structures
internal/
  config/
    config.go           config defaults, loading, and validation
  container/
    container.go        cleartext MYMV runtime file framing
  crypto/
    crypto.go           key derivation, encryption, decryption, secure random bytes
  model/
    model.go            vault, recovery, token, and metadata structs
  recovery/
    recovery.go         recovery keys, recovery vault decryption, and recovery file writes
  storage/
    storage.go          vault load/save, checksum, and atomic writes
  token/
    token.go            token signing, validation, registry, and shared token vault persistence
  lock/
    lock.go             advisory file lock helper
  paths/
    paths.go            runtime home resolution and secure directory creation
  audit/
    audit.go            redacted audit log formatting and writes
  sync/
    sync.go             sync metadata and shared-vault import policy helpers
  rollback/
    rollback.go         local trusted rollback-state checks and revision helpers
  commands/
    commands.go         export/import/key validation helpers
  clipboard/
    clipboard.go        clipboard backend detection and clear-if-unchanged helper
  export/
    export.go           shell export rendering and restrictive export-file writes
  health/
    metadata.go         non-decrypting runtime health metadata checks
docs/
  user-manual.md        user-facing workflows and operational notes
  development.md        architecture, test, and release workflow notes
  security.md           security model, assumptions, limits, and compromise guidance
  recovery-policy.md    recovery snapshot, verifier, divergence, and rotation policy
  rollback-policy.md    future rollback detection design
  token-sync-policy.md  main/shared token vault sync policy and deferred decisions
```

## Maintenance And Decision Reference

The overview is the only ordered queue. The sections below preserve context and acceptance guidance; completed/watch sections do not request new implementation.

This section expands the overview above. Items are grouped by decision priority, not by the order in which they were originally added.

### Completed / Watch: Recovery Inspect / Doctor Hardening

Priority: completed in `v0.8.0`; watch for future recovery-format changes.

Status: completed in `v0.8.0`.

`v0.7.0` added startup permission hardening for existing runtime files. `v0.8.0` made `vault doctor` and `vault inspect-runtime` better at explaining recovery health, freshness, permissions, and format compatibility without mutating state.

Current behavior:

- recovery snapshot freshness output shows when the snapshot lags behind the main vault
- recovery compatibility checks report unexpected container kind, older container versions, and crypto-parameter metadata drift
- `inspect-runtime` includes a recovery relationship summary
- `doctor` and `inspect-runtime` remain non-mutating

Future watch items:

- revisit if a future recovery container version changes compatibility expectations
- keep `refresh-recovery` behavior and compatibility tests current as the recovery format evolves

Historical branch:

```bash
git switch main
git pull
git switch -c recovery-doctor-hardening
```

### Completed / Watch: Token Sync Policy Review

Priority: completed in `v0.9.0`; watch if sync behavior changes again.

Token sync is now timestamp-aware when both vaults have metadata, but it is still not a distributed merge system.

Current behavior:

- master commands import token-side writes automatically
- legacy vaults without metadata fall back to simple import behavior
- legacy metadata fallback decisions are counted and reported during import
- `vault doctor` reports how far `shared-token-vault.json` appears ahead of `vault.db`
- there is no revision counter or merge-base record
- delete markers are timestamp metadata, not a full distributed tombstone system
- sync is still local-file oriented, not multi-device oriented

Future watch items:

- introduce pending-write metadata before making sync explicit-only
- add revision counters or merge-base records if conflict handling grows
- upgrade delete markers into explicit tombstones if sync becomes more distributed
- document any policy change before changing command behavior

Historical branch:

```bash
git switch main
git pull
git switch -c token-sync-next
```

### Ongoing: Quality Maintenance Reference

Priority: recurring; use the overview for actionable ordering.

These are maintenance areas, not outstanding findings or a promise of a higher security score. The assessment near the top is historical and cannot replace current verification or independent review.

Maintenance reference:

1. evaluate signed tags/checksums and platform signing after SBOM, immutable Action pinning, attestations, tag-pinned release builds, and release-download verification guidance
2. keep the internal coverage floor healthy and reduce `cmd/vault` orchestration only when tests protect the boundary
3. keep fuzzing `internal/container.FuzzParse` after format or metadata parser changes; current seed set covers v1, v2, HKDF metadata, empty metadata, invalid JSON, truncated metadata, max metadata length, and legacy salt+ciphertext
4. continue migration coverage around authenticated KDF metadata and crash-consistency behavior
5. keep rollback and broader same-user file-replacement race hardening moving after no-follow opens, directory fsync, exclusive temp/marker creation, and rollback warn/block checks
6. keep `staticcheck`, CodeQL, and `govulncheck` results triaged, and keep `gosec` reviewed locally under `docs/static-analysis.md` before considering it as a CI gate
7. keep explicit process-argument warnings current and continue reducing argument exposure where practical
8. keep deprecated-format policy explicit; do not implement real mutating `vault migrate` unless normal authenticated-save refresh proves insufficient
9. keep `internal/sensitive` focused after checksum/wipe consolidation; avoid adding unrelated crypto or storage policy there
10. keep expanding the compatibility fixture corpus when new historical formats, KDF profiles, or payload layouts need long-term read coverage
11. keep Windows as a low-priority future target unless real user demand appears; it is currently documented as not fully supported


### Ongoing: Review Follow-Up Maintenance

Priority: driven by concrete findings; external feedback is tracked in the overview.

The first July 2026 review follow-up pass is complete. Remaining follow-up work:

- keep Windows support low priority unless real user demand appears; current docs state that macOS and Linux are the active supported targets
- keep `staticcheck`, CodeQL, and `govulncheck` results triaged, and keep `gosec` reviewed locally under the documented suppress/accept policy before deciding whether it should become a CI gate
- keep `SECURITY.md`, review request links, and the public focused-review issue current
- expand the independent decryptor experiment beyond the initial Go/Python reference readers when useful
- keep `vault migrate --dry-run` as inspection-only and prefer documented deprecation plus normal authenticated-save refresh over a separate mutating migration command
- keep expanding the compatibility fixture corpus when new historical formats, KDF profiles, or payload layouts need long-term read coverage; current Argon2id main-vault and HKDF recovery/shared-token fixtures are now covered
- keep memory hardening honest: avoid string conversions for secrets, keep byte wiping best-effort, and document Go limits instead of promising impossible guarantees

### Release Policy: Grouped Maintenance Releases

Status: ongoing policy; release preparation is ordered in the overview.

The early project history intentionally used many tiny releases while stabilizing behavior and packaging. Going forward, keep the changelog useful for upgrade decisions:

- avoid releases for docs-only, test-only, and internal-only commits
- group small hardening and documentation improvements under `Unreleased`
- create patch releases for user-visible CLI behavior, security hardening, packaging, compatibility fixes, and grouped small improvements
- reserve minor releases for larger user-facing changes or format/security compatibility work
- keep release notes short and focused on what changes user risk, behavior, packaging, or compatibility

### Ongoing: Coverage Follow-Up

Status: recurring maintenance; refresh measurements during release preparation.

Current CI runs formatting, `go vet`, `staticcheck`, `go test ./...`, full coverage reporting, and an enforced internal package coverage floor.

Next actions:

- keep `./internal/...` coverage at or above the current `80.0%` floor; the 2026-10-20 release-preparation measurement is `86.3%`
- cover specific CLI risks with focused tests or useful extraction; the 2026-10-20 `cmd/vault` measurement is `29.4%`, with subprocess smoke coverage assessed separately


### Later Hardening: Install And Release Packaging

Status: packaging implemented; signing and additional distribution channels are decisions to revisit.

The README now documents `go install`, and release package automation builds Linux amd64, Linux arm64, and macOS arm64 archives when a GitHub release is published. Release automation also publishes Linux `.deb`, Linux `.rpm`, macOS `.pkg`, SHA-256 checksum manifests, and GitHub artifact attestations.

Remaining distribution decisions:

- revisit the current Linux amd64/arm64 and macOS arm64 target set only when user demand warrants additional builds
- consider Homebrew only after release binaries and public positioning are more mature
- keep checksums and attestations in release assets/workflow outputs if binaries are published
- consider signed checksum files and platform signing before treating release distribution as hardened


### Completed / Watch: File Container Header

Status: `MYMV v1` completed in `v0.4.6`; `MYMV v2` metadata and AAD hardening completed in `v0.5.0`.

Newly saved main vault, recovery snapshot, and shared token vault files use a cleartext `MYMV` container header before the existing salt+ciphertext payload. The current `MYMV v2` header records the container version, file kind, algorithm, KDF, Argon2id parameters, salt size, nonce size, and payload layout without exposing encrypted vault contents.

Current behavior:

- current saves write `MYMV` container version `2`
- main vault, recovery vault, and shared token vault have distinct file kinds
- container metadata is non-sensitive and intended for inspection and future migration planning
- `MYMV v2` header, metadata, and salt are authenticated with AES-GCM AAD
- scrypt-based `MYMV v2`, `MYMV v1`, and legacy salt-plus-ciphertext files remain readable but deprecated
- `vault doctor` and `vault inspect-runtime` report headered versus legacy format without decrypting
- encrypted user data, key names, values, recovery metadata, token contents, and vault metadata remain encrypted

Future direction:

- use the container version and metadata during future migration planning
- keep AAD compatibility tests in place as the container evolves
- add more explicit migration prompts only if a future incompatible container version appears
- keep old-format read tests when evolving the format again


### Completed / Watch: Runtime Inspect And Doctor Improvements

Priority: completed; revisit on diagnostic or format changes.

`vault inspect-runtime` now explains which files are active and which legacy files may still exist without decrypting vault data. It also summarizes the shared-token vault freshness relationship. `vault doctor` still covers health checks and points to `inspect-runtime` when warnings or failures need file-level context. Documentation has been updated across the main user/developer/security docs.

Remaining direction:

- add future checks that warn about unsupported container versions if format evolution requires it

Diagnostic startup now only resolves runtime paths: it does not create the runtime directory, change directory/file permissions, or migrate legacy files. CLI regression tests cover both diagnostic commands with missing and existing runtime directories.


### Ongoing: Additional CLI Smoke Tests

Automated smoke tests currently cover:

- `set`
- `get`
- `delete`
- `list`
- `backup`
- wrong password rejection
- `change-password`
- token creation
- token `get`
- token `set`
- automatic import of token writes by master-password commands
- expired token rejection
- used-up token rejection
- token revocation followed by failed use
- `token-info` and `list-tokens`
- shell-safe `export` output
- export/import round-trip behavior for shell-escaped special values
- malformed config from the CLI
- `vault doctor` and `inspect-runtime`, including non-mutating startup and pending token-sync inspection
- `security-audit` secret redaction
- confirmed restore with pre-restore backup and rollback-state acceptance
- audit-log redaction and disabled audit logging
- recovery `setup-recovery`
- recovery `test-recovery`
- recovery `recover`
- concurrent command serialization through `.myminivault.lock`

Additional smoke coverage to consider:

- revisit smoke scenarios whenever new user-facing CLI commands or recovery/restore behavior is added


### Later Hardening: Import/Export Format Review

Priority: low-medium.

Status: export is implemented with POSIX single-quote escaping, and import now round-trips that output for quotes, apostrophes, backslashes, `$`, backticks, and embedded newlines.

Current export output is shell-safe:

```bash
export KEY='value'
```

Covered export cases:

- quotes
- `$`
- backticks
- backslashes
- newlines

Remaining:

- document safe shell usage and shell history caveats in more detail
- decide whether a future non-shell JSON export format should exist for safer machine round-trips


### Ongoing: Future Refactor Candidates

Priority: low unless a bug or feature makes the extraction useful.

Stable internal packages already extracted:

- `internal/config`
- `internal/container`
- `internal/crypto`
- `internal/model`
- `internal/recovery`
- `internal/storage`
- `internal/token`
- `internal/lock`
- `internal/audit`
- `internal/sync`
- `internal/commands`
- `internal/clipboard`
- `internal/export`

Possible future extractions:

- continue extracting small command-independent helpers only when tests stay clear

Continue only with well-covered areas and add concise English comments for non-obvious invariants.

Future token sync simplification:

- If `sync-tokens` should become mandatory instead of automatic import, first separate token writes from the shared vault mirror into a pending-write log.
- Per-key timestamps now exist; consider revision counters, merge-base metadata, or fuller delete tombstones before changing the policy further.
- Document the final behavior in the user manual once the policy is stable.

### Later Hardening: Memory Exposure Hardening

Priority: low-medium.

The project now disables core dumps on supported Unix-like systems as a best-effort mitigation. Core storage APIs also support byte-slice master passwords so callers can wipe local password buffers after use. It still cannot fully prevent memory dumps or same-user process inspection on a normal desktop, especially in Go. The goal is mitigation rather than a hard guarantee.

Ideas to revisit:

- reduce plaintext lifetime in memory where practical
- continue moving password/secret handling toward `[]byte` where the code can zero buffers afterward
- add best-effort zeroing for derived keys and password buffers where Go semantics make that meaningful
- preserve existing macOS Keychain support for token key material; evaluate additional wrapping only if a distinct threat-model benefit is established


### Completed / Watch: OS Token Key Storage Policy

Status: completed policy; revisit only if storage requirements change.

`vault-token.key` is local token-system key material. macOS supports Keychain storage. Linux deliberately uses the restrictive runtime-file backend so token use remains predictable on desktops, servers, SSH sessions, containers, and CI jobs.

Implemented policy:

- configuration selects token key storage:
  - `token_key_storage = "auto"`: prefer macOS Keychain when available, otherwise use the file fallback
  - `token_key_storage = "file"`: always use the current `vault-token.key` file behavior
  - `token_key_storage = "keychain"`: require OS keychain and fail clearly if unavailable
- expose keychain status in `vault doctor`, such as `available`, `unavailable`, `using file fallback`, or `configured but unavailable`
- keep `vault inspect-runtime` clear about whether `vault-token.key` is present and whether keychain storage is configured
- document migration and fallback behavior before storing real token key material outside the file

Platform direction:

- use macOS Keychain for `vault-token.key` or a wrapping key on macOS
- on Linux, keep token key storage file-backed as the supported policy; Secret Service/libsecret detection remains informational through DBus plus `secret-tool` and does not select a storage backend
- keep Linux headless/server usage explicitly supported through the file fallback
- keep Windows Credential Manager or DPAPI as a future option if Windows support becomes a project goal
- keep file-based fallback for portability, automation, and minimal environments
- reconsider a Linux Secret Service backend only if it has a documented, tested desktop and headless strategy; any migration from file storage must be a separate release

Completed implementation phases:

1. `token-keychain-detection`: config validation, platform detection, `doctor` reporting, documentation, no storage behavior change. Completed in `v0.4.7`.
2. `token-keychain-macos`: macOS Keychain backend, fallback behavior, migration tests where practical. Completed in `v0.4.9`.
3. `token-keychain-linux`: Secret Service/libsecret readiness detection with DBus plus `secret-tool`; Linux storage remains deliberately file-backed. Completed in `v0.4.10`.


## Product Ideas After Hardening

These are intentionally lower priority than the stability/security work above. Revisit them after documentation cleanup, security review, token sync policy review, and test-depth work are in better shape.

### Completed Reference: Machine-Readable Token Integration

Status: completed in `v0.4.11`.

Make token commands easier to consume from Java, Go, Python, shell scripts, CI jobs, and other third-party tools without exposing the master password.

Start with a small CLI contract instead of an SDK or daemon:

```bash
vault use-token "$TOKEN" get API_KEY --json
```

Success output example:

```json
{"key":"API_KEY","value":"secret"}
```

Error output example:

```json
{"error":"token expired"}
```

Recommended scope:

- JSON output is available for `use-token <token> get`, `set`, `list`, and `search`
- secret output requires explicit `--show` or `--json`; default human output does not expose values
- error output is machine-readable when `--json` is requested
- subprocess examples for Python, Go, and Java are documented
- smoke coverage verifies token JSON success and failure paths
- defer SDKs, agents, and richer APIs until the CLI JSON contract is stable


### `vault run -- <command>`

Run a command with vault entries injected as environment variables, without printing secrets:

```bash
vault run -- npm start
vault run -- go test ./...
```


### Project Profiles

Support separate vault contexts for different projects or environments:

```bash
vault profile create myapp
vault profile use myapp
vault profile list
```


### Namespaces

Support namespaced keys for environments such as `dev`, `staging`, and `prod`:

```bash
vault set prod.DB_PASSWORD ...
vault list prod.*
```


### Token UX Cleanup

Make token commands more consistent and automation-friendly:

```bash
vault token create --read "API_*" --ttl 30m
vault token inspect <id>
vault token revoke <id>
```


### Terminal UI

Add an optional TUI for browsing/searching keys, viewing token status, editing values, and triggering copy/export flows:

```bash
vault ui
```


### Secret Rotation Hooks

Support command-driven rotation workflows:

```bash
vault rotate API_KEY --cmd './scripts/regenerate-api-key'
```


### Hook System

Allow local scripts to run after selected events such as `set`, `delete`, `backup`, or `token create`:

```bash
vault hook add after-set ./scripts/audit.sh
```


### Rotating One-Time Secret Tokens

Create token flows that can reveal a secret once and then rotate that secret immediately after successful use.

Possible shape:

```bash
vault create-token --read API_KEY --max-uses 1 --rotate-after-use=random
vault use-token <token> get API_KEY
```

Useful scenarios:

- one-time onboarding secrets
- temporary shared credentials
- local secrets generated and owned by the vault
- controlled handoff where the old value should stop being the active value after disclosure

Important design notes:

- start with `--max-uses 1` only
- distinguish local random rotation from provider-backed hook rotation
- local rotation can change the vault value, but cannot rotate an external provider secret by itself
- hook rotation should be designed after the broader hook/rotation policy exists
- define failure semantics before implementation, especially whether a token is consumed if post-use rotation fails
- audit should record the rotation event without leaking key names or values unless the audit policy changes


## Useful Commands

Run all checks:

```bash
test -z "$(gofmt -l .)"
go vet ./...
GOCACHE=/private/tmp/myminivault-gocache go test ./...
```

Build:

```bash
go build -o bin/vault ./cmd/vault
```

Local builds report `vdev`; release package builds inject the tag version with `-X main.vaultVersion=<version>`.

Check Git status:

```bash
git status --short --branch
```

Show latest commit:

```bash
git log --oneline -5
```
