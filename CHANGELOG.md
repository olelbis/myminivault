# Changelog

## [Unreleased]

### Changed

- Aligned CI, security scanning, release packaging and current development guidance with the preferred Go `1.27.5` toolchain; the module minimum remains `1.27.0`.
- Removed token-root bytes from Keychain subprocess arguments using native macOS writes; macOS release builds now enable CGO.
- Canonicalized Keychain account identities with read-compatible legacy lookup and authenticated copy migration, preserving legacy accounts used by other runtimes.
- Made file-backed token-root saves atomic and durable before clearing reconciliation, with isolated failure and migration regressions.

- Restricted shared-token snapshots to active read scopes and authorized pending writes; write-only tokens no longer mirror existing values. Upgrade existing state with authenticated `sync-tokens`.
- Preserved monotonic token usage and final-use writes across master saves and cleanup; honored deletion tombstones before legacy fallback and blocked token use during interrupted reconciliation.
- Made restore and password recovery revoke snapshot-era grants while preserving pending state in protected backups; token-key regeneration now requires the master password and reconciles writes before revocation/rotation.
- Stopped implicit token-key creation/migration during reads, removed obsolete shared backups after successful writes, and added non-mutating key/ciphertext consistency checks to `doctor`.
- Preserved interruption markers/snapshots during legacy migration, refused mixed runtime contexts, and recognized canonical directory aliases; invalid token creation/revocation now returns a nonzero exit status.

- Separated compact-token signing from shared-vault encryption with a dedicated HKDF-SHA256 subkey and v3 signatures. Retired six-field and v2 compact tokens; owners must revoke and reissue them with the master password.
- Consolidated KDF metadata validation for reads and writes and removed unused recovery/config compatibility entry points.
- Reduced duplicate CI/security runs for PR branches, skipped documentation-only changes, canceled superseded PR runs, limited race testing to Linux, and grouped future Dependabot version updates by Go modules, CodeQL Actions, and other Actions.
- Aligned scrypt write bounds with container reads, required 32-byte keys for new AES-256-GCM files, and rejected HKDF for main-vault reads.
- Marked Unix-only file locking explicitly and removed the obsolete Windows no-follow implementation; Windows remains unsupported.
- Added race detection and bounded container fuzzing to CI, with weekly Dependabot checks for Go modules and GitHub Actions.
- Aligned the preferred Go toolchain, CI/security/release workflows, and current development documentation with Go `1.27.3`, retaining the Go `1.27.0` minimum.
- Added concise agent, contributor, and handoff instructions for focused development sessions.

## [v0.14.0] - 2026-10-20

### Added

- Added `vault restore <backup>` with decrypted metadata preview, explicit confirmation, a pre-restore backup, and acceptance of the restored rollback revision.
- Added `sync_required` and `sync_command` fields to successful token `set --json` responses so automation can identify staged writes.
- Added a token-sync relationship summary to `inspect-runtime` and an inspection hint when `doctor` reports warnings or failures.
- Added a root `VERSION` file for release-version injection and tag consistency checks.

### Fixed

- Made diagnostic startup read-only: `doctor` and `inspect-runtime` no longer create the runtime directory, change its permissions, or migrate legacy files.
- Removed allocation-size arithmetic flagged by CodeQL from checksum payload construction without changing the file format.
- Normalized parsed container salt-size metadata to the actual salt boundary.

### Security

- Hardened guided restore with checked no-follow backup and rollback-state reads, exclusive backup destinations, and replacement using the exact verified bytes.
- Reject and preserve pre-existing restore staging paths instead of removing them before staging.
- Read `use-token --token-file` inputs through checked no-follow opens.
- Warn on stderr when secret values or compact tokens are passed directly in process arguments; stdin/file/fd alternatives remain preferred.
- Build release packages from the named tag, verify the checkout, avoid persisted checkout credentials, and scope upload/attestation permissions per job.

### Changed

- Aligned CI, security scanning, release packaging, and development documentation with Go `1.27.2`; updated Staticcheck to `v0.8.2` and removed an unused initialization wrapper.
- Extracted token-creation, export, and clipboard option parsing and moved audit/mirror policy into `internal/commands`.
- Consolidated checksum-prefixed payload and best-effort wiping helpers in `internal/sensitive`.
- Documented Linux token-key storage as deliberately file-backed, with Secret Service detection remaining diagnostic; macOS and Linux are the active support targets.
- Clarified deprecated-format handling: `migrate --dry-run` stays inspection-only, while normal authenticated saves refresh readable older formats.
- Documented checksum/attestation verification and static-analysis triage, and reorganized backlog priorities.

### Tests And Compatibility

- Added CLI regression coverage for non-mutating diagnostics, pending token-sync inspection, security-audit secret redaction, and confirmed backup/restore behavior.
- Added token-sync preview/import/conflict/delete invariants, parser edge-case fuzz seeds, and focused command, storage, KDF, sync, and token-input tests.
- Expanded compatibility fixtures for current Argon2id main-vault and HKDF recovery/shared-token profiles; locked fixture inventory and SHA-256 checksums against accidental drift.
- Measured coverage with Go `1.27.2` on 2026-10-20: `53.0%` full repository, `86.3%` internal packages, and `29.4%` CLI package. Go and Python reference-reader tests passed.

## [v0.13.8] - 2026-08-31

### Changed

- Updated CLI help text to describe Argon2id as the default KDF for new vaults, with scrypt kept for legacy compatibility.
- Refactored password-command orchestration to separate rollback warnings, token import, access metadata, command dispatch, and final save/mirror decisions.
- Refactored token command request parsing and shared runtime-file health specs between `doctor` and `inspect-runtime`.
- Added review follow-up hardening around token sync policy tests, rollback block-mode checks, static-analysis tracking, migration fixture policy, and memory-hardening documentation.
- Added user-facing rollback hardening with `rollback_mode` config (`off`, `warn`, `block`) and `vault rollback-accept` for intentional restores.
- Added encrypted recovery snapshot revision metadata and unlock-time freshness reporting in `vault stats` and `vault security-audit`.
- Added a CI `staticcheck` gate and removed stale unused CLI compatibility wrappers it reported.
- Fixed KDF write-policy configuration so new vault, recovery, and shared-token saves populate authenticated container metadata from `vault-config.json` instead of silently falling back to container defaults.
- Changed new recovery and shared-token vault encryption to HKDF-SHA256 because their inputs are generated high-entropy key material, while main-vault saves keep Argon2id by default for human passwords.
- Added compact token v2 signatures that are verified with the local token master key before loading the shared token vault; legacy compact tokens remain readable through the compatibility path.
- Added focused coverage for `internal/token`, `internal/recovery`, `internal/rollback`, and `internal/paths`, bringing each package above the `80.0%` package-level target.
- Updated local coverage baselines to `49.5%` full repository and `85.1%` internal packages.

## [v0.13.1] - 2026-07-25

### Changed

- Raised the Argon2id default for new `MYMV v2` saves to `65536` KiB memory and `time=3`.
- Documented why Argon2id metadata is capped at `256` MiB during loading.
- Added a legacy format sunset policy and documented the container parser fuzz target.

## [v0.13.0] - 2026-07-23

### Changed

- Changed newly written `MYMV v2` runtime files to use Argon2id KDF metadata by default while keeping scrypt-based `MYMV v2`, `MYMV v1`, and legacy salt-plus-ciphertext files readable as deprecated compatibility formats.
- Updated storage, recovery, shared-token vault, health, reference decryptor, and documentation paths for the Argon2id default and scrypt compatibility policy.
- Updated local coverage baselines to `45.7%` full repository and `81.6%` internal packages.

## [v0.12.20] - 2026-07-23

### Changed

- `export --output` now warns that export files are persistent plaintext and asks for confirmation before writing.
- Added `export --output <file> --yes` for controlled automation that intentionally writes plaintext export files.
- Repositioned `set <key> --stdin` as the recommended documentation path for real secrets, with `set <key> <value>` kept for demos and low-risk values.
- Reframed macOS quarantine removal as an exceptional local workaround for unsigned `.tar.gz` binaries rather than normal installation guidance.
- Clarified release cadence guidance so documentation, test-only, and internal-only commits can be batched instead of producing a release for every small change.
- Updated local coverage baselines to `44.9%` full repository and `81.4%` internal packages.

## [v0.12.19] - 2026-07-22

### Added

- Added a standalone Go `tools/reference-decryptor` for the documented `MYMV` v2 main-vault format.
- Added a Python reference decryptor for the same fixture and format.
- Added a base64 compatibility fixture for the reference decryptor.
- Added a ready-to-share focused crypto review request and GitHub issue template.
- Added a storage compatibility fixture corpus covering legacy main vaults, `MYMV` v1 main vaults, `MYMV` v2 main vaults, recovery vaults, and shared token vaults.
- Added an initial migration policy skeleton for future `vault migrate` work and legacy format deprecation decisions.
- Added `vault migrate --dry-run` to preview encrypted runtime file format migration without decrypting secrets or modifying files.

### Changed

- Updated file-format and crypto-review documentation to include the reference decryptor and fixture.
- Updated GitHub Pages documentation links and project status text for the current review/audit materials.
- Updated backlog and development documentation for compatibility fixtures and migration planning.
- Updated README, user manual, man page, and migration policy for the dry-run migration preview.

## [v0.12.18] - 2026-07-18

### Added

- Added `vault sync-tokens --dry-run` to preview staged token writes without modifying runtime files.
- Added internal sync preview tests and CLI smoke coverage.

### Changed

- Dry-run output now lists import/update keys, delete keys, skipped conflicts, and legacy metadata decisions.
- Dry-run skips automatic token import and avoids saving `vault.db`, `shared-token-vault.json`, or `rollback-state.json`.
- Updated README, user manual, token sync policy, man page, backlog, and changelog.

## [v0.12.17] - 2026-07-18

### Added

- Added encrypted main-vault rollback metadata with a stable `vault_id` and monotonic `revision`.
- Added local `rollback-state.json` trusted state to remember the highest accepted main-vault revision.
- Added `doctor` and `inspect-runtime` reporting for rollback state.
- Added unit coverage for rollback metadata initialization, high-water revision handling, rollback warnings, vault ID mismatch warnings, and symlink rejection.

### Changed

- Mutating password-based saves now increment vault revision metadata and update rollback state after the encrypted vault save succeeds.
- Loading an older valid vault now emits a warning when its encrypted revision is below the trusted local high-water mark.
- Updated rollback, security, recovery, runtime, and development documentation for the initial warn-mode rollback detection behavior.

## [v0.12.16] - 2026-07-18

### Added

- Added exclusive-create helpers for sensitive runtime files.
- Added regression coverage for pre-existing main-vault transaction markers, main-vault temp files, recovery temp files, and shared-token-vault temp files.

### Changed

- Main vault transaction markers now fail if a pre-existing marker is present instead of truncating it.
- Main vault, recovery snapshot, and shared-token-vault temp files now fail if a pre-existing temp path is present instead of reusing it.
- Updated runtime security notes and backlog status for file-replacement race hardening.

## [v0.12.15] - 2026-07-17

### Added

- Added optional compact-token input via `vault use-token --token-file <path>` and `vault use-token --token-fd <fd>`.
- Added CLI smoke coverage for file-backed and file-descriptor token input.

### Changed

- Updated token usage documentation to recommend stdin, protected token files, or inherited file descriptors over direct process arguments.

## [v0.12.14] - 2026-07-17

### Added

- Added an SPDX 2.3 JSON SBOM generator based on `go list -m -json all`.
- Release packages now upload per-target `.spdx.json` SBOM assets and include them in per-target SHA-256 manifests.

### Changed

- Pinned GitHub Actions workflow dependencies to immutable commit SHAs while retaining version comments for maintenance.
- Release artifact attestations now include generated SBOM assets.

## [v0.12.13] - 2026-07-17

### Added

- Added bounded container KDF loading policy for MYMV v2 metadata before deriving keys.
- Added tests for metadata-selected scrypt parameters, unsupported KDF rejection, and excessive scrypt parameter rejection.
- Added parent-directory sync after atomic runtime-file renames and legacy runtime migration moves.

### Changed

- Main vault, shared-token vault, and recovery decrypt paths now use allowed MYMV v2 scrypt metadata when present, while legacy and MYMV v1 files keep the runtime fallback config.
- Main vault, recovery snapshot, shared-token vault, transaction marker, backup restore, and legacy migration writes now sync parent directories where supported for stronger crash consistency.

## [v0.12.12] - 2026-07-16

### Added

- Added OS-specific no-follow opens for checked sensitive runtime file opens on Unix-like systems.
- Added fallback checked opens for non-Unix platforms.
- Added regression coverage for checked writes refusing symlink targets without modifying the symlink target.

### Changed

- Updated security notes and backlog to mark no-follow runtime opens as implemented for checked runtime helpers, while keeping broader file-replacement race and crash-consistency work tracked.

## [v0.12.11] - 2026-07-15

### Added

- Added portable symlink rejection for sensitive runtime paths before startup permission hardening, legacy migration, and critical runtime writes.
- Added `doctor` failures for symlinked sensitive runtime files.
- Added tests for runtime-home, main vault, recovery snapshot, token key, shared token vault, and doctor symlink handling.

### Changed

- Updated runtime security documentation and backlog to distinguish current symlink rejection from future OS-specific no-follow open hardening.

## [v0.12.10] - 2026-07-15

### Added

- Added `vault use-token --stdin` so compact tokens can be read from standard input instead of process arguments.
- Added CLI smoke coverage for stdin-based token use.

### Changed

- Updated help, README, user manual, security notes, man page, backlog, and development docs to document stdin token input and keep version examples current.

## [v0.12.9] - 2026-07-13

### Added

- Added `vault set <key> --stdin` so secret values can be read from standard input instead of process arguments.
- Added CLI smoke coverage for stdin-based secret writes.

### Changed

- Updated help, manual, man page, security notes, README, and backlog to document stdin secret input and the remaining process-argument risk for compact tokens.

## [v0.12.8] - 2026-07-12

### Fixed

- Made the CLI-visible version injectable at release build time with `-X main.vaultVersion=<version>`.
- Updated release packaging to inject the Git tag version into Linux and macOS binaries.
- Changed local development builds to report `vdev` instead of a stale release number.
- Added regression coverage so `vault help` uses the injected version value.
- Updated release documentation and version references for the new version-injection workflow.

## [v0.12.7] - 2026-07-12

### Fixed

- Printed long recovery keys and compact tokens on a single plain line for safer copy/paste.
- Kept the boxed display only for short values that fit without wrapping.
- Updated CLI smoke tests for the single-line token output.

## [v0.12.6] - 2026-07-12

### Fixed

- Added a main-vault transaction marker to detect interrupted saves.
- Restored a valid `vault.db.bak` only when an interrupted-save marker proves recovery is appropriate.
- Cleaned interrupted first-run temp state so a cancelled initial save can start cleanly.
- Reported a clear interrupted-save error when no valid backup can be restored.
- Documented the temporary `vault.db.transaction` runtime marker.

## [v0.12.5] - 2026-07-11

### Changed

- Made CLI failures return a non-zero process status through a single top-level error boundary.
- Strengthened shared token-vault atomic saves with close-error handling and a restrictive previous-version backup.
- Sanitized control characters from audit action names.
- Updated the backlog assessment and immediate priorities after the severe review.
- Updated the CLI-visible version to `0.12.5`.

### Fixed

- Prevented an unreadable or malformed existing token master key from being silently replaced and invalidating tokens.
- Added regression coverage for token-key preservation, token-vault backups, audit sanitization, and CLI failure exit codes.
- Kept token JSON failures machine-readable while returning a non-zero process status.

All notable project changes are recorded here. Application releases use Git tags such as `v0.3.0`, and release package builds inject the tag-derived CLI-visible version with `-X main.vaultVersion=<version>`.

## [v0.12.3] - 2026-07-11

### Changed

- Added `refresh-recovery` to rewrite the recovery snapshot from the current vault after validating the recovery key.
- Added byte-slice recovery-key APIs and best-effort wiping for recovery and token encryption keys.
- Added an aggregate release `SHA256SUMS` manifest to the package workflow.
- Updated the CLI-visible version to `0.12.3`.

### Fixed

- Fixed the aggregate release `SHA256SUMS` workflow job to pass the repository explicitly when running without a checkout.

## [v0.12.1] - 2026-07-11

### Changed

- Added byte-slice storage APIs for master-password load/save paths and wiped the CLI bridge's local password byte copies after use.
- Updated the CLI-visible version to `0.12.1`.

## [v0.12.0] - 2026-07-10

### Changed

- New recovery snapshots now use a dedicated random recovery salt instead of reusing the main vault salt.
- Kept legacy shared-salt recovery snapshots readable and documented the automatic rewrite path.
- Added a non-mutating `vault doctor` note for compatible legacy recovery snapshots that still share the main vault salt.
- Updated the CLI-visible version to `0.12.0`.

## [v0.11.1] - 2026-07-08

### Changed

- Simplified main vault payload parsing by consolidating extended and legacy JSON decoding in `internal/storage`.
- Added focused storage tests for extended payloads, legacy map payloads, missing data maps, and invalid JSON.
- Updated coverage baselines to `42.6%` full repository and `86.0%` internal packages.
- Updated the CLI-visible version to `0.11.1`.

## [v0.11.0] - 2026-07-02

### Added

- Added lock acquisition timeout coverage so a busy vault lock returns a readable error instead of waiting indefinitely.

### Changed

- Split the token CLI implementation into focused key-storage, token-execution, and token-management files under `cmd/vault`.
- Changed top-level vault locking to use a bounded wait before reporting that another vault command may still be running.
- Updated coverage baselines to `42.5%` full repository and `85.9%` internal packages.
- Updated the CLI-visible version to `0.11.0`.

## [v0.10.0] - 2026-06-02

### Added

- Added `internal/health` for reusable non-decrypting runtime health metadata checks.
- Added focused tests for runtime metadata compatibility checks.

### Changed

- Moved recovery metadata compatibility logic out of `cmd/vault` doctor orchestration.
- Updated development documentation for the new internal health package.
- Updated coverage baselines to `42.2%` full repository and `86.0%` internal packages.
- Updated the CLI-visible version to `0.10.0`.

## [v0.9.0] - 2026-06-01

### Added

- Added explicit legacy sync-decision accounting when token/shared-vault imports fall back because per-key metadata is missing.
- Added tests for legacy token sync fallback decisions and clearer token sync freshness warnings.
- Added practical token sync policy examples for token writes, newer main values, newer shared values, legacy metadata fallback, and doctor warnings.

### Changed

- Made token sync freshness warnings more actionable by showing how far `shared-token-vault.json` is ahead of `vault.db`.
- Updated README and user manual guidance for staged token writes and `vault sync-tokens`.
- Updated coverage baselines to `41.9%` full repository and `85.7%` internal packages.
- Updated the CLI-visible version to `0.9.0`.

## [v0.8.0] - 2026-06-01

### Added

- Added a dedicated recovery compatibility check to `vault doctor` for non-decrypting recovery container kind, version, and crypto-parameter metadata.
- Added a recovery relationship summary to `vault inspect-runtime`.
- Added focused tests for stale recovery snapshots, incompatible recovery containers, config metadata drift, and recovery inspection output.

### Changed

- Made recovery freshness warnings more actionable by showing how far the recovery snapshot lags behind the main vault.
- Updated recovery, security, user, developer, man-page, and backlog documentation.
- Updated coverage baselines to `41.3%` full repository and `85.6%` internal packages.
- Updated the CLI-visible version to `0.8.0`.

## [v0.7.0] - 2026-06-01

### Added

- Added startup hardening for existing runtime file permissions: normal commands now tighten sensitive runtime files to `0600` when possible.
- Added tests for startup permission tightening and critical runtime path failures.

### Changed

- Kept `doctor` and `inspect-runtime` non-mutating so they report current permissions without auto-fixing them.
- Updated runtime documentation for startup permission hardening.
- Updated the CLI-visible version to `0.7.0`.

## [v0.6.0] - 2026-06-01

### Changed

- Required explicit `--show` for plaintext `get` and `search` terminal output.
- Required explicit `--stdout` for plaintext export to stdout; `export --output <file>` remains the safer file-based export path.
- Required explicit `--show` or `--json` for token `get` and token `search` plaintext access.
- Updated documentation and screenshots to show the safer plaintext-output policy.
- Updated the CLI-visible version to `0.6.0`.

## [v0.5.0] - 2026-06-01

### Changed

- Updated newly saved encrypted runtime files to `MYMV v2` containers with non-sensitive crypto metadata for algorithm, KDF, scrypt parameters, salt size, nonce size, and payload layout.
- Authenticated the `MYMV v2` header, metadata, and salt with AES-GCM AAD for main vault, recovery snapshot, and shared token vault files.
- Kept existing `MYMV v1` and legacy salt-plus-ciphertext files readable.
- Updated the CLI-visible version to `0.5.0`.

## [v0.4.12] - 2026-05-31

### Fixed

- Persisted token-vault imports even when the triggering master-password command is read-only.
- Reworked main vault atomic saves so the existing primary vault remains in place if temporary writes or backup rotation fail.
- Changed token usage accounting so failed or unauthorized token commands do not consume `max-uses`.
- Made `use-token --json` failures return a non-zero process status while keeping stdout machine-readable.
- Preserved literal `--json` values for token `set` commands unless `--json` is used as the final output flag.
- Forced restrictive `0600` permissions after rewriting token key, token registry, export, and recovery files.

### Changed

- Updated the coverage baselines to `38.9%` full repository and `86.6%` internal packages.
- Updated the CLI-visible version to `0.4.12`.

## [v0.4.11] - 2026-05-31

### Added

- Added machine-readable JSON output for `use-token` commands with `--json`, including `get`, `set`, `list`, `search`, and JSON error payloads.
- Added third-party integration documentation with subprocess examples for Python, Go, and Java.
- Added CLI smoke coverage for token JSON success and error paths.

### Changed

- Documented the Linux token key storage policy: file-backed by design for now, with Secret Service detection kept informational.
- Updated the coverage baselines to `38.3%` full repository and `86.6%` internal packages.
- Updated the CLI-visible version to `0.4.11`.

## [v0.4.10] - 2026-05-29

### Changed

- Strengthened Linux Secret Service detection to require both a DBus session and the `secret-tool` command before reporting the backend as available.
- Kept Linux token key storage on the file fallback until Secret Service storage is implemented and tested across desktop/headless environments.
- Updated documentation, backlog, and CLI-visible version to `0.4.10`.

## [v0.4.9] - 2026-05-24

### Added

- Added macOS Keychain storage support for token master-key material when `token_key_storage` is `auto` or `keychain`.
- Added migration from an existing macOS `vault-token.key` file into macOS Keychain on first token use.

### Changed

- Updated `vault doctor`, user documentation, and security documentation to describe macOS Keychain behavior and the file fallback.
- Updated the CLI-visible version to `0.4.9`.

## [v0.4.8] - 2026-05-24

### Added

- Added focused follow-up coverage for all internal packages that were below the `80.0%` package-level target: clipboard, container, lock, paths, recovery, and storage.
- Added tests for clipboard backend command wrappers, container kind/header errors, lock open failures, runtime path errors, recovery invalid JSON/finalize errors, and storage invalid JSON/container-kind/atomic backup error paths.

### Changed

- Raised the local coverage baselines to `37.0%` full repository and `86.7%` internal packages.
- Updated the CLI-visible version to `0.4.8`.

## [v0.4.7] - 2026-05-22

### Added

- Added `token_key_storage` config validation with `auto`, `file`, and `keychain` modes.
- Added best-effort OS keychain detection for future token master-key storage.
- Added `vault doctor` reporting for token key storage mode, keychain availability, and file fallback status.
- Added focused coverage for keychain detection and token key storage config validation.

### Changed

- Documented that this release detects and reports OS keychain availability but does not move `vault-token.key` storage yet.
- Made explicit `token_key_storage="keychain"` fail token commands clearly until real keychain storage is implemented.
- Updated coverage baselines to `35.6%` full repository and `83.0%` internal packages.
- Updated the CLI-visible version to `0.4.7`.

## [v0.4.6] - 2026-05-20

### Added

- Added a cleartext `MYMV` container header with a container version and file kind for newly saved encrypted runtime files.
- Added `vault doctor` and `vault inspect-runtime` reporting for encrypted runtime file format without decrypting vault contents.
- Added focused coverage for container wrapping, legacy parsing, unsupported header rejection, and non-decrypting format descriptions.

### Changed

- Kept legacy salt-plus-ciphertext vault files readable while writing new main, recovery, and shared-token vault files with the headered container format.
- Updated coverage baselines to `35.4%` full repository and `82.8%` internal packages.
- Updated the CLI-visible version to `0.4.6`.

## [v0.4.5] - 2026-05-18

### Fixed

- Fixed RPM package generation by accepting the automatically compressed `vault(1)` man page in the RPM file manifest.

### Changed

- Updated the CLI-visible version to `0.4.5`.

## [v0.4.4] - 2026-05-18

### Added

- Added a `vault(1)` man page under `docs/man/vault.1`.
- Added release workflow output for Linux `.deb`, Linux `.rpm`, and macOS `.pkg` packages in addition to the existing `.tar.gz` archives.
- Added GitHub artifact attestations for release artifacts built by the release workflow.

### Changed

- Updated README, development, security, and backlog documentation for installable packages, checksums, and artifact attestations.
- Updated the CLI-visible version to `0.4.4`.

## [v0.4.3] - 2026-05-17

### Fixed

- Fixed token max-use enforcement so a token with `--max-uses=1` can complete its first allowed command and is rejected on the next use.
- Rejected invalid token creation limits, including zero or negative durations, zero or negative max uses, malformed max-use values, and colon-delimited key patterns that would break compact token parsing.
- Made cryptographic random byte generation fail fast if the OS random source fails instead of silently returning weak random data.
- Made token cleanup logging robust for unexpectedly short token IDs.
- Enforced `max_backups` retention for timestamped manual backups.

### Changed

- Updated the coverage baselines to `34.8%` full repository and `83.3%` internal packages.
- Updated security/development documentation and the CLI-visible version to `0.4.3`.

## [v0.4.2] - 2026-05-17

### Added

- Added `inspect-runtime` to list active and legacy runtime files without decrypting vault data.

### Changed

- Added focused internal coverage for runtime path handling, empty-vault loading, storage atomic-write errors, recovery file replacement/errors, token key-file encryption, token vault parse errors, and token atomic-write behavior.
- Updated the coverage baselines to `34.6%` full repository and `83.5%` internal packages.
- Updated the CLI-visible version to `0.4.2`.

## [v0.4.1] - 2026-05-17

### Added

- Added `inspect-runtime` to list active and legacy runtime files without decrypting vault data.

## [v0.4.0] - 2026-05-17

### Changed

- Moved sensitive runtime files into `~/.myminivault/` by default.
- Added and documented `MYMINIVAULT_HOME` to override the runtime directory for tests, automation, and isolated vaults.
- Added startup migration for legacy runtime files found in the current working directory when the runtime directory does not already contain matching files.
- Added focused runtime path and legacy migration tests.
- Updated the coverage baselines to `34.7%` full repository and `80.5%` internal packages.

## [v0.3.7] - 2026-05-17

### Changed

- Moved end-to-end CLI smoke tests into the top-level `tests` package.
- Removed duplicate sync wrapper tests from `cmd/vault`; equivalent behavior remains covered by `internal/sync`.
- Removed unused CLI wrapper functions and unused logger parameters flagged by `gopls`.
- Kept audit logging redacted while simplifying call sites that no longer pass key or token identifiers.

## [v0.3.6] - 2026-05-17

### Changed

- Clarified recovery-file plus recovery-key risk across security, recovery, and user documentation.
- Added an `80.0%` internal package coverage floor to CI and documented the local coverage gate.
- Extracted command logging and shared-vault mirror policy helpers from `cmd/vault` orchestration and added focused unit coverage.
- Raised the full repository coverage baseline to `34.4%`.
- Refined the user manual with a practical pre-use checklist, common workflows, and clearer plaintext/recovery/token warnings.

## [v0.3.5] - 2026-05-17

### Changed

- Added focused `internal/token` coverage for master-key creation/loading, registry parse errors, encrypted-vault error paths, malformed token parsing, missing token-manager cases, helper functions, generated token IDs, and expiry/max-use checks.
- Raised `internal/token` coverage to `82.0%`, full repository coverage to `34.1%`, and internal package coverage to `81.2%`.
- Updated the internal coverage badge, documentation baselines, CLI-visible version, and project score.
- Switched future branch examples away from the old `codex/` prefix.

## [v0.3.4] - 2026-05-17

### Changed

- Moved clipboard backend detection and best-effort clear-if-unchanged behavior into `internal/clipboard` with focused unit coverage.
- Moved shell export rendering and restrictive export-file writes into `internal/export` with focused unit coverage.
- Kept `cmd/vault` thinner by leaving export and clipboard command handlers as CLI orchestration only.
- Updated coverage documentation, the internal coverage badge, and the CLI-visible version to `0.3.4`.

## [v0.3.3] - 2026-05-17

### Changed

- Expanded GitHub Actions CI to run formatting, `go vet`, and tests on Linux and macOS.
- Reworked `docs/security.md` into a formal threat model with assets, attacker assumptions, trust boundaries, data flows, residual risks, and incident response guidance.
- Added CI coverage reporting, a coverage artifact, coverage notes, and an internal coverage badge.
- Moved file lock handling into `internal/lock` with focused unit coverage.
- Moved redacted audit log formatting and writing into `internal/audit` with focused unit coverage.
- Moved sync metadata and import decision logic into `internal/sync` with focused unit coverage.
- Moved export/import/key validation helpers into `internal/commands` with focused unit coverage.
- Updated the CLI-visible version to `0.3.3`.

## [v0.3.2] - 2026-05-17

### Added

- Added GitHub Actions release packaging for Linux amd64, Linux arm64, and macOS arm64 archives.
- Added SHA-256 checksum files for release package assets.
- Added README install guidance for `go install`.
- Added explicit project credits in the README and CLI help output.

### Changed

- Updated the CLI-visible version to `0.3.2`.

## [v0.3.1] - 2026-05-17

### Added

- Added GitHub Actions CI for formatting, `go vet`, and `go test ./...`.
- Added real CI and Go Reference badges to the README.

### Changed

- Added focused Go doc comments for exported internal package types and functions.

## [v0.3.0] - 2026-05-16

### Added

- Added `copy <key> [--ttl=30s]` to copy secrets to the clipboard without printing them.
- Added `export --output <file>` to write shell-safe exports directly to a `0600` file.
- Added best-effort core dump disabling on supported Unix-like systems.
- Added tests for safe export file output and clipboard clear behavior.

### Changed

- `export` prints a plaintext warning to stderr when writing directly to an interactive terminal.
- Updated security and user documentation for clipboard, export, and runtime memory exposure limits.

## [v0.2.2] - 2026-05-16

### Added

- Added per-key sync metadata for main/shared vault updates and delete markers.
- Added tests for sync metadata conflict decisions.

### Changed

- Token sync now skips older shared-vault values when main-vault metadata shows a newer local update.
- Updated token sync docs and backlog score for the stronger sync policy.

## [v0.2.1] - 2026-05-16

### Added

- Added `audit_log` config support so audit logging can be disabled.
- Added `vault doctor` freshness warnings for stale recovery snapshots and shared token vaults newer than the main vault.
- Added tests for exact shell-safe export/import round trips, audit-log redaction, disabled audit logging, and doctor freshness output.

### Changed

- Reduced audit-log metadata leakage by no longer logging key names or token identifiers by default.
- Improved import parsing for shell-safe export output with apostrophes and embedded newlines.

## [v0.2.0] - 2026-05-16

### Added

- Added `vault doctor` to check runtime file permissions, config health, lock-file presence, backups, recovery, token files, and logs.
- Added CLI smoke coverage for `vault doctor`.

### Changed

- Hardened sensitive runtime file writes to prefer `0600` permissions for main vaults, backups, shared token vaults, and logs.

## [v0.1.21] - 2026-05-16

### Added

- Added `docs/recovery-policy.md` documenting recovery snapshot behavior, divergence semantics, verifier policy, and rotation caveats.

### Changed

- Linked the recovery policy from README, user manual, security model, and development docs.

## [v0.1.20] - 2026-05-16

### Added

- Added CLI smoke coverage for expired tokens, used-up tokens, token revocation, `list-tokens`, and `token-info`.
- Added CLI smoke coverage for malformed config handling.
- Added a basic import/export round-trip smoke test.

## [v0.1.19] - 2026-05-16

### Added

- Added package-level tests for `internal/storage`, `internal/token`, and `internal/recovery`.
- Added crypto coverage for tampered ciphertext rejection.

### Fixed

- Fixed legacy vault loading for old JSON payloads longer than the checksum prefix size.

## [v0.1.18] - 2026-05-16

### Added

- Added `docs/token-sync-policy.md` documenting the current main/shared vault sync policy, conflict behavior, delete semantics, and deferred decisions.

### Changed

- Clarified token command output and help text around staged token writes and `sync-tokens`.

## [v0.1.17] - 2026-05-16

### Added

- Added `docs/security.md` with the current security model, non-goals, sensitive assets, runtime-file risks, recovery limits, token boundaries, and compromise guidance.

### Changed

- Linked the security model from README and docs.

## [v0.1.16] - 2026-05-16

### Changed

- Expanded `docs/development.md` with practical commands for running the full suite, package tests, focused tests, verbose tests, cache-cleared tests, and manual smoke checks.

## [v0.1.15] - 2026-05-16

### Added

- Added `docs/user-manual.md` and `docs/development.md`.
- Added terminal-style SVG screenshots for quick start, token, and recovery workflows.

### Changed

- Reworked `README.md` into a concise project overview with links to detailed docs.

## [v0.1.14] - 2026-05-16

### Added

- Added MIT license.
- Added README badges and a project-local pixel art vault image.

### Changed

- Refreshed the README header with a concise tagline and experimental security caveat.

## [v0.1.13] - 2026-05-16

### Changed

- Reorganized `BACKLOG.md` around project assessment, risks, strategic guidance, and prioritized next steps.
- Moved product ideas below documentation, security, token sync policy, and test-depth work.

## [v0.1.12] - 2026-05-16

### Changed

- Renamed `cmd/vault` CLI wrapper files to distinguish them from similarly named `internal/...` packages.
- Kept internal package file names unchanged to follow Go package conventions.

## [v0.1.11] - 2026-05-16

### Changed

- Moved recovery key generation, validation, recovery vault decryption, and recovery file writes into `internal/recovery`.
- Kept recovery prompts and password-change CLI output in `cmd/vault`.

## [v0.1.10] - 2026-05-16

### Changed

- Moved token signing, validation, registry, and encrypted shared token vault helpers into `internal/token`.
- Kept CLI token handlers in `cmd/vault` while the refactor continues.

## [v0.1.9] - 2026-05-16

### Changed

- Moved vault load/save, checksum, and atomic write helpers into `internal/storage`.
- Kept compatibility wrappers in `cmd/vault` while the refactor continues.

## [v0.1.8] - 2026-05-16

### Changed

- Moved shared vault, recovery, token, and metadata structs into `internal/model`.
- Kept compatibility aliases in `cmd/vault` while the rest of the refactor continues.

## [v0.1.7] - 2026-05-16

### Added

- Added end-to-end CLI smoke coverage for `change-password`.
- Added backlog note for post-refactor documentation cleanup.

## [v0.1.6] - 2026-05-16

### Changed

- Moved config loading and validation into `internal/config`.
- Added concise English comments around config default/override behavior.

## [v0.1.5] - 2026-05-16

### Changed

- Moved core crypto helpers into `internal/crypto`.
- Added concise English comments around crypto boundaries and ciphertext layout.

## [v0.1.4] - 2026-05-16

### Added

- Added unit tests for crypto roundtrip and decrypt failure cases.
- Added unit tests for token pattern matching, token signing, and permission helper behavior.
- Added unit tests for key validation and import parsing.

## [v0.1.3] - 2026-05-16

### Added

- Added end-to-end CLI smoke coverage for `setup-recovery` and `test-recovery`.

## [v0.1.2] - 2026-05-16

### Added

- Added validation for `vault-config.json`, including malformed JSON, scrypt bounds, AES key size, and backup count.
- Added unit tests for config validation and loading.

## [v0.1.1] - 2026-05-16

### Changed

- Avoid creating token runtime files during ordinary master-password commands before token features are used.

### Added

- Added smoke coverage to verify ordinary password commands do not initialize token runtime files.

## [v0.1.0] - 2026-05-16

Initial tracked baseline for the current Go CLI.

### Added

- Local encrypted key/value vault CLI under `cmd/vault`.
- Master-password protected commands for `set`, `get`, `delete`, `list`, `search`, `clear`, `import`, `export`, `backup`, and `stats`.
- Password recovery setup, recovery testing, master password recovery, and password change flows.
- Temporary token system with read/write permissions, key pattern restrictions, max-use limits, expiration, token listing, revocation, cleanup, and token info.
- Main/shared token vault synchronization with explicit policy documentation.
- Inter-process file locking through `.myminivault.lock`.
- Automated CLI smoke tests for basic commands, wrong-password handling, token read/write flows, automatic token-write import, shell-safe export, recovery, and concurrent command locking.
- Unit coverage for recovery helpers and shell quoting.
- README and backlog documentation for usage, hardening work, and future product ideas.

### Changed

- Split the original vault monolith into focused files under `cmd/vault`.
- Hardened recovery key generation to use 32 secure random bytes encoded as grouped base32.
- Made recovery file writes atomic.
- Made `export` output shell-safe with POSIX single-quote escaping.
- Clarified the main/shared token vault policy so token writes are staged in the shared vault and imported by master-password commands.

### Fixed

- Prevented `change-password` from immediately overwriting the newly saved password with the old password.
- Prevented deleted keys from being restored from the shared token vault.
- Stopped wrong-password loads from falling back to `vault.db.bak` when `vault.db` exists.
- Added `Sync()` before atomic rename for main vault saves.

### Removed

- Removed the duplicate root monolith `myv.go`.
- Removed the legacy `cmd/splitter` helper after the split was complete.
