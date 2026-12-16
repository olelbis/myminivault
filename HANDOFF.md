# Project Handoff

Read this file and `AGENTS.md` when starting a new session. Open other documents
only as needed; Git history and `CHANGELOG.md` contain completed work.

## Current Work

- Claude findings 1–8 and grouped Dependabot updates are merged (PRs #5, #17–20). The critical token/shared-vault follow-up is merged in [PR #21](https://github.com/olelbis/myminivault/pull/21) on 2026-11-18 (`0dca085`), with all CI/security checks successful. Its local/remote branch was removed after CodeQL completed; local `main` is aligned with `origin/main`. No release is prepared.
- All five reported cases were reproduced against baseline `4ad5efb` using fake secrets in `/tmp/myminivault-critical-*`: unrelated main-vault exposure, usage reset, restore reimport, key/vault mismatch, and tombstone bypass. Reads also reproduced implicit replacement-key creation. Regression tests cover the fixes and the create/use/import/cleanup/revoke/restore/recovery/rotation lifecycle.
- Shared snapshots now contain active read scopes and authorized pending writes, not the full main vault. Write-only grants do not copy existing values. Counters merge monotonically before cleanup/rebuild, imports require unchanged known write grants, and tombstones precede legacy fallback. Successful saves remove obsolete token backups. A durable `.reconcile` marker blocks stale token use after interrupted writes; authenticated `sync-tokens` repairs it. Migration moves the barrier first, preserves conflicting runtime bundles, and handles canonical directory aliases; permission checks/inventory include all artifacts.
- Upgrade action: run `vault sync-tokens` with the master password to initialize scoped shared state. Existing v3 strings remain usable subject to their grant/expiry/count. Restore and password recovery revoke historical grants. Rotation requires the master password and preserves pending writes first. Recovery preserves readable token state separately in a private archive encrypted with the new password. Restore similarly archives state if the current main cannot be opened; ordinary commands refuse to initialize over orphaned token state. An unreadable token snapshot stops reset before replacement.
- Keychain lifecycle is covered through an injected macOS store (read-only lookup, explicit migration, missing keys, successful/failed rotation). No live personal Keychain access or OS ACL verification is claimed. The shared root key still exposes all retained read scopes and pending writes; per-token cryptographic isolation requires a separate design. See [token policy](docs/token-sync-policy.md).
- Validation on 2026-11-17 with Go 1.27.3 (macOS arm64): focused lifecycle/tombstone/Keychain/interruption tests, the full Go suite, full race/coverage run (all 35 CLI smoke scenarios), final focused race checks, `go vet ./...`, Staticcheck v0.8.2, gofmt, documentation links, and `git diff --check` passed. Internal coverage is 85.8% (1,247/1,453 statements), above the 80% floor; see [coverage notes](docs/coverage.md).
- Workflow: each task branch ends in a PR. The user follows remote CI and handles merge unless explicitly delegated. Current preferred toolchain is Go 1.27.5; module minimum is 1.27.0. Preserve historical coverage and release records.

## Next Task And Instruction

SR-1–SR-3 are merged in [PR #22](https://github.com/olelbis/myminivault/pull/22) on 2026-11-18 (`190c422`). CI and Security Scanning completed successfully, including CodeQL analysis/upload. After the user authorized cleanup, local `main` was fast-forwarded and the local/remote `token-key-security` branch removed. No release is prepared. Native Security.framework writes remove root bytes from process arguments while retaining the Base64 item format; the macOS release build now enables CGO. Read/delete compatibility still uses `security`. Canonical absolute accounts isolate runtime directories; read-only lookup falls back to the original legacy path spelling, and authenticated creation copies/verifies that key without deleting a potentially shared legacy item. File roots now use exclusive random staging, file sync, atomic rename, and directory sync. See [review and implementation record](docs/token-security-review-2026-11-18.md) and [token policy](docs/token-sync-policy.md).

Validation on 2026-11-18 with Go 1.27.3 (macOS arm64): full race suite including all 35 CLI smoke tests, final focused migration/Keychain regressions, final internal race/coverage run (85.4%, 1,275/1,493 statements), `go vet`, Staticcheck v0.8.2, native macOS build, Linux non-CGO cross-build, Darwin non-CGO backend tests, gofmt, documentation links, and `git diff --check` passed. No live Keychain access occurred. Logs/profiles are under `/tmp/myminivault-sr-*`; see `docs/coverage.md`. Remote CI and Security Scanning passed for PR #22.

Native Keychain probe expanded on 2026-11-27 in
`tools/keychain-isolated/`: pinned native-source hash, path/account/session and
ownership guards, separate ad hoc signed ACL helper, two-Keychain isolation,
locked/no-UI, concurrent writes, interrupted child, default ACL inspection,
interactive deny/allow-once/retry, explicit-path compatibility commands, and
scoped cleanup/recovery with timestamped result logs. See
[procedure and limits](docs/keychain-isolated-validation.md).
Production storage is unchanged; no live or personal Keychain access occurred.
The dedicated `myminivault-test` account does not exist (`eDSRecordNotFound`).
The user authorized proceeding with account setup/live work (`vai`). The account
is still absent. Managed approval rejected even `sudo -n true` because privilege
escalation bypasses managed session boundaries; no alternate elevation was tried.
The user must create the standard account locally and open its graphical session.
A source-only bundle is prepared to transfer only probe/backend sources; its
SOURCE_COMMIT record supports preparation without copying Git/runtime metadata.
Bundle: `/tmp/myminivault-keychain-source-yneiogwg.tar.gz` (13 files, SHA-256
`ab1eeafba663d8cf3f092849cec2bbf45ff716a41f626f2fb071d6b63ab1d5e1`).
Archive inventory and bundled source pin/commit resolution were checked. The
current Codex process remains the personal user; execute from Codex/Terminal
inside the dedicated account, not via an attempted privilege bypass.
Account setup and its active graphical session are required before live work.

Offline: Go 1.27.3, macOS arm64; both CGO binaries compile and their ad hoc
signatures verify. All 21 offline Go tests and three Python safety tests pass;
live entry points skip and the runner rejects the personal account. The final
staged offline race suite, staged/repository vet, Python syntax, gofmt and diff
checks passed. Evidence is under `/tmp/myminivault-keychain-rfy3wqsu`.
Expected file-based Keychain API deprecation warnings remain visible.
The probe is preserved in local commit `9ccb0e2` after rebasing onto
`origin/main` (`518370c`). Local `main` matches that remote commit. No live
Keychain validation or release has occurred. The user authorized local review
and a commit of the workflow alignment on `keychain-isolation-preparation` on
2026-12-16. The user subsequently authorized pushing the branch and opening a
PR to `main`, including local validation. Merge and release remain unauthorized.

Go 1.27.5 workflow alignment completed locally on 2026-12-16: all seven
CI/security/release Go selections match `go.mod`; current documentation and the
README badge are aligned. Full race/coverage suite (35 CLI smoke scenarios),
vet, Staticcheck v0.8.2 built with Go 1.27.5, govulncheck (no vulnerabilities),
actionlint v1.7.12, 30-second fuzzing, Linux amd64/arm64 builds, native macOS
arm64 CGO build, SBOM JSON, formatting and diff checks passed. Internal coverage
is 85.4% (1,275/1,493); see [coverage](docs/coverage.md) and
[analyzer support review](docs/static-analysis.md). Logs/profiles:
`/tmp/myminivault-go1275-bot1pkjg`. Hosted Actions/CodeQL and installer uploads
were not run. Diff review, the seven-version consistency check and actionlint
passed again before the authorized local commit. The alignment and its current
documentation are recorded in local commit `0ead991`. Push and PR creation
were subsequently authorized; no merge or release is authorized.

Publication handoff: the user authorized push and PR creation for
`keychain-isolation-preparation` targeting `main`. The PR covers the isolated
Keychain probe and Go 1.27.5 alignment. The user follows hosted CI and reviews
the PR; remote check results are not implied by the local checks below.

Next: review the PR and hosted CI/security results. Leave merge and release to
the user; do not delete branches before a confirmed merge, explicit cleanup
authorization and finished CodeQL uploads. Relevant files:
`.github/workflows/{ci,security,release-packages}.yml`, `go.mod`,
`docs/development.md`, `docs/static-analysis.md`, and `docs/coverage.md`.
The local checks above have passed; no further code checks are needed unless
review changes the implementation. Preserve historical validation records.

Deferred Keychain action: arrange the dedicated account/session with the user,
prepare from project source in that account, review the generated patch/manifest,
then run automatic and interactive phases and record actual outcomes, including
cleanup failures. Never use personal Keychains, runtime vaults, or credentials.
Native probe compilation does not validate the unmodified CLI/release identity;
process-boundary kills do not establish power-loss durability. Keep per-token
cryptographic design separate and preserve shared legacy roots.

Relevant files: `tools/keychain-isolated/`, `docs/keychain-isolated-validation.md`,
`internal/keychain/save_darwin.go`, `internal/keychain/keychain.go`, and
`docs/token-security-review-2026-11-18.md`. Required checks: Python safety tests,
CGO compilation, offline Go tests/race, repository/staged vet, gofmt and diff
checks. If production behavior changes, also run full/focused/race tests and
internal coverage >=80%.

> Project: myminivault. Working directory: <absolute path to the myminivault checkout; resolve before starting>. Read AGENTS.md and HANDOFF.md; review the keychain-isolation-preparation PR to main and its hosted CI/security results, using the recorded local verification as context. Do not merge, release, or clean up branches without explicit authorization. Keep live Keychain validation confined to a dedicated test account.

## Sources Of Truth

- Release version: `VERSION`; release history: `CHANGELOG.md`.
- Go requirements: `go.mod`; CI and packaging: `.github/workflows/`.
- Usage: `README.md`, `docs/user-manual.md`.
- Build/tests/releases: `docs/development.md`.
- Security reports: `SECURITY.md`; threat model: `docs/security.md`.
- Contribution process: `CONTRIBUTING.md`.

## Useful Checks

```bash
git status --short --branch
go version
go test ./path/to/affected/package
git diff --check
```

For behavior changes, follow the broader verification rules in `AGENTS.md`.
Keep this file short; update current work at meaningful handoffs rather than
copying the backlog, changelog, test logs, or entire conversation here.
