# Isolated native Keychain validation

Updated 2026-11-27. The expanded probe is compiled and verified offline. Live
validation is pending: the dedicated `myminivault-test` account does not exist
(`dscl` returned `eDSRecordNotFound`). No live Keychain operations have run.

## Boundary and limits

Production `Store{}` still uses the default Keychain context. The probe builds a
separate scoped copy; production code and runtime vaults are never invoked.

`tools/keychain-isolated/prepare.py` pins the reviewed native writer by SHA-256,
then adds an explicit `SecKeychainOpen` path, `kSecMatchSearchList` for update,
and `kSecUseKeychain` for add. It preserves the in-memory Base64 write path and
default item ACL policy. Review `native-scope.patch` in the generated directory.
The native support bridge uses the same scoped search for read/delete/ACL
inspection and controls only the compiled disposable Keychain paths. Opening a
missing target cannot fall back to a default Keychain.

Apple documents the file-based selectors in [TN3137](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains),
[kSecMatchSearchList](https://developer.apple.com/documentation/security/ksecmatchsearchlist)
and [kSecUseKeychain](https://developer.apple.com/documentation/security/ksecusekeychain).
[User interaction](https://developer.apple.com/documentation/security/keychains)
is disabled in the automatic phase. It is process-local, so compatibility calls
to `security` run only in the interactive phase; they always carry the explicit
Keychain path. [ACL contents](https://developer.apple.com/documentation/security/secaclcopycontents(_:_:_:_:))
are inspected without changing trusted applications or partition lists.

Every native bridge call requires all of these:

- Explicit `MYMINIVAULT_LIVE_KEYCHAIN_TEST=dedicated-account-only` opt-in.
- Actual unprivileged macOS user `myminivault-test`, owning the active graphical
  session (`/dev/console`); changing UID from a personal session is insufficient.
- A compiled path within a private, owned, mode-0700 staging directory directly
  under `/private/tmp` (the ordinary `/tmp` alias is accepted).
- An absent or regular owned Keychain file, with no final symlink. Only the
  compiled sandbox, decoy and deliberately missing paths are accepted.

The runner independently checks the account/session, directory, manifest hashes
and symlinks before enabling the probe. It supplies a minimal child environment
and `MYMINIVAULT_HOME` within the stage. Keychain roots and passwords are public
fake test values. No personal credentials, runtime files, Apple ID, search-list
inventory, or default-Keychain lookup are needed.

Two ad hoc signed executables have different identifiers and content hashes.
This evaluates those identities, not a release package or arbitrary signing
configuration. A process kill near a write boundary does not prove an in-flight
Security.framework interruption or power-loss durability inside securityd.
File-based API SDK deprecation warnings are expected and remain visible.

## Offline preparation

From the repository root on macOS with Go 1.27.3 and Command Line Tools:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/keychain-isolated/test_preparation.py
python3 tools/keychain-isolated/prepare.py
```

The final output is a private `/tmp/myminivault-keychain-*` directory, containing
sources, reviewed isolation patch, source/build hashes, source commit, Go/SDK
versions, runner and two compiled binaries. Preparation uses CGO, a private Go
cache and certificate-free ad hoc signing. It executes no Keychain operation.
With the opt-in unset, `probe.test -test.v` runs offline tests and skips live
entry points. Do not set the live opt-in in a personal account.

## Dedicated-account live procedure (pending)

1. Create an ordinary disposable macOS account named `myminivault-test`, without
   Apple ID, imported Keychains or personal files. Log into its graphical session.
   Account creation/login requires user participation; do not send credentials
   through chat. Do not create the account or start live work from an assumed yes.
2. Make this working source (including the uncommitted probe) readable in that
   account, using only project source. Prepare again there. Do not reuse a stage
   owned by the personal account. Review the generated isolation patch/manifest.
   A source-only archive may include `SOURCE_COMMIT` instead of Git metadata;
   preparation validates that record and still pins the native source hash.
   Extract it into a fresh directory owned by the dedicated account. Open Codex
   or Terminal there: this personal-account process cannot change its identity
   by switching the visible graphical session.
3. In that account's Terminal, assign `STAGE` to the printed directory, then run:

   ```sh
   python3 "$STAGE/run.py" --phase automatic
   python3 "$STAGE/run.py" --phase prompts
   ```

   The runner provisions/deletes only `sandbox.keychain-db` and
   `decoy.keychain-db`. Existing files cause fixtures to refuse reuse. It never
   creates `missing.keychain-db`. Native creation/deletion may affect the
   disposable account's search list; that is another reason a personal account
   is prohibited. Do not manually broaden trust with `-A`, Always Allow or
   partition-list changes to force a pass.
4. During the prompt phase, follow the explicit action messages in the stage's
   timestamped prompts log: cancel the sandbox unlock; deny the distinct helper;
   allow it once; deny it again; allow once any `security` compatibility read.
   Inspect the log with `tail -f` in another Terminal window if needed. Enter
   only the public fake Keychain password `myminivault-public-test-only` if the
   disposable Keychain requests it. Stop if a prompt identifies another
   Keychain. Record observed prompt text/action without personal screenshots.
5. Each phase records logs, OS build, architecture, exit status, cleanup status
   and remaining Keychain filenames in timestamped JSON. Preserve these with
   `manifest.json`. Compilation, a skipped test, or an access error without an
   observed prompt must not be reported as successful prompt validation.
6. Cleanup is attempted after failures/timeouts as well as success. The runner
   kills only its own probe process group before launching scoped recovery.
   If interrupted externally, run `python3 "$STAGE/run.py" --phase cleanup`
   from the same dedicated account. A failed cleanup is a failed phase; retain
   the exact path for review. Remove the disposable account through the agreed
   macOS procedure after preserving redacted evidence. Never delete personal
   Keychains or change their defaults/search lists.

## Evidence matrix

All live rows are implemented but **not run**. Offline checks do not satisfy them.

| Scenario | Implemented observation |
| --- | --- |
| Native lifecycle | Missing read/delete, create, update, exact 32-byte readback, delete, final absence |
| Cross-Keychain | Same service/account in a decoy retains its root across sandbox create/update/delete; absent target fails without creation |
| Locked, no UI | Confirm lock, capture read/write errors and actual delete outcome, unlock and verify unchanged-or-deleted state, retry update |
| Concurrent | Eight create/update writers; only successful writes or duplicate-create races accepted; final root is a complete submitted value |
| Interrupted | Child handshake at write boundary; kill at three delays, read from a fresh Keychain handle, accept only old/new complete root; timing limits logged |
| Default ACL | Inspect only fake item's decrypt ACL counts/flags; reject unrestricted decrypt ACL; same executable reads successfully |
| Distinct caller | Separately signed helper must fail to read with UI disabled, returning an access-related OSStatus |
| Unlock prompt | User cancels unlock write; after explicit fake-password unlock the original root remains intact |
| ACL prompt/retry | Deny helper, allow once, deny again; successful allow-once must not permanently trust helper |
| Compatibility CLI | Explicit-path `security` read, delete and missing lookup; UI/trust identity recorded separately |
| Cleanup | Fixture cleanup plus runner recovery; no sandbox/decoy/missing Keychain files remain |

A locked Keychain's delete policy is measured, not assumed: if deletion succeeds,
the probe requires absence after unlock; otherwise it requires an access error
and the original value. Unexpected outcomes fail rather than trigger fallback.
No file-root fallback is implemented by this isolated package. The vault CLI's
migration/rotation lifecycle remains covered by existing injected-store tests.

## Offline evidence

Initial preparation on 2026-11-27: Go 1.27.3, macOS arm64, 20 original backend
tests passed; the original lifecycle probe skipped. Repository/staged vet,
formatting and diff checks passed. These are historical offline results.

Expanded probe on the same date: both CGO binaries compile and their ad hoc
signatures verify. All 21 offline Go tests and three Python safety tests pass;
live/child/recovery entry points skip with opt-in absent. The runner refuses
the personal account before provisioning. Python safety checks reject native
source drift outside replacement anchors, tampered artifacts and symlinks.
The final staged offline `go test -race -count=1 .`, staged/repository `go vet`,
Python syntax, gofmt and diff checks also pass. Final artifacts/logs are under
`/tmp/myminivault-keychain-rfy3wqsu` (temporary, not durable fixtures).
Live ACL/prompt, concurrency, interruption and cleanup outcomes remain pending.
No new project coverage percentage is claimed; production code is unchanged.
