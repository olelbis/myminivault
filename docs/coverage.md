# Coverage Notes

GitHub Actions publishes a `coverage-report` artifact on every CI run. The artifact contains:

- `coverage.out`: Go coverage profile
- `coverage.txt`: function-level coverage report from `go tool cover -func`
- `internal-coverage.out`: Go coverage profile for `./internal/...`
- `internal-coverage.txt`: function-level internal package coverage report

Local baseline measured on 2026-10-24 with Go `1.27.3` (macOS arm64), selected explicitly with `GOTOOLCHAIN=go1.27.3`:

| Scope | Statement coverage |
| --- | --- |
| Full repository | 53.0% |
| Internal packages | 86.3% |
| CLI package (`cmd/vault`) | 29.4% |

These values are unchanged from the 2026-10-20 measurement with Go `1.27.2`. Both coverage runs used `-count=1` to bypass cached test results:

```bash
GOTOOLCHAIN=go1.27.3 go test -count=1 -covermode=atomic -coverprofile=/tmp/myminivault-go1273-full.out ./...
GOTOOLCHAIN=go1.27.3 go tool cover -func=/tmp/myminivault-go1273-full.out
GOTOOLCHAIN=go1.27.3 go test -count=1 -covermode=atomic -coverprofile=/tmp/myminivault-go1273-internal.out ./internal/...
GOTOOLCHAIN=go1.27.3 go tool cover -func=/tmp/myminivault-go1273-internal.out
```

The README badge is a manually maintained snapshot of internal package coverage; the CI artifact contains the measurement for each run. CLI smoke tests execute a separately compiled, uninstrumented `vault` binary, so they check behavior without contributing statement coverage to `cmd/vault`.

On 2026-11-16, the Claude review findings 1–5 branch measured `86.2%` for
`./internal/...` with Go `1.27.3` on macOS arm64 using
`go test -covermode=atomic -coverprofile=/tmp/myminivault-review-1-5-coverage.out ./internal/...`.
This scope excludes the CLI package and retains the historical baselines above.

On 2026-11-17, the Claude review findings 6–8 branch measured `85.9%`
(1,148 of 1,337 statements) for `./internal/...` with Go `1.27.3` on macOS
arm64. The full repository measured `52.7%`; the CLI package measured `29.4%`.
These results come from the successful full race/coverage run:

```bash
go test -race -covermode=atomic -coverprofile=/tmp/myminivault-review-6-8-race-coverage.out ./...
```

The internal figure filters the resulting profile to `github.com/olelbis/myminivault/internal/`
source paths. All 34 CLI smoke scenarios also passed in both the regular and
race test suites; their separately compiled subprocess binary remains
uninstrumented. Historical measurements above remain unchanged.

On 2026-11-17, the critical token/shared-vault follow-up measured `85.8%`
(1,247 of 1,453 statements) for `./internal/...` with Go `1.27.3` on macOS
arm64. The successful full race run used a separate build cache:

```bash
GOCACHE=/tmp/myminivault-critical-gocache go test -race -count=1 -covermode=atomic -coverprofile=/tmp/myminivault-critical-final-coverage.out ./...
```

The internal figure filters the resulting profile to
`github.com/olelbis/myminivault/internal/` source paths and was confirmed with
`go tool cover -func`. The regular full suite, all 35 CLI smoke scenarios,
focused final lifecycle/race tests, `go vet`, and Staticcheck `v0.8.2` passed.
The separately compiled CLI smoke subprocess remains uninstrumented. Historical
measurements above retain their original date, scope, and toolchain.

CI enforces an internal package coverage floor of `80.0%`. Full repository coverage remains informational because subprocess-based CLI smoke tests protect real behavior without raising statement coverage in `cmd/vault`.

As command-independent logic moves into `internal/...` packages, `cmd/vault` should become thinner while internal package coverage remains the main quality signal.

On 2026-11-18, the SR-1–SR-3 follow-up measured **85.4%** internal coverage
(1,275/1,493 statements) with Go 1.27.3 on macOS arm64:

```bash
GOCACHE=/tmp/myminivault-critical-gocache go test -race -count=1 -covermode=atomic -coverprofile=/tmp/myminivault-sr-internal-final.out ./internal/...
```

This final internal run includes the native backend build, injected Keychain
lifecycle, account identity/migration support, and atomic root persistence.
Actual native Keychain calls and OS ACLs are not exercised by automated tests.
Historical measurements above remain unchanged.

On 2026-12-16, workflow alignment to Go **1.27.5** was validated on macOS
arm64 with the full race/coverage suite:

```bash
GOTOOLCHAIN=go1.27.5 GOCACHE=/tmp/myminivault-go1275-bot1pkjg/gocache MYMINIVAULT_HOME=/tmp/myminivault-go1275-bot1pkjg/runtime go test -race -count=1 -covermode=atomic -coverprofile=/tmp/myminivault-go1275-bot1pkjg/coverage.out ./...
```

Internal coverage is **85.4%** (1,275/1,493 statements), above the 80% floor.
Full repository coverage is **64.5%** (2,428/3,763 statements); `cmd/vault` is
**52.5%**. The internal figure filters the full profile to
`github.com/olelbis/myminivault/internal/` and was confirmed with
`go tool cover -func`. All 35 CLI smoke scenarios passed (459.997 seconds for
the smoke package); their separately compiled CLI subprocess is uninstrumented.
Historical measurements above retain their original scope, date and toolchain.

Local actionlint v1.7.12, vet, Staticcheck v0.8.2 built with Go 1.27.5,
govulncheck v1.11.0 (no vulnerabilities found), 30-second container fuzzing,
Linux amd64/arm64 non-CGO builds, macOS arm64 CGO build, SBOM JSON generation,
formatting and diff checks also passed. Logs and profiles are under
`/tmp/myminivault-go1275-bot1pkjg` (temporary evidence, not durable fixtures).
During that validation, hosted Actions/CodeQL and installer/attestation steps
were not executed; no live Keychain access, commit, push, or release was performed.
