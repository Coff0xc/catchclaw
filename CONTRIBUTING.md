# Contributing to CatchClaw

Thank you for your interest in contributing.

## License and legal

By contributing you agree that your contribution is licensed under the [MIT License](LICENSE). Commercial use and derivative works are allowed. Unauthorized testing of systems you do not have written authorization to test remains illegal.

Read [LEGAL.md](LEGAL.md) and [SECURITY.md](SECURITY.md) before you send a patch.

- Do not contribute payloads, credentials, or target lists from real engagements.
- Do not add modules whose only purpose is to attack a named third-party production service you are not authorized to test.
- Do not file public issues that include live 0-days against third-party products; use their disclosure channel.
- Vulnerabilities **in CatchClaw** go through SECURITY.md, not a public issue.

## Tree

Supported implementation: **`go/`** (development source version declared in [buildinfo.go](go/internal/buildinfo/buildinfo.go), Go 1.26+). Published version and support status are tracked by [Releases](https://github.com/Coff0xc/catchclaw/releases) and [SECURITY.md](SECURITY.md).

The defensive product has three separately buildable programs with a shared [suite packager](docs/enterprise/suite-release.md). See the [product acceptance matrix](docs/enterprise/production-readiness.md) for integration, operations, security and field acceptance criteria.

## Development setup

```bash
git clone https://github.com/Coff0xc/catchclaw.git
cd catchclaw/go

go build -o catchclaw .
go vet ./...
go test ./...
gofmt -l .
```

From the repository root:

```bash
make build
make vet
make test
make fmt
```

## Adding a module (Go)

1. Implement `exploit.Module` (`Meta` + `Run`) in the appropriate file under `go/internal/exploit/modules/`.
2. Register it in `register.go` (`exploit.Register(...)`) **or** add a `checkDef` / `ChainDef` if it is data-driven.
3. If the module must wait on another node, add a `DependsOn` entry in `go/internal/scan/scan.go` `chainDefs`. Unlisted modules are appended as independent DAG nodes.
4. Filter challenge pages and non-API bodies (`utils.IsChallengeResponse`, `utils.IsNonAPIResponse`).
5. Every `Finding` needs severity, evidence, and remediation.
6. Run `go vet ./...` and `go test ./...`.
7. Update `CHANGELOG.md`. If you change the registered-module count, update README numbers from source (do not invent counts).

Data-driven HTTP checks (`checks.go`) are keyword/status probes. Do not label them as confirmed RCE in `Name` unless the matcher actually proves execution.

## Code style

- Follow neighboring files. Handwritten reference: `go/internal/exploit/modules/core.go`.
- English identifiers and comments. Comments only for non-obvious constraints.
- No secrets in the tree. OSINT keys stay in the environment.
- Conventional commits:

```
feat: add langflow probe matcher for auto-login
fix: skip SPA fallback on prompt_inject
docs: correct registered module counts
test: add DAG level order test
refactor: share IMDS payload list
```

## Pull requests

- One change per PR.
- Tests for new behavior when you can exercise it without a live unauthorized target (table-driven matchers, fake HTTP).
- `go vet ./...` and `go test ./...` pass.
- `gofmt` clean.
- CHANGELOG updated for user-visible changes.
- GitHub Actions workflow **CI** is green (quality, test, build/smoke, govulncheck, gitleaks, meta).
- Checklist in `.github/PULL_REQUEST_TEMPLATE.md`.

## Continuous integration

Workflows live in `.github/workflows/`. Required gate for `master` is **CI**.

| Workflow | File | When | What |
|---|---|---|---|
| CI | `ci.yml` | push / PR to `master` | `gofmt`, `go mod verify`/`tidy`, `vet`, golangci-lint, `go test -race` + coverage, host build, `catchclaw list` smoke (408), 5-way cross-compile, govulncheck, Gitleaks, YAML parse, actionlint |
| CodeQL | `codeql.yml` | `go/**` + weekly | CodeQL on `go/` |
| Release | `release.yml` | tag `vX.Y.Z` on this repository | `CGO_ENABLED=0` cross-build, LICENSE + LEGAL.md, SPDX SBOM, SHA-256, provenance attestation |

Local equivalent of the Go gate:

```bash
cd go
make ci
```

Do not add secrets, tokens, or engagement data to workflows or artifacts. OSINT keys stay in the operator environment. Release archives include LICENSE and LEGAL.md; keep it that way.

Dependabot: `gomod` (`/go`) weekly, `github-actions` weekly.
