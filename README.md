# ignoreproof

[![CI](https://github.com/omimibot/ignoreproof/actions/workflows/ci.yml/badge.svg)](https://github.com/omimibot/ignoreproof/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/omimibot/ignoreproof)](https://goreportcard.com/report/github.com/omimibot/ignoreproof)
[![Release](https://img.shields.io/github/v/release/omimibot/ignoreproof)](https://github.com/omimibot/ignoreproof/releases)

Find files that Git ignores but Docker, npm or Helm can still ship. Written in Go 1.22+ using only the standard library.

## Quickstart

```sh
go install github.com/omimibot/ignoreproof/cmd/ignoreproof@latest
ignoreproof check .
ignoreproof explain subdir/.env --dialect all
ignoreproof rules
```

From a checkout, use `go run ./cmd/ignoreproof check .` or build with `go build ./cmd/ignoreproof`.

Try putting `.env` in both `.gitignore` and `.dockerignore`. Git ignores `subdir/.env`, while Docker still includes it. Use `**/.env` in `.dockerignore` to cover both paths. Run `ignoreproof explain subdir/.env --dir . --dialect docker` to see each rule, its source line and the final verdict. Use a trailing slash for a hypothetical directory.

## Checks

| ID | Severity | What it finds |
| --- | --- | --- |
| IGN-001 | critical | A concrete Git-ignored path allowed into a build or package |
| IGN-002 | high | An exception below an excluded directory |
| IGN-003 | high | A Docker pattern that misses sensitive paths below the root |
| IGN-004 | high | An npm ignore file that drops Git exclusions without a files allowlist |
| IGN-005 | medium | A Dockerfile or *.Dockerfile without a .dockerignore |
| IGN-006 | medium | A duplicate rule or one already covered by an earlier rule |
| IGN-007 | medium | Escaped or stripped trailing spaces in Git patterns |
| IGN-008 | medium | A malformed glob or ineffective exception |
| IGN-009 | high | An actual Git-ignored file allowed into a build or package |
| IGN-010 | medium | A leading ! treated literally by Helm |

The scan treats the supplied directory as the context root. Docker checks run for a Dockerfile, `*.Dockerfile` or `.dockerignore`. npm checks run for `package.json` or `.npmignore`. Helm checks run for `Chart.yaml` or `.helmignore`. Run separate checks for independent build roots.

The analyzer generates example paths from Git rules and checks common sensitive names. It verifies each example against both policies, including excluded ancestors. A witness proves an inclusion gap for that path. It can be hypothetical. A clean report cannot guarantee that every possible filename is covered. The workspace walk checks real file names, skips `.git` and symlinks, and reads only ignore files and package metadata. It does not inspect secret contents or evaluate Dockerfile instructions, npm lifecycle scripts or generated artifacts.

## CI options

```sh
ignoreproof check . --format json --output report.json --fail-on medium
ignoreproof check . --no-disk-walk --ignore-rule IGN-006,IGN-007
```

- Choose `text` (default), `json` (schema 1.0) or `sarif` (2.1.0). Output goes to stdout unless `--output FILE` is set. File replacement is atomic and refuses symlink destinations.
- `--fail-on` accepts `critical`, `high` (default), `medium`, `low` or `none`. `--strict` overrides the threshold to `low`.
- Repeat `--ignore-rule` or supply comma-separated IDs. `--no-disk-walk` limits analysis to root policies and synthesized paths, skipping nested ignore discovery and IGN-009.
- Exit status is 0 for a passing check, 1 for findings at or above the threshold and 2 for usage or I/O errors.

### GitHub Code Scanning

This job uploads every report. Set a failing threshold and run the upload step with `if: always()` to also gate merges.

```yaml
name: Ignore policies
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: '1.24'
          cache: false
      - run: go install github.com/omimibot/ignoreproof/cmd/ignoreproof@v0.1.0
      - run: ignoreproof check . --format sarif --output ignoreproof.sarif --fail-on none
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ignoreproof.sarif
```

## Development

Run `gofmt -l .`, `go vet ./...` and `go test -race -cover ./...`. See [LICENSE](LICENSE) for the MIT license.
