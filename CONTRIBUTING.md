# Contributing

Thanks for helping. A few ground rules keep the sensor trustworthy:

1. **Read-only stays read-only.** Changes that start a process other than
   osquery, write to the host, or open a listening port will not be
   accepted outside a reviewed design (see *Future: tasks* in
   `docs/protocol.md`). The one such design today is macOS's
   `run_as: console_user` (osquery behind `/bin/launchctl asuser` and
   `/usr/bin/sudo -n`, as the logged-in user; *Queries run as the logged-in
   user* in `docs/queries.md`); widening it is a design change too.
2. **The guard only gets stricter by default.** Loosening
   `internal/sqlguard` (removing a denied table or pattern) needs a security
   rationale in the PR and a test that shows what is still refused.
3. **No new dependencies without a reason.** The binary depends only on the
   Go standard library and `golang.org/x/sys`.
4. **The wire protocol is documented.** A change to request or response
   shapes updates `docs/protocol.md` and `internal/fakecore` in the same PR.

## Development

```sh
make test        # gofmt check, go vet, staticcheck, go test -race ./...
make cross       # builds every release target
```

Run against a local episki with:

```sh
EPISKI_SENSOR_STATE_DIR=$PWD/.state go run ./cmd/episki-sensor enroll \
  --server http://localhost:3000 --insecure-localhost --token-file token.txt
EPISKI_SENSOR_STATE_DIR=$PWD/.state EPISKI_SENSOR_LOG_FORMAT=text go run ./cmd/episki-sensor run
```

Commits follow Conventional Commits (`feat:`, `fix:`, `chore:`), lowercase.
Report vulnerabilities privately (see SECURITY.md), not in issues.

## CI and pull requests

Every PR runs the test matrix, the cross-builds, `govulncheck`, a gitleaks
secret scan, dependency review and CodeQL, and waits for an AI code review.
Maintainers' PRs are then fixed up and merged by automation; PRs from forks
are reviewed and merged by a maintainer. What each workflow does, and the
repository settings it relies on, are in [`.github/CLAUDE.md`](.github/CLAUDE.md).
