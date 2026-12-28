# .github/CLAUDE.md

CI and PR automation for episki-sensor, ported from episki core's pipeline
and adapted to Go and to a **public** repository. Each workflow's header has
the full reasoning; this file is the map and the maintainer checklist.

## Workflows

| File | Trigger | What it does |
|---|---|---|
| `ci.yml` | push to `main`, PR | `test` on Linux, macOS and Windows (gofmt, `go vet`, staticcheck, `go test -race`), `build` for six GOOS/GOARCH targets, `bundled osquery` (fetch, verify and run the pinned osquery; build the unsigned macOS pkg), `windows msi` (build the x64 MSI and install / uninstall it on the runner), `goreleaser-check`, `actionlint` over every workflow, `ci-ok` (passes only if all of those did) |
| `security.yml` | push to `main`, PR to `main`, weekly | `govulncheck` (reachable vulnerabilities in modules and the pinned toolchain's stdlib), `secret-scan` (gitleaks over the history behind `HEAD`, checksum-verified binary, `.gitleaks.toml`), `dependency-review` (PRs only) |
| CodeQL (default setup) | GitHub-managed: push and PR to `main`, weekly | Code scanning for `go` and `actions`, configured in Settings → Code security. There is no workflow file: GitHub refuses an advanced `codeql.yml` while default setup is on |
| `release.yml` | `v*` tag | GoReleaser draft release (binaries, deb/rpm, image), then `macos-pkg` (installer + uninstaller pkgs, signing and notarization when the secrets exist) and `windows-msi` (x64 + arm64 MSIs) in parallel, all signed and verified (a final release fails in `signing-preflight` without every signing secret; docs/packaging.md#signing), then `checksums`: stable-named copies and deployment files, one `checksums.txt` for every asset, a GitHub artifact attestation (SLSA provenance) for every asset and a keyless Sigstore signature `checksums.txt.sigstore.json` (docs/packaging.md#verify-a-download) |
| `review-gate.yml` | `pull_request_target` | Commit statuses `copilot-review` and `guardrails-review`, pending until that AI reviewer has reviewed the PR. The Guardrails leg passes at once unless the repo variable `GUARDRAILS_REVIEW` is `on` |
| `pr-handoff.yml` | `pull_request_target`, every 15 min | Labels a maintainer's ready same-repo PR `autopilot` and arms auto-merge (squash) with `AUTOPILOT_GH_TOKEN`; the sweep re-arms what GitHub disarmed |
| `pr-autopilot.yml` | `ci` or `security` failing, `CodeQL` or `review-gate` completing, `autopilot` label, dispatch | Claude fixes CI failures, CodeQL alerts and AI review threads, pushes `[pr-autopilot]` commits (capped at 4 in a row), and resolves threads by the rulebook in `.claude/skills/steward/SKILL.md` |
| `dependabot-auto-merge.yml` | `pull_request_target` | Approves and auto-merges Dependabot Go module and github-actions **patch and minor** updates; everything else waits for a person |

`dependabot.yml` proposes gomod and github-actions updates weekly, each
ecosystem grouped into one PR, with a 7-day cooldown (30 for a Go major).

`scripts/pr-*.sh` decide whether the autopilot may work on a PR, build its
defect list, and are the only way it replies to or resolves a thread. The autopilot runs the **default branch's**
copies of them and of the rulebook, never the PR's.

## Public-repo rules (keep them)

- **Forks never get secrets or a write token through our code, and are never
  handed off or autopiloted.** `pr-handoff.yml` acts on same-repo PRs only;
  `pr-autopilot.yml` checks the head repository in its `if` and then
  `scripts/pr-autopilot-gate.sh` reads `isCrossRepository` live for every
  trigger, manual dispatch included — before the fixer queues and again once
  it holds the PR's slot. A fork's PR is reviewed and merged by a maintainer
  by hand.
- **Never check out PR code in a `pull_request_target` job.**
  `review-gate.yml`, `pr-handoff.yml` and `dependabot-auto-merge.yml` only
  call the API. Don't add `pull_request_target`, `issue_comment` or
  `pull_request_review` triggers to `pr-autopilot.yml`.
- **Event data reaches a script only through `env`**, quoted. Never
  `${{ github.event.* }}` inside `run:`.
- **Who may arm or autopilot is checked live**: the PR author and the actor
  (or the last labeller) must hold write, maintain or admin, from the
  collaborators permission API. `author_association` is not enough.
- **Only the listed AI reviewers' words reach the agent**, matched by exact
  login *and* by being a GitHub App account (`scripts/pr-review-bots.sh`):
  anyone can comment here, and anyone can register a user named after a bot.
- Pin every action by full commit SHA with its exact version comment. Lint
  workflow changes with `go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12`
  and `uvx zizmor .github` before pushing; `zizmor: ignore[...]` comments
  carry their reason inline.

## One-time settings for a maintainer

None of these are applied by the workflows. Until they are, the checks run
but nothing is enforced and nothing merges itself.

1. **Repository secrets** (Settings → Secrets and variables → Actions):
   - `ANTHROPIC_API_KEY` — the autopilot's model key.
   - The release signing secrets listed in
     [docs/packaging.md](../docs/packaging.md#signing) (Apple: same names
     and values as `episki/desktop`; Windows: Azure Artifact Signing).
     Without them a final `v*` tag fails at `signing-preflight`.
   - `AUTOPILOT_GH_TOKEN` — a fine-grained PAT, **this repository only**:
     Contents read/write, Pull requests read/write, Actions read, Metadata
     read. Do **not** grant Workflows, so the autopilot cannot push changes to
     `.github/workflows/`. It pushes fixes (so CI re-runs) and arms
     auto-merge (so the merge runs `main`'s checks).
2. **Repository variable** `GUARDRAILS_REVIEW` = `on`, only once step 8 is
   done. Unset, the `guardrails-review` status passes at once.
3. **Labels** `autopilot` and `dependencies` exist (Issues → Labels).
4. **General**: *Allow auto-merge* on (`allow_auto_merge`); *Automatically
   delete head branches* recommended.
5. **Actions → General**: workflow permissions *Read repository contents*
   (read-only default `GITHUB_TOKEN`); *Allow GitHub Actions to create and
   approve pull requests* on (Dependabot approvals use `GITHUB_TOKEN`); fork
   PR workflows *Require approval for all external contributors*.
6. **A `main` protection ruleset** (Settings → Rules → Rulesets), targeting
   the default branch: require a pull request (approvals optional: a
   required approval blocks the hand-off for a sole maintainer), require
   conversation resolution, block force pushes and deletion, and require
   these status checks, pinned to the GitHub Actions app:
   - `test (ubuntu-latest)`, `test (macos-latest)`, `test (windows-latest)`
   - `build linux/amd64`, `build linux/arm64`, `build darwin/amd64`,
     `build darwin/arm64`, `build windows/amd64`, `build windows/arm64`
   - `bundled osquery (ubuntu-latest)`, `bundled osquery (macos-latest)`,
     `windows msi`
   - `goreleaser-check`, `actionlint`
   - `govulncheck`, `secret-scan`, `dependency-review`
   - a *Require code scanning results* rule for CodeQL (default setup posts
     `CodeQL`, not per-language jobs), with explicit blocking thresholds:
     *Security alerts* **High or higher** and *Alerts* **Errors**. A CodeQL
     run that finds something still succeeds, so this rule, not a status
     check, is what keeps auto-merge from landing a PR over a new finding
   - `copilot-review`, `guardrails-review`

   Add each one only after the workflow that posts it is on `main`, or every
   open PR blocks on a check nothing posts.
7. **CodeQL**: default setup on (Go and actions, extended suite). It is
   already on; that is why the repo has no `codeql.yml`.
8. **Secret Protection**: secret scanning and push protection on (Settings
   → Code security).
9. **Zenable**: add `episki/sensor` to the AI Guardrails app's repository
   selection, then do step 2.
10. **Copilot code review**: the `Automatic Copilot code review` ruleset
    already covers this repo; keep *Review new pushes* **off**, or a review
    can land after auto-merge has merged.
