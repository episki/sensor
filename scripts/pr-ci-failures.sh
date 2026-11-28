#!/usr/bin/env bash
#
# pr-ci-failures.sh — emit a JSON array of the FAILED CI check runs for a
# commit SHA, so the PR autopilot knows which gates broke (and which
# workflow run to pull logs from) without raw `gh api` access for the
# agent.
#
# Usage:
#   scripts/pr-ci-failures.sh <head-sha>
#
# Prints `[]` when every check passed. Excludes the autopilot's own check
# so it never reacts to itself, and GitHub code scanning's result checks
# (app `github-advanced-security`, e.g. `CodeQL`): their findings reach the
# autopilot with locations through pr-code-scanning-alerts.sh, which reads
# the same checks. The `codeql (…)` workflow jobs are ordinary Actions checks
# and stay in: when one fails, init, extraction or the SARIF upload broke,
# and that has no finding to report, only a log.
#
# Each element: { name, conclusion, run_id, url }
#   run_id is the Actions workflow run id (for `gh run view <run_id>
#   --log-failed`), parsed from the check's details_url; null if not an
#   Actions check.

set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required but not installed" >&2
  exit 2
fi

SHA="${1:?usage: $0 <head-sha>}"

REPO_SLUG="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"
OWNER="${REPO_SLUG%/*}"
NAME="${REPO_SLUG#*/}"

gh api --paginate \
  "repos/${OWNER}/${NAME}/commits/${SHA}/check-runs?per_page=100" \
  --jq '.check_runs[]' \
  | jq -s '
    [ .[]
      | select(.status == "completed")
      | select(.conclusion == "failure" or .conclusion == "timed_out")
      | select((.name | ascii_downcase | test("autopilot|fix-review|review-comment")) | not)
      | select(.app.slug != "github-advanced-security")
      | { name,
          conclusion,
          run_id: ( if (.details_url // "") | test("/runs/[0-9]+")
                    then ((.details_url) | capture("/runs/(?<id>[0-9]+)").id)
                    else null end ),
          url: .html_url } ]'
