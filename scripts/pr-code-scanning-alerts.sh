#!/usr/bin/env bash
#
# pr-code-scanning-alerts.sh — emit a JSON array of OPEN security findings
# for a PR head commit, so the PR autopilot can fix them without raw
# `gh api` access for the agent.
#
# Source of truth is the CodeQL / code-scanning CHECK-RUN ANNOTATIONS for
# the SHA, not the repo-level /code-scanning/alerts API: with GitHub
# default-setup CodeQL, PR-time findings are exposed as check annotations
# and do NOT appear in the alerts API until merged to the default branch.
# We also fold in any alerts the alerts API *does* return for the branch
# (established findings), deduped by location.
#
# Usage:
#   scripts/pr-code-scanning-alerts.sh <head-sha> [branch]
#
# Prints `[]` when there's nothing open. Each element:
#   { rule, severity, path, line, message, url }

set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required but not installed" >&2
  exit 2
fi

SHA="${1:?usage: $0 <head-sha> [branch]}"
BRANCH="${2:-}"

REPO_SLUG="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"
OWNER="${REPO_SLUG%/*}"
NAME="${REPO_SLUG#*/}"

TMP_ANNO="$(mktemp)"
TMP_API="$(mktemp)"
trap 'rm -f "$TMP_ANNO" "$TMP_API"' EXIT

# 1. Code scanning's result checks for this SHA, and their annotations. They
#    are the checks GitHub Advanced Security posts (`CodeQL`, …), picked by
#    app rather than by name: the `codeql (…)` workflow jobs are Actions
#    checks whose failures pr-ci-failures.sh reports, and whose annotations
#    are not findings. Every page of both reads; a read that fails adds
#    nothing (its error body is an object, not a page of annotations).
check_ids="$(gh api --paginate "repos/${OWNER}/${NAME}/commits/${SHA}/check-runs?per_page=100" \
  --jq '.check_runs[] | select(.app.slug == "github-advanced-security") | .id' 2>/dev/null || true)"

for id in $check_ids; do
  gh api --paginate "repos/${OWNER}/${NAME}/check-runs/${id}/annotations?per_page=100" 2>/dev/null || true
done | jq -s '
  [ .[]
    | arrays
    | .[]
    | select(.annotation_level == "failure" or .annotation_level == "warning")
    | { rule: .title,
        severity: .annotation_level,
        path: .path,
        line: .start_line,
        message: .message,
        url: (.blob_href // "") } ]' > "$TMP_ANNO"

# 2. Established alerts the alerts API returns for the branch ref (if any),
#    every page. `--paginate` prints one array per page; they are joined
#    here, and anything that is not a page of alerts (an error) drops out.
echo '[]' > "$TMP_API"
if [ -n "$BRANCH" ]; then
  # The whole ref is URL-encoded: a branch name may hold `&`, `#`, `+` or `%`.
  ref="$(jq -rn --arg r "refs/heads/${BRANCH}" '$r | @uri')"
  raw="$(gh api --paginate \
    "repos/${OWNER}/${NAME}/code-scanning/alerts?ref=${ref}&state=open&per_page=100" \
    2>/dev/null || true)"
  if [ -n "$raw" ]; then
    jq -s '
      [ .[]
        | arrays
        | .[]
        | { rule: .rule.id,
            severity: (.rule.security_severity_level // .rule.severity),
            path: .most_recent_instance.location.path,
            line: .most_recent_instance.location.start_line,
            message: .most_recent_instance.message.text,
            url: .html_url } ]' <<< "$raw" > "$TMP_API" 2>/dev/null || echo '[]' > "$TMP_API"
  fi
fi

# 3. Merge + dedupe by (path, line, rule).
jq -s 'add | unique_by([.path, .line, .rule])' "$TMP_ANNO" "$TMP_API"
