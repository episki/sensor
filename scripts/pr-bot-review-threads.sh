#!/usr/bin/env bash
#
# pr-bot-review-threads.sh — emit a JSON array of the review threads on a
# PR that (a) are unresolved and (b) were opened by an AI reviewer bot
# (Copilot / AI Guardrails / GitHub Advanced Security / code-quality).
#
# pr-autopilot.yml runs the default branch's copy of this script (not the
# PR's), so the agent never needs `gh api` itself (which is denied) — the
# workflow precomputes the work list, cheap-exits when it's empty, and hands
# the JSON to Claude.
#
# (b) is a trust boundary, not a convenience filter. Each `body` here is
# handed to an agent that can push to the PR branch, so it must come from a
# reviewer we chose, never from whoever can comment on the PR. The reviewers
# are listed, and matched exactly, in scripts/pr-review-bots.sh.
#
# Outdated threads are included and flagged: the line they point at has
# changed, but an unresolved outdated thread still holds auto-merge.
#
# Threads that already have replies are included, with the replies. PR
# Steward (login `claude`) answers many of these threads before the autopilot
# runs; skipping every thread it had touched left the ones it held open with
# nobody to close them, and auto-merge waits on every thread. The autopilot
# reads the replies and applies .claude/skills/steward/SKILL.md: close what is
# settled, leave what needs a person. Under the same trust boundary, a reply's
# `body` is passed only when its author is a listed reviewer or PR Steward;
# anyone else's reply arrives as `{ author, body: null, person: true }`, which
# is enough to leave the thread for a human and carries none of their text.
#
# A thread with more comments than one page holds is flagged `truncated`, so
# the autopilot never closes it on a partial history. A PR with more threads
# than one page holds fails the script instead of returning a partial list.
#
# Usage:
#   scripts/pr-bot-review-threads.sh <pr-number>
#
# Reads owner/repo from the current git remote. Requires `gh` authenticated
# with `pull-requests: read`. Prints `[]` when there is nothing to do.
#
# Each element:
#   { thread_id, comment_id, path, line, outdated, truncated, body, author,
#     replies: [{ author, body, person }] }

set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required but not installed" >&2
  exit 2
fi

PR_NUMBER="${1:?usage: $0 <pr-number>}"

# shellcheck source=scripts/pr-review-bots.sh
source "$(dirname "${BASH_SOURCE[0]}")/pr-review-bots.sh"

REPO_SLUG="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"
OWNER="${REPO_SLUG%/*}"
NAME="${REPO_SLUG#*/}"

# PR Steward's login (the Claude GitHub App), matched exactly like the
# reviewers (lowercased, any `[bot]` suffix removed) and, like them, only on a
# Bot account: a user who registered `claude` gets no trust.
STEWARD_LOGIN='claude'

# shellcheck disable=SC2016 # GraphQL variables, not the shell's
THREADS="$(
  gh api graphql -f query='
    query($owner: String!, $name: String!, $num: Int!) {
      repository(owner: $owner, name: $name) {
        pullRequest(number: $num) {
          reviewThreads(first: 100) {
            pageInfo { hasNextPage }
            nodes {
              id
              isResolved
              isOutdated
              comments(first: 100) {
                pageInfo { hasNextPage }
                nodes { databaseId path line body author { login __typename } }
              }
            }
          }
        }
      }
    }' \
    -F owner="$OWNER" -F name="$NAME" -F num="$PR_NUMBER"
)"

jq --argjson bots "$REVIEW_BOT_LOGINS" --arg steward "$STEWARD_LOGIN" "$REVIEW_BOT_JQ"'
  .data.repository.pullRequest.reviewThreads as $t
  | if $t.pageInfo.hasNextPage
    then error("more than 100 review threads; this script reads one page")
    else . end
  | [ $t.nodes[]
    | select(.isResolved == false)
    | .comments.nodes as $c
    | select($c[0].author | is_review_bot)
    | { thread_id: .id,
        comment_id: $c[0].databaseId,
        path: $c[0].path,
        line: $c[0].line,
        outdated: .isOutdated,
        truncated: .comments.pageInfo.hasNextPage,
        body: $c[0].body,
        author: $c[0].author.login,
        replies: [ $c[1:][]
          | (.author | is_review_bot or (is_bot and review_login == $steward)) as $trusted
          | { author: (.author.login? // "ghost"),
              body: (if $trusted then .body else null end),
              person: ($trusted | not) } ] } ]' <<< "$THREADS"
