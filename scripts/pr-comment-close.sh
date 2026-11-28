#!/usr/bin/env bash
#
# pr-comment-close.sh — reply to a single inline PR review comment AND
# resolve its thread, in one call. Used by the PR autopilot workflow
# (.github/workflows/pr-autopilot.yml) so the agent doesn't have to thread
# together the GraphQL node-id lookup + the resolveReviewThread mutation each
# time.
#
# It closes only threads an AI reviewer opened (scripts/pr-review-bots.sh).
# A thread a person opened is refused, with nothing posted: a resolved thread
# no longer holds auto-merge, so resolving a human's review comment would let
# the PR merge past it. The check runs before the reply, and against the
# thread's FIRST comment, whoever replied later.
#
# It also refuses to resolve a thread a person has replied in (anyone but the
# reviewers and PR Steward, scripts/pr-review-bots.sh), or one too long to
# read in full. The work list the agent acts on was collected minutes
# earlier, so the thread is re-read here, where the mutation happens: once
# before the reply (nothing is posted when a person is already in it) and
# again after it, just before resolving (a person who replied in between
# keeps the thread open). The autopilot's own earlier replies post under the
# PAT's login, a user, so they count as a person's too: a thread it has said
# needs a decision is left for one.
#
# pr-autopilot.yml runs the default branch's copy (with pr-review-bots.sh
# beside it), not the PR's.
#
# With --keep-open it only replies: for a thread that waits for a person
# (`Needs a decision: …`, see .claude/skills/steward/SKILL.md), which must
# say why without being resolved. The AI-reviewer check applies all the same;
# the replies check does not, since nothing is resolved.
#
# Usage:
#   scripts/pr-comment-close.sh [--keep-open] <pr-number> <comment-id> "reply body"
#
# <comment-id> is the id of the thread's first comment (`comment_id` from
# scripts/pr-bot-review-threads.sh).
#
# Reads owner/repo from the current git remote. Requires `gh` to be
# authenticated and to have `pull-requests: write` on the repo.
#
# Exit codes:
#   0  reply posted and thread resolved (or, with --keep-open, reply posted)
#   2  bad arguments
#   3  no thread on this PR starts with that comment id (nothing posted)
#   4  resolveReviewThread failed
#   5  the thread did not end up resolved
#   6  refused: the thread was not opened by an AI reviewer (nothing posted)
#   7  refused: a person has replied in the thread, or it has more comments
#      than one read returns (nothing posted)
#   8  reply posted but the thread left open: a person replied meanwhile
#   nonzero (other) — gh CLI error bubbles up

set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required but not installed" >&2
  exit 2
fi

KEEP_OPEN=0
if [[ "${1:-}" == "--keep-open" ]]; then
  KEEP_OPEN=1
  shift
fi

if [[ $# -lt 3 ]]; then
  echo "usage: $0 [--keep-open] <pr-number> <comment-id> <reply-body>" >&2
  exit 2
fi

PR_NUMBER="$1"
COMMENT_ID="$2"
REPLY_BODY="$3"

# Both go into API paths and a jq comparison, and both come from the agent.
if [[ ! "$PR_NUMBER" =~ ^[0-9]+$ || ! "$COMMENT_ID" =~ ^[0-9]+$ ]]; then
  echo "pr-number and comment-id must be numeric" >&2
  exit 2
fi

# shellcheck source=scripts/pr-review-bots.sh
source "$(dirname "${BASH_SOURCE[0]}")/pr-review-bots.sh"

# Owner/repo from the current repo's `origin` remote.
REPO_SLUG="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"
OWNER="${REPO_SLUG%/*}"
NAME="${REPO_SLUG#*/}"

# The thread whose first comment is COMMENT_ID, as
# { id, author, bot, truncated, people: [comment ids of untrusted replies] },
# or nothing when no thread on the PR starts with it.
read_thread() {
  local threads
  # shellcheck disable=SC2016 # GraphQL variables, not the shell's
  threads="$(
    gh api graphql -f query='
      query($owner: String!, $name: String!, $num: Int!) {
        repository(owner: $owner, name: $name) {
          pullRequest(number: $num) {
            reviewThreads(first: 100) {
              nodes {
                id
                comments(first: 100) {
                  pageInfo { hasNextPage }
                  nodes { databaseId author { login __typename } }
                }
              }
            }
          }
        }
      }' -F "owner=${OWNER}" -F "name=${NAME}" -F "num=${PR_NUMBER}"
  )"
  jq -c --argjson cid "$COMMENT_ID" --argjson bots "$REVIEW_BOT_LOGINS" "$REVIEW_BOT_JQ"'
    first(.data.repository.pullRequest.reviewThreads.nodes[]
          | .comments as $c
          | select($c.nodes[0].databaseId == $cid)
          | { id,
              author: ($c.nodes[0].author.login? // "(deleted account)"),
              bot: ($c.nodes[0].author | is_review_bot),
              truncated: $c.pageInfo.hasNextPage,
              people: [ $c.nodes[1:][] | select(.author | is_trusted_author | not) | .databaseId ] }) // empty' <<< "$threads"
}

# 1. Find the thread whose first comment is this one, and who opened it.
THREAD="$(read_thread)"

if [[ -z "${THREAD}" ]]; then
  echo "could not resolve thread node id for comment ${COMMENT_ID}" >&2
  exit 3
fi

THREAD_ID="$(jq -r .id <<< "$THREAD")"

if [[ "$(jq -r .bot <<< "$THREAD")" != "true" ]]; then
  echo "refusing to close comment ${COMMENT_ID}: its thread was opened by $(jq -r .author <<< "$THREAD"), not an AI reviewer. Leave it for a human." >&2
  exit 6
fi

# A person in the thread, or a history too long to see whether one is: the
# thread is theirs to settle. Fail closed.
if [[ "${KEEP_OPEN}" != "1" ]] &&
   [[ "$(jq -r '.truncated or (.people | length > 0)' <<< "$THREAD")" != "false" ]]; then
  echo "refusing to resolve comment ${COMMENT_ID}: a person has replied in its thread (or it is too long to read in full). Leave it for a human." >&2
  exit 7
fi

# 2. Post the reply (REST: /repos/{o}/{r}/pulls/{n}/comments/{cid}/replies).
REPLY_ID="$(
  gh api -X POST \
    "repos/${OWNER}/${NAME}/pulls/${PR_NUMBER}/comments/${COMMENT_ID}/replies" \
    -f "body=${REPLY_BODY}" --jq .id
)"

if [[ "${KEEP_OPEN}" == "1" ]]; then
  echo "comment ${COMMENT_ID} answered; thread left open"
  exit 0
fi

# Re-read right before resolving. The reply just posted is ours (under the
# PAT's login, which reads as a person); any other untrusted reply is not.
THREAD="$(read_thread)"
if [[ -z "${THREAD}" ]] ||
   [[ "$(jq -r --argjson mine "$REPLY_ID" '.truncated or (.people - [$mine] | length > 0)' <<< "$THREAD")" != "false" ]]; then
  echo "comment ${COMMENT_ID} answered, but a person replied in its thread meanwhile; left open for a human." >&2
  exit 8
fi

# 3. Resolve the thread. `gh api graphql` returns exit 0 even when the
#    response body contains a `errors` array, so we capture the response
#    and verify `isResolved` ourselves.
RESOLVE_RESPONSE="$(
  gh api graphql -f query="
    mutation(\$tid: ID!) {
      resolveReviewThread(input: {threadId: \$tid}) {
        thread { isResolved }
      }
    }
  " -F "tid=${THREAD_ID}"
)"

if ! echo "${RESOLVE_RESPONSE}" | jq -e . >/dev/null 2>&1; then
  echo "resolveReviewThread returned invalid JSON for thread ${THREAD_ID}:" >&2
  echo "${RESOLVE_RESPONSE}" >&2
  exit 4
fi

if echo "${RESOLVE_RESPONSE}" | jq -e '(.errors // []) | length > 0' >/dev/null; then
  echo "resolveReviewThread returned errors for thread ${THREAD_ID}:" >&2
  echo "${RESOLVE_RESPONSE}" >&2
  exit 4
fi

IS_RESOLVED="$(echo "${RESOLVE_RESPONSE}" | jq -r '.data.resolveReviewThread.thread.isResolved // empty')"
if [[ "${IS_RESOLVED}" != "true" ]]; then
  echo "thread ${THREAD_ID} did not transition to resolved; response:" >&2
  echo "${RESOLVE_RESPONSE}" >&2
  exit 5
fi

echo "comment ${COMMENT_ID} closed (thread ${THREAD_ID})"
