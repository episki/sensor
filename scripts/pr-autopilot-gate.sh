#!/usr/bin/env bash
#
# pr-autopilot-gate.sh — decide, from the PR as it is now, whether the PR
# autopilot may work on it. The one place that decision is made:
# pr-autopilot.yml runs it in `resolve` (so a PR that does not qualify never
# queues a fixer) and again in the fixer job once that job holds the PR's
# concurrency slot (a run can wait there behind another fixer, and the PR can
# be taken back meanwhile). Both run the default branch's copy, not the PR's.
#
# Every rule reads the PR live; nothing comes from the event payload. Any
# lookup that fails, or answers something unexpected, is a no.
#
#   1. Same-repository PRs only, for every event, manual dispatch included:
#      the fixer runs PR code with secrets and a token that can push.
#   2. The PR is open.
#   3. Except on workflow_dispatch (which already needs write access):
#      - it is not a draft, and carries the `autopilot` label — a maintainer
#        takes a PR back by removing the label or converting it to a draft;
#      - whoever added the label last has write access. Triage users can add
#        labels and cannot push. `github-actions[bot]` is pr-handoff.yml,
#        which labels only after checking the author and the actor the same
#        way.
#
# Usage:
#   scripts/pr-autopilot-gate.sh <event-name> <pr-number>
#
# Needs GH_REPO and a GH_TOKEN with pull-requests and issues read.
#
# Exit 0 and prints the PR's head branch name when the autopilot may proceed.
# Otherwise prints why on stderr and exits 1.

set -uo pipefail

EVENT_NAME="${1:?usage: $0 <event-name> <pr-number>}"
PR="${2:?usage: $0 <event-name> <pr-number>}"
: "${GH_REPO:?GH_REPO is required}"

no() { echo "$1" >&2; exit 1; }

[[ "$PR" =~ ^[0-9]+$ ]] || no "No PR number for this event — nothing to do."

if ! info="$(gh pr view "$PR" --json state,isDraft,isCrossRepository,headRefName,labels \
       --jq '"\(.state) \(.isDraft) \(.isCrossRepository) \([.labels[].name] | index("autopilot") != null) \(.headRefName)"')"; then
  no "PR #$PR could not be read — skipping."
fi
read -r state draft cross labelled ref <<< "$info"

if [ "$cross" != false ]; then
  no "PR #$PR is from a fork — the autopilot never runs on fork PRs."
fi
if [ "$state" != OPEN ]; then
  no "PR #$PR is ${state:-unreadable} — nothing to do."
fi

if [ "$EVENT_NAME" != workflow_dispatch ]; then
  if [ "$labelled" != true ]; then
    no "PR #$PR has no 'autopilot' label — skipping (add it to opt in)."
  fi
  if [ "$draft" != false ]; then
    no "PR #$PR is a draft — skipping until it is marked ready for review."
  fi
  can_write() {
    local role
    role="$(gh api "repos/$GH_REPO/collaborators/$1/permission" --jq .role_name 2>/dev/null)" || return 1
    case "$role" in admin | maintain | write) return 0 ;; *) return 1 ;; esac
  }
  labeller="$(gh api "repos/$GH_REPO/issues/$PR/events" --paginate \
    --jq '.[] | select(.event == "labeled" and .label.name == "autopilot") | .actor.login' 2>/dev/null | tail -n 1)" || labeller=''
  if [ "$labeller" != 'github-actions[bot]' ] && { [ -z "$labeller" ] || ! can_write "$labeller"; }; then
    no "::notice::PR #$PR: the 'autopilot' label was added by ${labeller:-someone who could not be identified}, who does not have write access to this repo — skipping. A maintainer can remove and re-add the label."
  fi
fi

if [ -z "${ref:-}" ]; then
  no "PR #$PR has no head branch name — skipping."
fi
echo "$ref"
