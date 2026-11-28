# shellcheck shell=bash
#
# pr-review-bots.sh — the AI reviewers whose threads the PR autopilot may read
# and close. Sourced by pr-bot-review-threads.sh (which builds the autopilot's
# work list) and pr-comment-close.sh (which replies to and resolves a thread),
# so the two cannot disagree about whose threads those are, or whose replies
# hand a thread to a person.
#
# Logins are matched EXACTLY, lowercased, with any `[bot]` suffix removed
# (GraphQL reports a bot's login without it, REST with it). Never a substring
# test: this is a public repository, anyone can comment on a PR and pick a
# login like `copilot-fan`, and a match here sends their text to an agent that
# can push, and lets it resolve their thread.
#
#   copilot, copilot-pull-request-reviewer   GitHub Copilot code review
#   github-advanced-security                 code scanning alerts
#   github-code-quality                      GitHub code quality
#   ai-coding-guardrails                     AI Guardrails (Zenable)
#
# Keep in step with `allowed_bots` in .github/workflows/pr-autopilot.yml and
# the reviewers in .github/workflows/review-gate.yml. Ported from episki core.

# A JSON array, for `jq --argjson bots`.
# shellcheck disable=SC2034 # read by the scripts that source this file
REVIEW_BOT_LOGINS='["copilot","copilot-pull-request-reviewer","github-advanced-security","github-code-quality","ai-coding-guardrails"]'

# jq definitions, to be followed by the caller's own program. `is_review_bot`
# takes a GraphQL `author` object ({login, __typename}); a deleted account
# (null) is not one.
#
# `is_bot` requires the author to be a GitHub App (`__typename == "Bot"`), not
# a user account. A login is only a name: in a public repository anyone can
# register a user called `ai-coding-guardrails` or `claude` and comment, and
# with `[bot]` stripped that name would match. An App's bot account cannot be
# impersonated by a user, so the name counts only on a Bot. Callers' GraphQL
# queries must select `author { login __typename }`.
#
# `is_trusted_author` adds PR Steward (`claude`, the Claude GitHub App), on
# the same terms: a reply by a reviewer or PR Steward is one the autopilot may
# read and settle; anyone else's reply makes the thread a person's.
# shellcheck disable=SC2034,SC2016 # a jq program: `$bots` and `$l` are jq's, not the shell's
REVIEW_BOT_JQ='
  def review_login: (.login? // "") | ascii_downcase | sub("\\[bot\\]$"; "");
  def is_bot: (.__typename? // "") == "Bot";
  def is_review_bot: is_bot and (review_login as $l | $l != "" and ($bots | index($l)) != null);
  def is_trusted_author: is_review_bot or (is_bot and review_login == "claude");
'
