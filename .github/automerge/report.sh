#!/usr/bin/env bash
# Shows the policy verdict on the PR: one comment kept up to date, a commit status, and an approval pinned
# to the judged commit. It decides nothing. Usage: report.sh checks.json
# Env: GH_TOKEN, GITHUB_REPOSITORY, NUMBER, SHA, VERDICT, REASON, AUTHOR, ASSOCIATION, RUN_URL,
#      BOT_LOGIN (the App's login; empty without the App, which leaves only the comment)
set -euo pipefail
# shellcheck source=/dev/null
. "$(dirname "$0")/config.sh"

checks=$1
api="repos/$GITHUB_REPOSITORY"
marker='<!-- glinr-bot:gate -->'
login=${BOT_LOGIN:-github-actions[bot]}
# shellcheck disable=SC2153
# The reason can quote a file name from the PR: one line, inside a code span.
reason=${REASON//[$'`\r\n']/}

approve=false
if [[ "$VERDICT" = merge && -n "${BOT_LOGIN:-}" && "$AUTHOR" != "$BOT_LOGIN" ]]; then approve=true; fi

case "$VERDICT" in
merge) title="auto-merge" next="Squash auto-merge waits for the required checks." ;;
wait) title="waiting for checks" next="This updates when the checks finish." ;;
hold) title="manual merge" next="A maintainer merges this one." ;;
*) title="not handled here" next="Other automation or a maintainer takes it from here." ;;
esac
[[ "$approve" = false ]] || next="Approved ${SHA:0:7}. $next"

body="$marker
**Merge gate: $title** (\`${SHA:0:7}\`)

Reason: \`$reason\`

| Check | Result |
| --- | --- |"
while IFS= read -r name; do
	result=$(jq -r --arg n "$name" '[.[] | select(.name == $n and .app == "github-actions")]
		| if length == 0 then "not reported" else (max_by(.id).conclusion // "running") end' "$checks")
	body+="
| $name | $result |"
done <<<"$REQUIRE_SUCCESS"
body+="

$next"
case "${ASSOCIATION:-}" in
FIRST_TIMER | FIRST_TIME_CONTRIBUTOR) body+="

Thanks for your first pull request here." ;;
esac

# Only the bot's own comment is edited: anyone can type the marker.
old=$(gh api --paginate "$api/issues/$NUMBER/comments" | jq -s --arg who "$login" --arg m "$marker" \
	'[add // [] | .[] | select(.user.login == $who and (.body | startswith($m)))] | .[0] // empty')
if [[ -z "$old" ]]; then
	gh api "$api/issues/$NUMBER/comments" -f body="$body" --silent
elif [[ "$(jq -r .body <<<"$old")" != "$body" ]]; then
	gh api -X PATCH "$api/issues/comments/$(jq -r .id <<<"$old")" -f body="$body" --silent
fi

[[ -n "${BOT_LOGIN:-}" ]] || exit 0

# "hold" is not a failure: a red status would mark every PR that only needs a person.
state=success
[[ "$VERDICT" != wait ]] || state=pending
gh api "$api/statuses/$SHA" -f state="$state" -f context="glinr-bot/gate" \
	-f description="$(cut -c 1-140 <<<"$title: $reason")" -f target_url="$RUN_URL" --silent

[[ "$VERDICT" != skip ]] || exit 0
approvals=$(gh api --paginate "$api/pulls/$NUMBER/reviews" | jq -s --arg who "$BOT_LOGIN" \
	'[add // [] | .[] | select(.user.login == $who and .state == "APPROVED")]')
if [[ "$approve" = true ]]; then
	if ! jq -e --arg sha "$SHA" 'any(.[]; .commit_id == $sha)' <<<"$approvals" >/dev/null; then
		gh api "$api/pulls/$NUMBER/reviews" -f commit_id="$SHA" -f event=APPROVE \
			-f body="Policy: $reason" --silent
	fi
else
	for id in $(jq -r '.[].id' <<<"$approvals"); do
		gh api -X PUT "$api/pulls/$NUMBER/reviews/$id/dismissals" -f event=DISMISS \
			-f message="No longer eligible: $reason" --silent
	done
fi
