#!/usr/bin/env bash
# Tests for report.sh and pushed.jq, with a stub gh that records every call.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failed=0

cat >"$tmp/gh" <<'STUB'
#!/usr/bin/env bash
method=GET path="" args="$*"
while (($#)); do
	case "$1" in
	-X) method=$2 && shift ;;
	-f) [[ "$method" != GET ]] || method=POST; shift ;;
	repos/*) path=$1 ;;
	esac
	shift
done
if [[ "$method" = GET ]]; then
	case "$path" in
	*/comments) cat "$STUB/comments.json" ;;
	*/reviews) cat "$STUB/reviews.json" ;;
	esac
else
	printf '%s %s %s\n' "$method" "$path" "$(tr '\n' ' ' <<<"$args")" >>"$STUB/calls"
fi
STUB
chmod +x "$tmp/gh"
echo '[{"id":1,"name":"ci","app":"github-actions","conclusion":"success"}]' >"$tmp/checks.json"

# run <verdict> [VAR=value]...
run() {
	local verdict=$1
	shift
	: >"$tmp/calls"
	env PATH="$tmp:$PATH" STUB="$tmp" GH_TOKEN=x GITHUB_REPOSITORY=o/r NUMBER=7 SHA=abcdef1234 \
		VERDICT="$verdict" REASON="docs only" AUTHOR=thegdsks RUN_URL=https://example.test \
		BOT_LOGIN="glinr-bot[bot]" "$@" bash "$here/report.sh" "$tmp/checks.json"
}
has() { grep -qF -- "$2" "$tmp/calls" || { echo "FAIL $1: no call with $2" && failed=1; }; }
lacks() { ! grep -qF -- "$2" "$tmp/calls" || { echo "FAIL $1: unexpected $2" && failed=1; }; }

echo '[]' >"$tmp/comments.json"
echo '[]' >"$tmp/reviews.json"
run merge
has "eligible: comment" "POST repos/o/r/issues/7/comments"
has "eligible: status" "POST repos/o/r/statuses/abcdef1234"
has "eligible: approval" "POST repos/o/r/pulls/7/reviews"
has "eligible: pinned commit" "commit_id=abcdef1234"
for v in hold wait skip; do
	run "$v"
	lacks "$v: no approval" "event=APPROVE"
done
run merge AUTHOR="glinr-bot[bot]"
lacks "own PR" "event=APPROVE"
run merge BOT_LOGIN=""
has "no App: comment" "issues/7/comments"
lacks "no App: no approval" "pulls/7/reviews"
lacks "no App: no status" "statuses/"
run hold REASON=$'protected: auth or crypto path a`b\n@x.go'
# shellcheck disable=SC2016
has "file name cannot leave the code span" 'Reason: `protected: auth or crypto path ab@x.go`'
run merge ASSOCIATION=FIRST_TIME_CONTRIBUTOR
has "welcome" "first pull request"

echo '[{"id":5,"state":"APPROVED","commit_id":"abcdef1234","user":{"login":"glinr-bot[bot]"}},
	{"id":6,"state":"APPROVED","commit_id":"abcdef1234","user":{"login":"someone"}}]' >"$tmp/reviews.json"
run merge
lacks "already approved" "event=APPROVE"
run hold
has "approval withdrawn" "PUT repos/o/r/pulls/7/reviews/5/dismissals"
lacks "others keep theirs" "reviews/6/"
run skip
lacks "skip leaves reviews alone" "dismissals"

echo '[{"id":8,"body":"<!-- glinr-bot:gate -->","user":{"login":"mallory"}}]' >"$tmp/comments.json"
run hold
has "spoofed marker" "POST repos/o/r/issues/7/comments"
echo '[{"id":9,"body":"<!-- glinr-bot:gate -->","user":{"login":"glinr-bot[bot]"}}]' >"$tmp/comments.json"
run hold
has "sticky comment" "PATCH repos/o/r/issues/comments/9"

# pushed <name> <want> <runs> <events>
pushed() {
	local got
	got=$(jq -rn --arg repo o/r --arg branch feat/x --slurpfile runs <(echo "{\"workflow_runs\":$3}") \
		--slurpfile events <(echo "$4") -f "$here/pushed.jq")
	[[ "$got" = "$2" ]] || { echo "FAIL $1: want '$2', got '$got'" && failed=1; }
}
r() { echo "{\"created_at\":\"$1\",\"head_branch\":\"$2\",\"head_repository\":{\"full_name\":\"${3:-o/r}\"}}"; }
pushed "first run on this branch" 2026-01-03 "[$(r 2026-01-04 feat/x),$(r 2026-01-03 feat/x)]" '[]'
pushed "older run of the same commit elsewhere" 2026-01-03 \
	"[$(r 2026-01-01 other),$(r 2026-01-01 feat/x evil/r),$(r 2026-01-03 feat/x)]" '[]'
pushed "force push back to an old commit" 2026-01-05 "[$(r 2026-01-03 feat/x)]" \
	'[{"event":"head_ref_force_pushed","created_at":"2026-01-05"},{"event":"labeled","created_at":"2026-01-09"}]'
pushed "no run yet" "" '[]' '[]'

[[ "$failed" = 0 ]] && echo "report tests passed"
exit "$failed"
