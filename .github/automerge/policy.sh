#!/usr/bin/env bash
# Decides whether a PR may auto-merge, from API metadata only. Prints "<merge|hold|wait|skip> <reason>".
# Usage: policy.sh pr.json files.json commits.json checks.json
# Env: REQUIRED_CHECKS (count on the base branch), LABELLER_ROLE, LABELLED_AT, PUSHER_ROLE, PUSHED_AT,
#      DEPENDABOT_ENABLED ("true" once dependabot-auto-merge.yml is retired)
set -euo pipefail
# shellcheck source=/dev/null
. "$(dirname "$0")/config.sh"

pr=$1
files=$2
commits=$3
checks=$4
say() {
	local verdict=$1 reason=$2
	echo "$verdict $reason"
	exit 0
}
is() { jq -e "$1" "$pr" >/dev/null; }
# grep over a string. No match is fine, a grep error is not. Never pipe into `grep -q` here: under
# pipefail its early exit can turn a match into "no match" on long input.
matching() {
	local text=$1
	shift
	grep -E "$@" <<<"$text" || [[ $? -eq 1 ]]
}

# Release PRs are handled by the release tooling; this policy neither arms nor disarms them.
if is '.head.repo.full_name == .base.repo.full_name and (.head.ref | test("^(release-please--|changeset-release/)"))'; then
	say skip "release PR"
fi

if is '.user.login == "dependabot[bot]"' && [[ "${DEPENDABOT_ENABLED:-}" != true ]]; then
	say skip "dependabot: handled by dependabot-auto-merge.yml"
fi

is '.head.repo.full_name == .base.repo.full_name' || say hold "fork: the head is in another repository"
is '.draft == false' || say hold "draft"
is '.base.ref == .base.repo.default_branch' || say hold "base is not the default branch"
is '[.labels[].name] | any(. == "needs-review" or . == "no-automerge") | not' || say hold "label: needs-review or no-automerge"
[[ "${REQUIRED_CHECKS:-0}" -gt 0 ]] || say hold "the base branch has no required checks"

# The file list must be complete (the API stops at 3000), otherwise a protected path could hide.
total=$(jq -r '.changed_files' "$pr")
listed=$(jq 'length' "$files")
[[ "$listed" -gt 0 && "$listed" = "$total" ]] || say hold "files: listed $listed of $total"

# Renames count under both names.
paths=$(jq -r '.[] | .filename, (.previous_filename // empty)' "$files")
workflows=$(matching "$paths" -- '^\.github/')
[[ -z "$workflows" ]] || say hold "protected: changes under .github/"
auth=$(matching "$paths" -- "$AUTH_RE")
[[ -z "$auth" ]] || auth=$(matching "$auth" -v -- "$AUTH_SKIP_RE")
[[ -z "$auth" ]] || say hold "protected: auth or crypto path $(head -n 1 <<<"$auth")"

# Arm only after the test checks succeeded: GitHub counts a skipped required check as passed.
merge() {
	local reason=$1 code name state
	code=$(matching "$paths" -- "$CODE_RE")
	if [[ -n "$code" ]]; then
		while IFS= read -r name; do
			state=$(jq -r --arg n "$name" '[.[] | select(.name == $n and .app == "github-actions")]
				| if length == 0 then "pending" else (max_by(.id).conclusion // "pending") end' "$checks")
			case "$state" in
			success) ;;
			pending) say wait "checks: $name has not finished" ;;
			*) say hold "checks: $name ended as $state, not success" ;;
			esac
		done <<<"$REQUIRE_SUCCESS"
	fi
	say merge "$reason"
}

if is '.user.login == "dependabot[bot]"'; then
	jq -e --argjson n "$(jq '.commits' "$pr")" 'length > 0 and length == $n and
		all(.[]; .author.login == "dependabot[bot]" and .commit.verification.verified == true)' "$commits" >/dev/null ||
		say hold "dependabot: not every commit is a verified dependabot commit"
	deps=$(jq -c -f "$(dirname "$0")/deps.jq" "$commits")
	jq -e 'length > 0' <<<"$deps" >/dev/null || say hold "dependabot: no dependency metadata"
	extra=$(matching "$paths" -v -- "$MANIFEST_RE")
	[[ -z "$extra" ]] || say hold "dependabot: changes more than dependency manifests"

	# The metadata names only direct updates, so read what the diff itself adds and removes.
	jq -e 'all(.[]; (.patch // "") != "")' "$files" >/dev/null || say hold "sensitive: a file has no patch to check"
	lines=$(jq -r '.[].patch | split("\n")[] | select(test("^[+-]"))' "$files" | sed -E 's#(sha512-|h1:)[A-Za-z0-9+/=]+##g')
	hit=$(matching "$lines" -i -- "$SENSITIVE_LINE_RE")
	[[ -z "$hit" ]] || say hold "sensitive: the diff touches a security-relevant dependency"
	if jq -e --arg re "$SENSITIVE_RE" 'any(.[]; .name | test($re; "i"))' <<<"$deps" >/dev/null; then
		say hold "sensitive: security-relevant dependency (crypto, JWT, SAML, WebAuthn, TOTP or XML)"
	fi
	built=$(matching "$lines" -- "$TOOLING_LINE_RE")
	if [[ -n "$built" ]] || jq -e --arg re "$TOOLING_RE" 'any(.[]; .name | test($re))' <<<"$deps" >/dev/null; then
		say hold "tooling: release or build tool"
	fi
	# For npm, a 0.x minor bump may break, so it counts as major.
	jq -e --argjson strict "$ZERO_MINOR_IS_MAJOR" 'all(.[];
		.type == "version-update:semver-patch" or
		(.type == "version-update:semver-minor" and (($strict | not) or ((.version // "") | test("^[1-9]")))))' \
		<<<"$deps" >/dev/null || say hold "major: major or unclassified version bump"
	merge "dependabot patch or minor"
fi

if is '[.labels[].name] | any(. == "automerge")'; then
	case "${LABELLER_ROLE:-}" in
	admin | maintain) ;;
	*) say hold "automerge label was not added by an admin or maintainer" ;;
	esac
	# A label approves what was there when it was added, unless a maintainer pushed what came later.
	case "${PUSHER_ROLE:-}" in
	admin | maintain) ;;
	*) [[ -n "${PUSHED_AT:-}" && "${LABELLED_AT:-}" > "$PUSHED_AT" ]] || say hold "stale: pushed after the automerge label" ;;
	esac
	merge "automerge label from a maintainer"
fi

# Docs only. Changesets publish packages and agent or policy files steer behaviour, so neither counts.
not_docs=$(matching "$paths" -v -- '\.md$|^docs/.*\.(png|jpe?g|webp|gif)$')
steering=$(matching "$paths" -- '^(\.changeset|\.claude|skills)/|(^|/)(CLAUDE|AGENTS|SKILL|SECURITY|copilot-instructions)\.md$|(^|/)(templates|ai-rules)/')
[[ -z "$not_docs" && -z "$steering" ]] && merge "docs only"

say hold "needs a maintainer: add the automerge label or merge by hand"
