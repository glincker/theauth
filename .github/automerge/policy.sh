#!/usr/bin/env bash
# Decides whether a PR may auto-merge, from API metadata only. Prints "<merge|hold|skip> <reason>".
# Usage: policy.sh pr.json files.json
# Env: DEPS_JSON (dependabot/fetch-metadata), LABELLER_ROLE, REQUIRED_CHECKS (count on the base branch)
set -euo pipefail
# shellcheck source=/dev/null
. "$(dirname "$0")/config.sh"

pr=$1
files=$2
say() {
	local verdict=$1 reason=$2
	echo "$verdict $reason"
	exit 0
}
is() { jq -e "$1" "$pr" >/dev/null; }

# Release PRs are handled by the release tooling; this policy neither arms nor disarms them.
if is '.head.repo.full_name == .base.repo.full_name and (.head.ref | test("^(release-please--|changeset-release/)"))'; then
	say skip "release PR"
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
if grep -q '^\.github/' <<<"$paths"; then say hold "protected: changes under .github/"; fi
auth=$(grep -E "$AUTH_RE" <<<"$paths" | grep -Ev "$AUTH_SKIP_RE" || true)
[[ -z "$auth" ]] || say hold "protected: auth or crypto path $(head -n 1 <<<"$auth")"

if is '.user.login == "dependabot[bot]"'; then
	deps=${DEPS_JSON:-}
	jq -e 'type == "array" and length > 0' <<<"${deps:-null}" >/dev/null 2>&1 || say hold "dependabot: no dependency metadata"
	if grep -Ev "$MANIFEST_RE" <<<"$paths" | grep -q .; then say hold "dependabot: changes more than dependency manifests"; fi
	if jq -e --arg re "$SENSITIVE_RE" 'any(.[]; .dependencyName | test($re; "i"))' <<<"$deps" >/dev/null; then
		say hold "sensitive: security-relevant dependency (crypto, JWT, SAML, WebAuthn, TOTP or XML)"
	fi
	# For npm, a 0.x minor bump may break, so it counts as major.
	jq -e --argjson strict "$ZERO_MINOR_IS_MAJOR" 'all(.[];
		.updateType == "version-update:semver-patch" or
		(.updateType == "version-update:semver-minor" and (($strict | not) or ((.prevVersion // "") | test("^[1-9]")))))' \
		<<<"$deps" >/dev/null || say hold "major: major or unclassified version bump"
	say merge "dependabot patch or minor"
fi

if is '[.labels[].name] | any(. == "automerge")'; then
	case "${LABELLER_ROLE:-}" in
	admin | maintain) say merge "automerge label from a maintainer" ;;
	*) say hold "automerge label was not added by an admin or maintainer" ;;
	esac
fi

# Docs only. Changesets publish packages and agent or policy files steer behaviour, so neither counts.
not_docs=$(grep -Ev '\.(md|mdx)$|^docs/.*\.(png|jpe?g|webp|gif)$' <<<"$paths" || true)
if [[ -z "$not_docs" ]] && ! grep -Eq '^(\.changeset|\.claude|skills)/|(^|/)(CLAUDE|AGENTS|SKILL|SECURITY)\.md$|/templates/' <<<"$paths"; then
	say merge "docs only"
fi

say hold "needs a maintainer: add the automerge label or merge by hand"
