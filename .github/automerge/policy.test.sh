#!/usr/bin/env bash
# Fixture tests for policy.sh. Run: bash .github/automerge/policy.test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failed=0
# shellcheck source=/dev/null
. "$here/config.sh"

# A Dependabot commit message. level "none" leaves update-type out, as a single bump does.
dep() {
	local name=$1 level=$2 from=${3:-1.2.3} to major minor patch type=""
	IFS=. read -r major minor patch <<<"$from"
	case "$level" in
	major) to="$((major + 1)).0.0" ;;
	minor) to="$major.$((minor + 1)).0" ;;
	*) to="$major.$minor.$((patch + 1))" ;;
	esac
	[[ "$level" = none ]] || type="  update-type: version-update:semver-$level"
	printf 'chore: bump %s from %s to %s\n\nBumps [%s](https://example.test) from %s to %s.\n\n---\nupdated-dependencies:\n- dependency-name: "%s"\n  dependency-version: %s\n%s\n...\n' \
		"$name" "$from" "$to" "$name" "$from" "$to" "$name" "$to" "$type"
}

run_policy() {
	jq -n --arg m "$MESSAGE" --arg who "${AUTHOR:-dependabot[bot]}" --arg by "${COMMITTER-web-flow}" \
		'[{author: {login: $who}, committer: {login: $by}, commit: {message: $m, verification: {verified: true}}}]' >"$tmp/commits.json"
	jq -n --arg names "$REQUIRE_SUCCESS" --arg c "${CI_RESULT-success}" --arg bad "${BAD_CHECK:-}" \
		'$names | split("\n") | map({id: 1, name: ., app: "github-actions",
			conclusion: (if . == $bad then "failure" elif $c == "" then null else $c end)})' >"$tmp/checks.json"
	DEPENDABOT_ENABLED=${DEPENDABOT_ENABLED-true} REQUIRED_CHECKS=${CHECKS:-2} \
		"$here/policy.sh" "$tmp/pr.json" "$tmp/files.json" "$tmp/commits.json" "$tmp/checks.json"
}

make_pr() {
	jq -n --argjson n "$1" '{commits: 1, draft: false, labels: [], user: {login: "thegdsks"}, changed_files: $n,
		head: {ref: "feat/x", repo: {full_name: "o/r"}},
		base: {ref: "main", repo: {full_name: "o/r", default_branch: "main"}}}' | jq "$2" >"$tmp/pr.json"
}

# check <want> <name> <jq patch for the PR> <file>...
check() {
	local want=$1 name=$2 patch=$3 got
	shift 3
	printf '%s\n' "$@" | jq -R --arg p "${PATCH-+ chi v5}" '{filename: ., patch: $p}' | jq -s . >"$tmp/files.json"
	make_pr "$#" "$patch"
	got=$(MESSAGE=${MESSAGE:-$(dep a patch)} run_policy)
	if [[ "${got%% *}" != "$want" ]]; then
		echo "FAIL $name: want $want, got $got"
		failed=1
	fi
}
bot='.user.login = "dependabot[bot]"'
labelled='.labels = [{name: "automerge"}]'
# A label added after the push.
export PUSHED_AT="2026-01-01T00:00:00Z" LABELLED_AT="2026-01-02T00:00:00Z"

check merge "docs only" . README.md docs/guide.md
check hold "docs plus code" . README.md scripts/x.sh
check hold "workflow" "$labelled" .github/workflows/ci.yml
check hold "github docs" . .github/CONTRIBUTING.md
check hold "fork" '.head.repo.full_name = "evil/r"' README.md
check hold "deleted fork" '.head.repo = null' README.md
check hold "draft" '.draft = true' README.md
check hold "other base" '.base.ref = "release/x"' README.md
check hold "no-automerge" '.labels = [{name: "no-automerge"}]' README.md
check hold "truncated file list" '.changed_files = 9' README.md
check hold "security doc" . SECURITY.md
check hold "mdx runs code" . docs/page.mdx
check hold "root template" . templates/README.md
check hold "agent rules" . docs/ai-rules/style.md
check hold "copilot instructions" . docs/copilot-instructions.md
CHECKS=0 check hold "no required checks" . README.md
check skip "release PR" '.head.ref = "changeset-release/main"' package.json
check hold "fork posing as release PR" '.head = {ref: "changeset-release/main", repo: {full_name: "evil/r"}}' package.json
DEPENDABOT_ENABLED="" check skip "dependabot not switched over" "$bot" README.md
LABELLER_ROLE="admin" check merge "maintainer label" "$labelled" scripts/x.sh
LABELLER_ROLE="write" check hold "writer label" "$labelled" scripts/x.sh
check hold "unknown labeller" "$labelled" scripts/x.sh
PUSHED_AT="2026-01-02T00:00:00Z" LABELLED_AT="2026-01-01T00:00:00Z" LABELLER_ROLE="admin" \
	check hold "push after the label" "$labelled" scripts/x.sh
PUSHED_AT="" LABELLER_ROLE="admin" check hold "unknown push time" "$labelled" scripts/x.sh
LABELLER_ROLE="admin" check merge "label after the push" "$labelled" scripts/x.sh
CI_RESULT="skipped" LABELLER_ROLE="admin" check hold "skipped checks" "$labelled" scripts/x.sh
CI_RESULT="failure" LABELLER_ROLE="admin" check hold "failed checks" "$labelled" scripts/x.sh
CI_RESULT="" LABELLER_ROLE="admin" check wait "pending checks" "$labelled" scripts/x.sh
BAD_CHECK="examples" LABELLER_ROLE="admin" check hold "nested module failed" "$labelled" scripts/x.sh
CI_RESULT="skipped" check merge "docs need no test run" . README.md
for f in packages/core/src/session/index.ts packages/core/src/signals/x.ts packages/core/src/redirect.ts \
	packages/adapters/hono/src/index.ts packages/mcp/src/server.ts packages/auth/email/src/index.ts packages/gateway/src/x.ts; do
	LABELLER_ROLE="admin" check hold "auth path $f" "$labelled" "$f"
done
LABELLER_ROLE="admin" check merge "translations" "$labelled" packages/core/src/i18n/locales/fr.ts
check merge "adapter readme" . packages/adapters/hono/README.md
check hold "changeset is a release" . .changeset/quiet-owl.md
check hold "starter template" . packages/create-theauth-app/templates/a/README.md
MESSAGE=$(dep hono patch) check merge "dependabot patch" "$bot" package.json
MESSAGE=$(dep hono none) check merge "patch without update-type" "$bot" package.json
MESSAGE=$(dep hono major) check hold "dependabot major" "$bot" package.json
MESSAGE="chore: no metadata" check hold "no metadata" "$bot" package.json
AUTHOR="someone" check hold "foreign commit on a dependabot PR" "$bot" package.json
PATCH="" check hold "missing patch" "$bot" package.json
check hold "dependabot touching code" "$bot" package.json cmd/x.go
MESSAGE=$(dep hono minor 0.4.0) check hold "npm 0.x minor" "$bot" package.json
MESSAGE=$(dep jose patch) check hold "sensitive" "$bot" package.json
PATCH="+  jose@6.2.0:" check hold "indirect jose bump" "$bot" pnpm-lock.yaml
PATCH="+    resolution: {integrity: sha512-abcjwtXmlOtp==}" check merge "hash text is not a name" "$bot" pnpm-lock.yaml
MESSAGE=$(dep typescript patch) check hold "build tool" "$bot" package.json
MESSAGE=$(dep @changesets/cli patch) check hold "release tool" "$bot" package.json
for line in "+  vite@7.3.1:" "+      esbuild: 0.25.1" "+  '@esbuild/linux-x64@0.25.1':" '-    "turbo": "^2.5.0",' "+  '@changesets/cli@2.30.0':"; do
	PATCH="$line" check hold "indirect tooling $line" "$bot" pnpm-lock.yaml
done
PATCH="+  vitest@4.1.0:" check merge "vitest is not vite" "$bot" pnpm-lock.yaml

# Long input once turned a match into a pass: grep -q closed the pipe early under pipefail.
many=()
for i in $(seq 1 2999); do many+=("src/some/rather/long/directory/name/file-$i.txt"); done
check hold "3000 files, dependabot" "$bot" package.json "${many[@]}"
LABELLER_ROLE="admin" check hold "3000 files, workflow" "$labelled" .github/workflows/x.yml "${many[@]}"
check hold "3000 files, mixed docs" . "${many[@]}" README.md

# A dependabot author name is free to set. Only GitHub's own signature is proof.
MESSAGE=$(dep hono patch) COMMITTER="mallory" check hold "forged dependabot commit" "$bot" package.json
# The label approves the head it was added to, whoever pushes next.
LABELLER_ROLE="admin" PUSHED_AT="2026-01-02T00:00:00Z" LABELLED_AT="2026-01-01T00:00:00Z" \
	check hold "maintainer push after the label" "$labelled" scripts/x.sh

bash "$here/report.test.sh" || failed=1
[[ "$failed" = 0 ]] && echo "policy tests passed"
exit "$failed"
