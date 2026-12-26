#!/usr/bin/env bash
# Fixture tests for policy.sh. Run: bash .github/automerge/policy.test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failed=0

# check <want> <name> <jq patch for the PR> <file>...
check() {
	local want=$1 name=$2 patch=$3 got
	shift 3
	printf '%s\n' "$@" | jq -R --arg p "${PATCH-+ chi v5}" '{filename: ., patch: $p}' | jq -s . >"$tmp/files.json"
	jq -n --arg who "${AUTHOR:-dependabot[bot]}" '[{author: {login: $who}, commit: {verification: {verified: true}}}]' >"$tmp/commits.json"
	jq -n --arg c "${CI_RESULT-success}" '["ci", "test", "lint"] | map({id: 1, name: ., app: "github-actions",
		conclusion: (if $c == "" then null else $c end)})' >"$tmp/checks.json"
	jq -n --argjson n "$#" '{commits: 1, draft: false, labels: [], user: {login: "thegdsks"}, changed_files: $n,
		head: {ref: "feat/x", repo: {full_name: "o/r"}},
		base: {ref: "main", repo: {full_name: "o/r", default_branch: "main"}}}' | jq "$patch" >"$tmp/pr.json"
	got=$(REQUIRED_CHECKS=${CHECKS:-2} "$here/policy.sh" "$tmp/pr.json" "$tmp/files.json" "$tmp/commits.json" "$tmp/checks.json")
	if [[ "${got%% *}" != "$want" ]]; then
		echo "FAIL $name: want $want, got $got"
		failed=1
	fi
}
dep() {
	local name=$1 level=$2 previous=${3:-1.2.3}
	jq -nc --arg n "$name" --arg t "version-update:semver-$level" --arg p "$previous" '[{dependencyName: $n, updateType: $t, prevVersion: $p}]'
}
bot='.user.login = "dependabot[bot]"'
labelled='.labels = [{name: "automerge"}]'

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
CHECKS=0 check hold "no required checks" . README.md
check skip "release PR" '.head.ref = "changeset-release/main"' package.json
check hold "fork posing as release PR" '.head = {ref: "changeset-release/main", repo: {full_name: "evil/r"}}' package.json
LABELLER_ROLE="admin" check merge "maintainer label" "$labelled" scripts/x.sh
LABELLER_ROLE="write" check hold "writer label" "$labelled" scripts/x.sh
check hold "unknown labeller" "$labelled" scripts/x.sh
LABELLER_ROLE="admin" check hold "labelled auth path" "$labelled" packages/core/src/session/index.ts
LABELLER_ROLE="admin" check hold "auth file" "$labelled" packages/core/src/redirect.ts
LABELLER_ROLE="admin" check hold "auth package" "$labelled" packages/auth/email/src/index.ts
check hold "changeset is a release" . .changeset/quiet-owl.md
check hold "starter template" . packages/create-theauth-app/templates/a/README.md
DEPS_JSON=$(dep hono minor) check merge "dependabot minor" "$bot" package.json pnpm-lock.yaml
DEPS_JSON=$(dep hono minor 0.4.0) check hold "npm 0.x minor" "$bot" package.json
DEPS_JSON=$(dep hono major) check hold "dependabot major" "$bot" package.json
DEPS_JSON=$(dep jose patch) check hold "sensitive" "$bot" package.json
DEPS_JSON=$(dep a patch) check hold "dependabot touching code" "$bot" package.json scripts/x.mjs
check hold "no metadata" "$bot" package.json
check hold "mdx runs code" . docs/page.mdx
check hold "root template" . templates/README.md
CI_RESULT="skipped" LABELLER_ROLE="admin" check hold "skipped checks" "$labelled" scripts/x.sh
CI_RESULT="failure" LABELLER_ROLE="admin" check hold "failed checks" "$labelled" scripts/x.sh
CI_RESULT="" LABELLER_ROLE="admin" check wait "pending checks" "$labelled" scripts/x.sh
CI_RESULT="skipped" check merge "docs need no test run" . README.md
DEPS_JSON=$(dep a patch) AUTHOR="someone" check hold "foreign commit on a dependabot PR" "$bot" package.json
DEPS_JSON=$(dep a patch) PATCH="" check hold "missing patch" "$bot" package.json
DEPS_JSON=$(dep hono patch) PATCH="+  jose@6.2.0:" check hold "indirect jose bump" "$bot" pnpm-lock.yaml
DEPS_JSON=$(dep hono patch) PATCH="+    resolution: {integrity: sha512-abcjwtXmlOtp==}" check merge "hash text is not a name" "$bot" pnpm-lock.yaml
DEPS_JSON=$(dep typescript patch) check hold "build tool" "$bot" package.json
DEPS_JSON=$(dep @changesets/cli patch) check hold "release tool" "$bot" package.json
LABELLER_ROLE="admin" check hold "http" "$labelled" packages/core/src/http/cors.ts
LABELLER_ROLE="admin" check hold "agent" "$labelled" packages/core/src/agent/agent.ts
LABELLER_ROLE="admin" check hold "core entry" "$labelled" packages/core/src/theauth.ts
LABELLER_ROLE="admin" check hold "compare" "$labelled" packages/core/src/compare.ts

# Long input once turned a match into a pass: grep -q closed the pipe early under pipefail.
mapfile_args=()
for i in $(seq 1 2999); do mapfile_args+=("src/some/rather/long/directory/name/file-$i.txt"); done
DEPS_JSON=$(dep a patch) check hold "3000 files, dependabot" "$bot" package.json "${mapfile_args[@]}"
LABELLER_ROLE="admin" check hold "3000 files, workflow" "$labelled" .github/workflows/x.yml "${mapfile_args[@]}"
check hold "3000 files, mixed docs" . "${mapfile_args[@]}" README.md

[[ "$failed" = 0 ]] && echo "policy tests passed"
exit "$failed"
