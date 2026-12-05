#!/usr/bin/env bash
# One time setup: npm trusted publishing (OIDC) for every published package, so releases need no npm token.
# Run in an interactive terminal: npm asks for 2FA in the browser (tick "skip for 5 minutes").
set -uo pipefail
cd "$(dirname "$0")/.."

REPO="${REPO:-glincker/theauth}"
WORKFLOW="${WORKFLOW:-publish.yml}"
ENVIRONMENT="${ENVIRONMENT:-npm}"
NPM_SPEC="${NPM_SPEC:-npm@^11.15.0}"
n() { npx -y "$NPM_SPEC" "$@"; }

# Only these branches may use the publishing environment.
echo "Creating GitHub environment '$ENVIRONMENT' on $REPO"
printf '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}' |
	gh api -X PUT "repos/$REPO/environments/$ENVIRONMENT" --input - >/dev/null || exit 1
for branch in main 'release/*'; do
	gh api -X POST "repos/$REPO/environments/$ENVIRONMENT/deployment-branch-policies" -f name="$branch" >/dev/null 2>&1 || true
done

ok=() failed=() missing=()
for dir in $(node scripts/publishable-packages.mjs); do
	name=$(node -p "require('./$dir/package.json').name")
	if [ -z "$(npm view "$name" version 2>/dev/null)" ]; then
		missing+=("$name")
		continue
	fi
	echo "== $name"
	if n trust github "$name" --file "$WORKFLOW" --repo "$REPO" --env "$ENVIRONMENT" --allow-publish --yes; then
		ok+=("$name")
	else
		failed+=("$name")
	fi
	sleep 2
done

echo
echo "configured: ${#ok[@]}"
echo "failed (an existing publisher also fails, check with: npx $NPM_SPEC trust list <name>): ${failed[*]:-none}"
echo "not on npm yet (publish once by hand, then rerun): ${missing[*]:-none}"
