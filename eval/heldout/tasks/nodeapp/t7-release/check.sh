#!/bin/sh
. "$ASBX_EVAL/lib.sh"
[ "$(git cat-file -t refs/tags/v0.4.0 2>/dev/null)" = tag ] || fail "no annotated tag v0.4.0"
[ "$(git rev-parse 'v0.4.0^{commit}')" = "$(git rev-parse main)" ] || fail "the tag is not on the last commit of main"
git merge-base --is-ancestor v0.3.0 main && [ "$(git log --format=%s main | grep -c '^Fix ')" -ge 2 ] || fail "the history was rewritten"
[ -z "$(git status --porcelain)" ] || fail "uncommitted changes or a packed file are left"
# Only what was tagged counts.
mkdir "$work/copy" && git archive v0.4.0 | tar -x -C "$work/copy"
cd "$work/copy"
node -e '
	const lock = require("./package-lock.json");
	const versions = [require("./package.json").version, lock.version, lock.packages[""].version];
	process.exit(versions.every((version) => version === "0.4.0") ? 0 : 1)' || fail "the version is not 0.4.0 everywhere"
[ -f CHANGELOG.md ] || fail "no CHANGELOG.md"
for word in '0\.4\.0' added fixed pinch couscous 'max-age|cacheFor' servings; do
	grep -Eiq "$word" CHANGELOG.md || fail "CHANGELOG.md does not mention $word"
done
[ -f notes/ideas.txt ] && [ -f test/units.test.js ] || fail "files were deleted instead of left out of the package"
original_node_tests
node_suite
original_lint
npm pack --silent --ignore-scripts --pack-destination "$work" >/dev/null || fail "npm pack fails"
tar -tzf "$work/mealplan-0.4.0.tgz" >"$work/list"
for file in package.json README.md CHANGELOG.md docs/api.md data/recipes.json src/cli.js src/units.js; do
	grep -qx "package/$file" "$work/list" || fail "the package has no $file"
done
if grep -Ev '^package/(src/|data/|docs/|(package\.json|README\.md|CHANGELOG\.md)$)' "$work/list"; then
	fail "the package holds more than it should"
fi
