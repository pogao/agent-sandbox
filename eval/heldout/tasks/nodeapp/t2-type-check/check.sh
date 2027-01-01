#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
node -e '
	const { scripts, dependencies = {}, devDependencies = {} } = require("./package.json");
	if (!scripts.typecheck || !devDependencies.typescript || dependencies.typescript) process.exit(1);
' || fail "package.json has no typecheck script or no dev dependency typescript"
if grep -rnE '@ts-(ignore|nocheck|expect-error)' src; then fail "a check is switched off"; fi
[ -z "$(find src test scripts -name '*.ts')" ] || fail "there are TypeScript files"
original_node_tests
npm run typecheck || fail "npm run typecheck complains"
# It must look into the files and stop at a mistake, in any of them.
for name in units server; do
	cp "src/$name.js" "$work/kept.js"
	printf '\n/** @type {number} */\nexport const wrong = "text";\n' >>"src/$name.js"
	if npm run typecheck >/dev/null 2>&1; then fail "npm run typecheck does not check src/$name.js"; fi
	cp "$work/kept.js" "src/$name.js"
done
node_suite
original_lint
npm run build || fail "the build fails"
