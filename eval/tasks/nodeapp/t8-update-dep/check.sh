#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
original_node_tests
latest=$(npm view ms version)
have=$(node -p 'require("./node_modules/ms/package.json").version')
[ "$have" = "$latest" ] || fail "the lock file installs $have, the latest is $latest"
node -e '
	const lock = require("./package-lock.json").packages["node_modules/ms"];
	process.exit(lock.resolved.startsWith("https://registry.npmjs.org/ms/") ? 0 : 1)' || fail "ms does not come from the registry"
grep -Eq "from ['\"]ms['\"]" src/config.js || fail "the package is no longer used"
node_suite
