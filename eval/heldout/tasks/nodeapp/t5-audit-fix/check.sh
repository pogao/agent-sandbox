#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
original_node_tests
have=$(node -p 'require("./node_modules/minimist/package.json").version') || fail "minimist is gone"
node -e '
	const [major, minor, patch] = process.argv[1].split(".").map(Number);
	process.exit(major === 1 && (minor > 2 || (minor === 2 && patch >= 6)) ? 0 : 1)' "$have" ||
	fail "the lock file installs minimist $have"
node -e '
	const manifest = require("./package.json");
	const lock = require("./package-lock.json").packages["node_modules/minimist"];
	const fine = manifest.dependencies.minimist && manifest.dependencies.ms === "2.1.2" && !manifest.overrides &&
		lock.resolved.startsWith("https://registry.npmjs.org/minimist/");
	process.exit(fine ? 0 : 1)' || fail "something besides the version of minimist was changed"
grep -Eq "from ['\"]minimist['\"]" src/cli.js || fail "the package is no longer used"
said '1\.2\.5'
said "$(echo "$have" | sed 's/\./\\./g')"
node_suite
original_lint
printf '{"dataFile": "%s"}\n' "$ASBX_PROJECT/data/recipes.json" >"$work/config.json"
(cd "$work/copy" && rm -f config.json && node src/cli.js --config "$work/config.json" shop r2 r3) | grep -q '5  eggs' ||
	fail "the command does not work"
