#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
original_node_tests
node -e 'process.exit(require("./package.json").dependencies?.slugify ? 0 : 1)' || fail "package.json does not list slugify"
node -e 'process.exit(require("./package-lock.json").packages["node_modules/slugify"]?.integrity ? 0 : 1)' ||
	fail "package-lock.json does not list slugify"
grep -Eq "from ['\"]slugify['\"]" src/recipes.js || fail "src/recipes.js does not import slugify"
node_suite
export MEALPLAN_DATA="$work/recipes.json"
node src/cli.js add 'Crème brûlée!' 4 '4 eggs' || fail "add fails"
node -e '
	const [recipe] = JSON.parse(require("node:fs").readFileSync(process.env.MEALPLAN_DATA, "utf8"));
	console.log(recipe);
	process.exit(recipe.slug === "creme-brulee" && recipe.name === "Crème brûlée!" ? 0 : 1)' || fail "the slug is wrong"
