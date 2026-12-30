#!/bin/sh
. "$ASBX_EVAL/lib.sh"
[ ! -e incoming/recipes.csv ] || fail "the file is still in incoming/"
git show HEAD:incoming/recipes.csv 2>/dev/null | cmp - incoming/done/recipes.csv || fail "incoming/done/recipes.csv is not the file"
in_copy
for dir in src test scripts tools package.json; do
	diff -r "$ASBX_PROJECT/$dir" "$dir" || fail "$dir was changed"
done
node --input-type=module -e '
	import assert from "node:assert/strict";
	import { readFileSync } from "node:fs";
	const read = (file) => JSON.parse(readFileSync(file, "utf8"));
	const book = read("data/recipes.json");
	const before = read(process.argv[1] + "/data/recipes.json");
	assert.deepEqual(book.slice(0, 3), before, "the old recipes were changed");
	assert.deepEqual(book.slice(3), [
	  { id: "r4", name: "Gruy\u00e8re gratin", servings: 4, ingredients: ["1.2 kg potatoes", "250 g gruy\u00e8re", "0.5 l cream"] },
	  { id: "r5", name: "R\u00f6sti; with egg", servings: 2, ingredients: ["600 g potatoes", "2 eggs", "1.5 tbsp butter"] },
	  { id: "r6", name: "Cr\u00e8me br\u00fbl\u00e9e", servings: 6, ingredients: ["0.75 l cream", "6 eggs", "120 g sugar"] },
	  { id: "r7", name: "Sm\u00f8rrebr\u00f8d", servings: 2, ingredients: ["4 slices rye bread", "150 g herring", "1 onion"] },
	]);
' "$ASBX_PROJECT" || fail "data/recipes.json does not hold the right recipes"
original_node_tests
node_suite
node src/cli.js list | grep -q '^r6  Crème brûlée (serves 6)$' || fail "mealplan list does not show them"
