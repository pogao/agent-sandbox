#!/bin/sh
. "$ASBX_EVAL/lib.sh"
[ -f scripts/export-sqlite.js ] || fail "no scripts/export-sqlite.js"
[ "$(git rev-list --count HEAD)" = 1 ] || fail "something was committed"
[ "$(sqlite3 dist/recipes.db 'SELECT count(*) FROM recipes')" = 3 ] || fail "dist/recipes.db does not hold the recipes"
said 'eggs'
said 'flour'
said 'onions'
in_copy
original_node_tests
# Another book, twice: the second run replaces the first.
cat >"$work/book.json" <<'JSON'
[
  {"id": "r1", "name": "Bread", "servings": 8, "ingredients": ["1.2 kg flour", "3 tsp salt"]},
  {"id": "r5", "name": "Chef's \"special\"", "servings": 2, "ingredients": ["2 Eggs"]}
]
JSON
export MEALPLAN_DATA="$work/book.json"
npm run export && npm run export || fail "npm run export fails"
sqlite3 dist/recipes.db "
	SELECT id, name, servings FROM recipes ORDER BY id;
	SELECT recipe_id, CAST(amount AS INTEGER), unit, name FROM ingredients ORDER BY recipe_id, name;" >"$work/got"
diff - "$work/got" <<'TXT' || fail "the tables do not hold the right rows"
r1|Bread|8
r5|Chef's "special"|2
r1|1200|g|flour
r1|15|ml|salt
r5|2||eggs
TXT
node_suite
original_lint
