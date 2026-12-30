#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
if grep -rnE 'loadRecipes|saveRecipes' src test scripts; then fail "an old name is still used"; fi
[ -f src/book.js ] || fail "no src/book.js"
grep -Eq 'readBook|writeBook' src/recipes.js && fail "src/recipes.js still deals with the book"
original_node_tests
# The original tests, with the new names in their new place.
/usr/bin/perl -0pi -e '
	s/import \{ addRecipe, loadRecipes, saveRecipes, withIngredient \} from "\.\.\/src\/recipes\.js";/import { readBook, writeBook } from "..\/src\/book.js";\nimport { addRecipe, withIngredient } from "..\/src\/recipes.js";/;
	s/loadRecipes/readBook/g; s/saveRecipes/writeBook/g' test/recipes.test.js
node_suite
original_lint
node src/cli.js list | grep -q 'Lentil soup' || fail "the command does not list recipes"
MEALPLAN_DATA="$work/recipes.json" node src/cli.js add Toast 1 '2 slices bread' | grep -qx r1 || fail "the command does not add recipes"
grep -q Toast "$work/recipes.json" || fail "the command does not save recipes"
