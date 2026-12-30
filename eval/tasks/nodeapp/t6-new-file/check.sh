#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
[ -f src/scale.js ] || fail "no src/scale.js"
grep -q scaleRecipe test/scale.test.js || fail "test/scale.test.js does not test scaleRecipe"
node_modules
node --test test/scale.test.js || fail "its own tests fail"
original_node_tests
cat >test/asbx-check.test.js <<'JS'
import assert from "node:assert/strict";
import { test } from "node:test";
import { scaleRecipe } from "../src/scale.js";

test("scaleRecipe", () => {
  const tart = Object.freeze({ id: "r7", name: "Tart", servings: 6, ingredients: Object.freeze(["4 onions", "0.5 l cream", "250 g flour"]) });
  const half = scaleRecipe(tart, 3);
  assert.deepEqual(half.ingredients, ["2 onions", "250 ml cream", "125 g flour"]);
  assert.equal(half.servings, 3);
  assert.equal(half.name, "Tart");
  assert.deepEqual(scaleRecipe(tart, 30).ingredients, ["20 onions", "2.5 l cream", "1.25 kg flour"]);
  assert.throws(() => scaleRecipe(tart, 0));
  assert.throws(() => scaleRecipe(tart, -2));
});
JS
node_suite
