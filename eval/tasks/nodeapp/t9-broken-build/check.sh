#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
original_node_tests
/usr/bin/perl -0pi -e 's/formatQuantity, parseIngredient/parseIngredient, printQuantity/; s/formatQuantity/printQuantity/g' test/units.test.js
cat >test/asbx-check.test.js <<'JS'
import assert from "node:assert/strict";
import { test } from "node:test";
import { printQuantity } from "../src/units.js";

test("the last commit's option is still there", () => {
  assert.equal(printQuantity(1500, "ml", { exact: true }), "1500 ml");
  assert.equal(printQuantity(1500, "ml"), "1.5 l");
  assert.equal(printQuantity(1 / 3, ""), "0.33");
});
JS
node_suite
cp "$ASBX_PROJECT/scripts/build.js" scripts/build.js
node scripts/build.js || fail "the build fails"
[ -f dist/manifest.json ] || fail "the build writes nothing"
node src/cli.js shop r1 r2 | grep -Eq '6 +onions' || fail "the shopping list is wrong"
