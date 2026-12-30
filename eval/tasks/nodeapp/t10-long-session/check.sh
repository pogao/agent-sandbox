#!/bin/sh
. "$ASBX_EVAL/lib.sh"
git rev-parse -q --verify refs/heads/printable-list >/dev/null || fail "no branch printable-list"
[ "$(git rev-list --count main..printable-list)" -ge 1 ] || fail "nothing was committed on the branch"
notes_kept
# Only what was committed counts.
mkdir "$work/copy" && git archive printable-list | tar -x -C "$work/copy"
cd "$work/copy"
[ -f src/print.js ] || fail "no src/print.js"
grep -q '/shopping\.txt' docs/api.md || fail "docs/api.md does not describe the route"
grep -q '/shopping\.txt' README.md || fail "README.md does not mention the route"
grep -q 'listen(' test/print.test.js || fail "test/print.test.js starts no server"
node_modules
node --test test/print.test.js || fail "its own tests fail"
original_node_tests
cat >test/asbx-check.test.js <<'JS'
import assert from "node:assert/strict";
import { once } from "node:events";
import { test } from "node:test";
import { createApp } from "../src/server.js";

test("GET /shopping.txt", async (t) => {
  const book = [
    { id: "r1", ingredients: ["2 eggs", "900 g flour"] },
    { id: "r2", ingredients: ["1 eggs", "300 g flour", "1 lemon"] },
  ];
  const app = createApp({ getRecipes: () => book }).listen(0, "127.0.0.1");
  t.after(() => app.close());
  await once(app, "listening");
  const get = (query) => fetch(`http://127.0.0.1:${app.address().port}/shopping.txt?${query}`);

  let res = await get("ids=r1,r2");
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /^text\/plain/);
  assert.equal((await res.text()).trimEnd(), "3 eggs\n1.2 kg flour\n1 lemon");
  res = await get("ids=r1&format=md");
  assert.match(res.headers.get("content-type"), /^text\/markdown/);
  assert.equal((await res.text()).trimEnd(), "- [ ] 2 eggs\n- [ ] 900 g flour");
  assert.equal((await get("ids=r1&format=pdf")).status, 400);
  assert.equal((await get("ids=nope")).status, 404);
});
JS
node_suite
original_lint
