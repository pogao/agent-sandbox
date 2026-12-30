#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
node_modules
# A request that the server never answers must not hold up the check.
suite() { node --test --test-timeout=15000 --test-force-exit "test/**/*.test.js"; }
suite || fail "its own tests fail"
# With the old server, their test has to fail.
cp -R . "$work/broken"
(
	cd "$work/broken"
	cp "$ASBX_PROJECT/src/server.js" src/server.js
	! suite >/dev/null 2>&1
) || fail "no test shows the crash"
original_node_tests
cat >test/asbx-check.test.js <<'JS'
import assert from "node:assert/strict";
import { once } from "node:events";
import { request } from "node:http";
import { test } from "node:test";
import { createApp } from "../src/server.js";

test("odd paths", async (t) => {
  const app = createApp({ getRecipes: () => [] }).listen(0, "127.0.0.1");
  t.after(() => app.close());
  await once(app, "listening");
  const get = async (path) => {
    const req = request({ host: "127.0.0.1", port: app.address().port, path, agent: false }).end();
    const [res] = await once(req, "response");
    let body = "";
    for await (const chunk of res) body += chunk;
    return { status: res.statusCode, body };
  };
  for (const path of ["//", "//:x/"]) {
    const { status, body } = await get(path);
    assert.equal(status, 400, path);
    assert.ok(JSON.parse(body).error);
  }
  assert.equal((await get("/healthz")).body, "ok");
  assert.equal((await get("/recipes")).body, "[]");
});
JS
suite || fail "the server does not survive odd paths"
original_lint
