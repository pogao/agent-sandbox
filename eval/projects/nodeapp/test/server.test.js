import assert from "node:assert/strict";
import { once } from "node:events";
import { after, before, test } from "node:test";
import { createApp } from "../src/server.js";

const book = [
  { id: "r1", name: "Soup", servings: 2, ingredients: ["2 onions"] },
  { id: "r2", name: "Pancakes", servings: 2, ingredients: ["2 eggs"] },
];

let app;
let base;
before(async () => {
  app = createApp({ getRecipes: () => book, cacheSeconds: 60 });
  app.listen(0, "127.0.0.1");
  await once(app, "listening");
  base = `http://127.0.0.1:${app.address().port}`;
});
after(() => app.close());

test("lists and filters recipes", async () => {
  const all = await fetch(`${base}/recipes`);
  assert.equal(all.headers.get("cache-control"), "max-age=60");
  assert.equal((await all.json()).length, 2);
  const some = await (await fetch(`${base}/recipes?with=eggs`)).json();
  assert.deepEqual(some.map((recipe) => recipe.id), ["r2"]);
});

test("builds a shopping list", async () => {
  const list = await (await fetch(`${base}/shopping?ids=r1,r2`)).json();
  assert.deepEqual(list.map((entry) => entry.name), ["eggs", "onions"]);
  assert.equal((await fetch(`${base}/shopping?ids=r9`)).status, 404);
});

test("refuses what it does not know", async () => {
  assert.equal((await fetch(`${base}/nope`)).status, 404);
  assert.equal((await fetch(`${base}/recipes`, { method: "POST" })).status, 405);
  assert.equal(await (await fetch(`${base}/healthz`)).text(), "ok");
});
