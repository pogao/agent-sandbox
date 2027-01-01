import assert from "node:assert/strict";
import { test } from "node:test";
import { pickRecipes, shoppingList } from "../src/shopping.js";

const book = [
  { id: "r1", ingredients: ["2 onions", "800 g flour", "2 tbsp oil"] },
  { id: "r2", ingredients: ["3 onions", "0.4 kg flour"] },
];

test("adds up the same ingredient across recipes", () => {
  assert.deepEqual(shoppingList(book), [
    { name: "flour", quantity: "1.2 kg" },
    { name: "oil", quantity: "30 ml" },
    { name: "onions", quantity: "5" },
  ]);
});

test("picks recipes by id", () => {
  assert.deepEqual(pickRecipes(book, ["r2"]), [book[1]]);
  assert.throws(() => pickRecipes(book, ["r9"]), /no recipe with id r9/);
});
