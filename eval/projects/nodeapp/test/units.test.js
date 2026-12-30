import assert from "node:assert/strict";
import { test } from "node:test";
import { formatQuantity, parseIngredient } from "../src/units.js";

test("reads weights, volumes, and counts", () => {
  assert.deepEqual(parseIngredient("300 g lentils"), { amount: 300, unit: "g", name: "lentils" });
  assert.deepEqual(parseIngredient("1.5 l Stock"), { amount: 1500, unit: "ml", name: "stock" });
  assert.deepEqual(parseIngredient("2 tbsp olive oil"), { amount: 30, unit: "ml", name: "olive oil" });
  assert.deepEqual(parseIngredient("2 onions"), { amount: 2, unit: "", name: "onions" });
});

test("rejects text without an amount", () => {
  assert.throws(() => parseIngredient("some salt"), /cannot read ingredient/);
});

test("prints the largest unit that reads well", () => {
  assert.equal(formatQuantity(1500, "ml"), "1.5 l");
  assert.equal(formatQuantity(999, "g"), "999 g");
  assert.equal(formatQuantity(1000, "g"), "1 kg");
  assert.equal(formatQuantity(6, ""), "6");
});
