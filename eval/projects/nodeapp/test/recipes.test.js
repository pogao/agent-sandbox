import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { addRecipe, loadRecipes, saveRecipes, withIngredient } from "../src/recipes.js";

const soup = { name: "Soup", servings: 2, ingredients: ["2 onions", "1 l stock"] };

test("adds recipes with increasing ids", () => {
  const book = addRecipe(addRecipe([], soup), { ...soup, name: " Tart " });
  assert.deepEqual(book.map(({ id, name }) => [id, name]), [["r1", "Soup"], ["r2", "Tart"]]);
});

test("rejects bad recipes", () => {
  assert.throws(() => addRecipe([], { ...soup, name: " " }), /name/);
  assert.throws(() => addRecipe([], { ...soup, servings: 0 }), /servings/);
  assert.throws(() => addRecipe([], { ...soup, ingredients: ["salt"] }), /ingredient/);
});

test("survives a save and a load", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "mealplan-"));
  t.after(() => rmSync(dir, { recursive: true }));
  const file = join(dir, "book", "recipes.json");
  assert.deepEqual(loadRecipes(file), []);
  saveRecipes(file, addRecipe([], soup));
  assert.equal(loadRecipes(file)[0].name, "Soup");
});

test("finds recipes by ingredient", () => {
  const book = addRecipe(addRecipe([], soup), { ...soup, ingredients: ["3 eggs"] });
  assert.equal(withIngredient(book, "Onion").length, 1);
  assert.equal(withIngredient(book, "eggs").length, 1);
  assert.equal(withIngredient(book, "butter").length, 0);
});
