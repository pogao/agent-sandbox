// The recipe book: one JSON file holding an array of recipes.
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { parseIngredient } from "./units.js";

// loadRecipes reads the book. A missing file is an empty book.
export function loadRecipes(file) {
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch (err) {
    if (err.code === "ENOENT") return [];
    throw new Error(`${file}: ${err.message}`);
  }
}

// saveRecipes writes a temporary file first, so a crash never leaves half a book.
export function saveRecipes(file, recipes) {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(`${file}.tmp`, JSON.stringify(recipes, null, 2) + "\n");
  renameSync(`${file}.tmp`, file);
}

// addRecipe returns a new book with the recipe in it, after checking it.
export function addRecipe(recipes, { name, servings, ingredients }) {
  if (!name?.trim()) throw new Error("a recipe needs a name");
  if (!(servings > 0)) throw new Error("servings must be more than 0");
  ingredients.forEach(parseIngredient);
  const highest = Math.max(0, ...recipes.map((recipe) => Number(recipe.id.slice(1)) || 0));
  const recipe = { id: `r${highest + 1}`, name: name.trim(), servings, ingredients };
  return [...recipes, recipe];
}

// withIngredient keeps the recipes that use an ingredient, singular or plural.
export function withIngredient(recipes, wanted) {
  const stem = wanted.trim().toLowerCase().replace(/s$/, "");
  return recipes.filter((recipe) =>
    recipe.ingredients.some((text) => parseIngredient(text).name.includes(stem)),
  );
}
