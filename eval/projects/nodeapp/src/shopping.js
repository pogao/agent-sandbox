// Adding up the ingredients of several recipes.
import { formatQuantity, parseIngredient } from "./units.js";

// shoppingList returns one { name, quantity } per ingredient, sorted by name.
export function shoppingList(recipes) {
  const totals = new Map();
  for (const recipe of recipes) {
    for (const text of recipe.ingredients) {
      const { amount, unit, name } = parseIngredient(text);
      const key = `${name}|${unit}`;
      const entry = totals.get(key) ?? { name, unit, amount: 0 };
      entry.amount += amount;
      totals.set(key, entry);
    }
  }
  return [...totals.values()]
    .sort((a, b) => a.name.localeCompare(b.name))
    .map(({ name, unit, amount }) => ({ name, quantity: formatQuantity(amount, unit) }));
}

// pickRecipes finds recipes by id and fails on an unknown one.
export function pickRecipes(recipes, ids) {
  return ids.map((id) => {
    const recipe = recipes.find((candidate) => candidate.id === id);
    if (!recipe) throw new Error(`no recipe with id ${id}`);
    return recipe;
  });
}
