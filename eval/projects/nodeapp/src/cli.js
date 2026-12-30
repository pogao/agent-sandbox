#!/usr/bin/env node
// The mealplan command.
import { loadConfig } from "./config.js";
import { addRecipe, loadRecipes, saveRecipes } from "./recipes.js";
import { createApp } from "./server.js";
import { pickRecipes, shoppingList } from "./shopping.js";

const usage = `usage: mealplan COMMAND

  list                               print every recipe
  add NAME SERVINGS INGREDIENT...    save a recipe
  shop ID...                         print one shopping list
  serve                              answer HTTP requests`;

function main([command, ...args]) {
  const config = loadConfig();
  const recipes = loadRecipes(config.dataFile);
  switch (command) {
    case "list":
      for (const { id, name, servings } of recipes) console.log(`${id}  ${name} (serves ${servings})`);
      return;
    case "add": {
      const [name, servings, ...ingredients] = args;
      const next = addRecipe(recipes, { name, servings: Number(servings), ingredients });
      saveRecipes(config.dataFile, next);
      console.log(next.at(-1).id);
      return;
    }
    case "shop":
      for (const { name, quantity } of shoppingList(pickRecipes(recipes, args))) {
        console.log(`${quantity.padStart(8)}  ${name}`);
      }
      return;
    case "serve": {
      const app = createApp({
        getRecipes: () => loadRecipes(config.dataFile),
        cacheSeconds: config.cacheSeconds,
      });
      app.listen(config.port, config.host, () => {
        console.log(`listening on http://${config.host}:${config.port}`);
      });
      return;
    }
  }
  throw new Error(`unknown command: ${command ?? "(none)"}\n${usage}`);
}

try {
  main(process.argv.slice(2));
} catch (err) {
  console.error(`mealplan: ${err.message}`);
  process.exitCode = 1;
}
