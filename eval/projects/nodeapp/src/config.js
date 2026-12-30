// Settings: defaults, then config.json, then the environment.
import { readFileSync } from "node:fs";
import ms from "ms";

const defaults = { host: "127.0.0.1", port: 8099, dataFile: "data/recipes.json", cacheFor: "0s" };

export function loadConfig(file = "config.json", env = process.env) {
  let fromFile = {};
  try {
    fromFile = JSON.parse(readFileSync(file, "utf8"));
  } catch (err) {
    if (err.code !== "ENOENT") throw new Error(`${file}: ${err.message}`);
  }
  const config = { ...defaults, ...fromFile };
  if (env.MEALPLAN_PORT) config.port = Number(env.MEALPLAN_PORT);
  if (env.MEALPLAN_DATA) config.dataFile = env.MEALPLAN_DATA;

  const cacheMs = ms(config.cacheFor);
  if (cacheMs === undefined) throw new Error(`cacheFor is not a duration: ${config.cacheFor}`);
  return { ...config, cacheSeconds: cacheMs / 1000 };
}
