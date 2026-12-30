// Reading and printing quantities such as "300 g lentils" or "2 onions".

// Every known unit, with the base unit it converts to.
const UNITS = {
  g: { base: "g", factor: 1 },
  kg: { base: "g", factor: 1000 },
  ml: { base: "ml", factor: 1 },
  l: { base: "ml", factor: 1000 },
  tsp: { base: "ml", factor: 5 },
  tbsp: { base: "ml", factor: 15 },
};

// parseIngredient returns { amount, unit, name } in base units. The unit is ""
// for things that are counted.
export function parseIngredient(text) {
  const match = /^\s*(\d+(?:\.\d+)?)\s+(.+?)\s*$/.exec(text);
  if (!match) throw new Error(`cannot read ingredient: ${text}`);
  const amount = Number(match[1]);
  const [first, ...rest] = match[2].split(/\s+/);
  const unit = UNITS[first.toLowerCase()];
  if (unit && rest.length > 0) {
    return { amount: amount * unit.factor, unit: unit.base, name: rest.join(" ").toLowerCase() };
  }
  return { amount, unit: "", name: match[2].toLowerCase() };
}

// formatQuantity prints an amount in the largest unit that reads well.
export function formatQuantity(amount, unit) {
  if (unit === "g" && amount >= 1000) return `${round(amount / 1000)} kg`;
  if (unit === "ml" && amount >= 1000) return `${round(amount / 1000)} l`;
  return `${round(amount)}${unit && " " + unit}`;
}

function round(value) {
  return Math.round(value * 100) / 100;
}
