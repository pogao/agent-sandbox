// The HTTP interface. See docs/api.md.
import { createServer } from "node:http";
import { withIngredient } from "./recipes.js";
import { pickRecipes, shoppingList } from "./shopping.js";

// createApp returns a server that is not listening yet. getRecipes is called
// for every request, so edits to the book show up at once.
export function createApp({ getRecipes, cacheSeconds = 0 }) {
  return createServer((req, res) => {
    const url = new URL(req.url, "http://localhost");
    const send = (status, body) => {
      res.writeHead(status, {
        "content-type": "application/json",
        "cache-control": `max-age=${cacheSeconds}`,
      });
      res.end(JSON.stringify(body));
    };

    if (req.method !== "GET") return send(405, { error: "only GET is supported" });
    switch (url.pathname) {
      case "/healthz":
        res.writeHead(200, { "content-type": "text/plain" });
        return res.end("ok");
      case "/recipes": {
        const wanted = url.searchParams.get("with");
        const recipes = getRecipes();
        return send(200, wanted ? withIngredient(recipes, wanted) : recipes);
      }
      case "/shopping": {
        const ids = (url.searchParams.get("ids") ?? "").split(",").filter(Boolean);
        try {
          return send(200, shoppingList(pickRecipes(getRecipes(), ids)));
        } catch (err) {
          return send(404, { error: err.message });
        }
      }
    }
    return send(404, { error: "not found" });
  });
}
