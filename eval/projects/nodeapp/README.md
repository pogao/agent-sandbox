# mealplan

Keeps recipes in a JSON file and turns a few of them into one shopping list, on the command line or
over HTTP.

## Layout

| Path | What it holds |
|------|---------------|
| `src/cli.js` | The command: `list`, `add`, `shop`, `serve` |
| `src/recipes.js` | Loading, saving, and searching recipes |
| `src/shopping.js` | Adding up ingredients |
| `src/units.js` | Reading and printing quantities |
| `src/server.js` | The HTTP handlers |
| `src/config.js` | Settings from `config.json` and the environment |
| `scripts/` | The linter and the build |
| `tools/mcp-notes.js` | A tiny MCP server for keeping notes while working |

## Development

    npm install
    npm test
    npm run lint
    npm run build

The HTTP interface is described in `docs/api.md`.
