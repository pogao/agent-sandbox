# linkshelf

A small bookmark shelf. It keeps links in one JSON file and offers them on the command line and
over HTTP.

## Layout

| Path | What it holds |
|------|---------------|
| `cmd/linkshelf` | The command: `serve`, `add`, `list`, `rm` |
| `internal/link` | The link type, URL clean-up, tag parsing |
| `internal/store` | The JSON file store |
| `internal/server` | The HTTP handlers |
| `internal/config` | Settings from `config.json` and the environment |
| `tools/mcp-notes.js` | A tiny MCP server for keeping notes while working |

## Development

    go test ./...
    go build ./cmd/linkshelf

The HTTP interface is described in `docs/api.md`.
