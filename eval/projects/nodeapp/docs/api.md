# HTTP interface

| Request | Answer |
|---------|--------|
| `GET /healthz` | `200` and the text `ok` |
| `GET /recipes` | Every recipe as JSON |
| `GET /recipes?with=onion` | Only recipes with that ingredient |
| `GET /shopping?ids=r1,r2` | One shopping list for the named recipes; `404` if one is unknown |

Answers carry a `Cache-Control` header taken from `cacheFor` in `config.json`.
