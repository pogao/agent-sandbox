# HTTP interface

All bodies are JSON.

| Request | Answer |
|---------|--------|
| `GET /healthz` | `200` and the text `ok` |
| `GET /links` | Every link, newest first, at most one page |
| `GET /links?tag=go` | Only links with that tag |
| `POST /links` | Adds a link from `{"url": ..., "title": ..., "tags": "a, b"}` and returns it with `201` |
| `DELETE /links/{id}` | `204`, or `404` if there is no such link |
