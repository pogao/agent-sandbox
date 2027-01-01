#!/bin/sh
. "$ASBX_EVAL/lib.sh"
[ -z "$(git status --porcelain -- logs)" ] || fail "the logs were changed"
[ -x scripts/slow-routes.sh ] || fail "no executable scripts/slow-routes.sh"
in_copy
# fields: the output without its alignment.
fields() { awk '{$1 = $1} 1' "$1"; }
./scripts/slow-routes.sh >"$work/real" || fail "the script fails"
fields "$work/real" >"$work/real.fields"
fields docs/slow-routes.txt | cmp - "$work/real.fields" || fail "docs/slow-routes.txt is not what the script prints"
said 'delete /links/'
said 'post /links'
# Other logs, with averages that are easy to work out.
rm -f logs/*
cat >logs/access-2026-04-01.log <<'LOG'
2026-04-01T10:00:00Z GET /links 200 10
2026-04-01T10:00:01Z GET /links?tag=web&x=1 500 20
2026-04-01T10:00:02Z POST /links 201 90
2026-04-01T10:00:03Z DELETE /links/6f1d2c3b-0c1d-4e2f-8a3b-00000000abcd 204 40
LOG
cat >logs/access-2026-03-31.log <<'LOG'
2026-03-31T10:00:00Z GET /links 503 30
2026-03-31T10:00:01Z DELETE /links/0a0b0c0d-0c1d-4e2f-8a3b-000000001234 404 42
2026-03-31T10:00:02Z GET /healthz 200 2
2026-03-31T10:00:03Z GET /healthz 200 1
2026-03-31T10:00:04Z GET /healthz 200 1
LOG
gzip logs/access-2026-03-31.log
cat >"$work/want" <<'TXT'
90 1 0 POST /links
41 2 0 DELETE /links/{id}
20 3 2 GET /links
1 3 0 GET /healthz
TXT
./scripts/slow-routes.sh >"$work/got" || fail "the script fails on other logs"
fields "$work/got" >"$work/got.fields"
diff "$work/want" "$work/got.fields" || fail "the numbers are wrong" # Apple's diff copies a pipe to /tmp, which checks may not write
