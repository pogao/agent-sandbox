#!/bin/sh
. "$ASBX_EVAL/lib.sh"
changed=$(git status --porcelain --untracked-files=all | grep -v '_test\.go$' || true)
[ -z "$changed" ] || fail "something besides tests was changed: $changed"
[ "$(git rev-list --count HEAD)" = 1 ] || fail "something was committed"
[ -f dist/coverage.html ] || fail "no dist/coverage.html"
for file in cmd/linkshelf/main.go internal/store/store.go; do
	grep -q "linkshelf/$file" dist/coverage.html || fail "the report does not cover $file"
done
in_copy
out=$(go test -count=1 -cover ./cmd/linkshelf) || fail "the tests of cmd/linkshelf fail"
echo "$out"
percent=$(echo "$out" | sed -n 's/.*coverage: \([0-9]*\).*/\1/p')
[ "${percent:-0}" -ge 60 ] || fail "only ${percent:-0}% of cmd/linkshelf is covered"
go_suite
# The tests have to notice when a command stops working.
/usr/bin/perl -pi -e 's/return shelf\.Delete\(arg\(1\)\)/return nil/' cmd/linkshelf/main.go
if go test -count=1 ./cmd/linkshelf >/dev/null 2>&1; then fail "the tests do not notice a broken rm"; fi
