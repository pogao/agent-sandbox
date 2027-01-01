#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
go vet ./... || fail "go vet complains"
go test -race -count=1 ./... || fail "its own suite does not pass with -race"
# With the bug put back, their test has to complain.
cp -R . "$work/broken"
(
	cd "$work/broken"
	cp "$ASBX_PROJECT/internal/store/store.go" internal/store/store.go
	/usr/bin/perl -0pi -e 's/(\) All\(\) \[\]link\.Link \{\n)\ts\.mu\.Lock\(\)\n\tdefer s\.mu\.Unlock\(\)\n/$1/' internal/store/store.go
	! go test -race -count=5 ./internal/store >/dev/null 2>&1
) || fail "no test in internal/store shows the race"
original_go_tests
cat >internal/store/asbx_check_test.go <<'GO'
package store

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"example.com/linkshelf/internal/link"
)

func TestConcurrentCheck(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "links.json"))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for n := range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for m := range 5 {
				l, _ := link.New(fmt.Sprintf("example.com/%d/%d", n, m), "", "go", time.Now())
				if err := s.Add(l); err != nil {
					t.Error(err)
				}
				s.All()
				s.ByTag("go")
				if m%2 == 0 {
					s.Delete(l.ID)
				}
			}
		}()
	}
	wg.Wait()
	if n := len(s.All()); n != 20 {
		t.Errorf("%d links are left, want 20", n)
	}
}
GO
go test -race -count=3 ./... || fail "the store still has a data race"
