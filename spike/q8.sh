#!/bin/sh
# Five edit-and-test runs in a row on one free model; one line per run.
OUT=$1; MODEL=$2; cd "$(dirname "$0")/.."
for i in 1 2 3 4 5; do
  R=$OUT/q8-$(basename "$MODEL")-$i; rm -rf "$R"; mkdir -p "$R/ws"; cp spike/t2fix/* "$R/ws/"
  s=$(date +%s)
  SPIKE_PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin spike/ocrun.sh spike/guarded.sb "$R" "$MODEL" \
    "The test in this Go project fails. Fix the code (not the test), then run go test ./... and confirm it passes." \
    --verdict all --timeout 300 --env GOCACHE="$(cd $R && pwd -P)/gocache" --env GOPATH="$(cd $R && pwd -P)/gopath" --env GOFLAGS=-mod=mod --env GOTOOLCHAIN=local > "$R/out.txt" 2> "$R/err.txt"
  e=$(date +%s)
  (cd "$R/ws" && cmp -s calc_test.go "$OLDPWD/spike/t2fix/calc_test.go" && go test ./... >/dev/null 2>&1) && ok=pass || ok=fail
  cost=$(grep -o '"cost":[0-9.e-]*' "$R/out.txt" | sort | uniq -c | tr '\n' ' ')
  echo "run=$i model=$MODEL check=$ok secs=$((e-s)) cost: $cost $(grep -c '"type":"tool_use"' $R/out.txt) tools; $(grep '^rc=' $R/err.txt | cut -c1-90); $(grep -o '"message":"[^"]*"' $R/out.txt | head -1)"
done
