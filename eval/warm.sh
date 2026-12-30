#!/bin/sh
# Fills the build caches in $HOME that every rehearsal starts from.
set -eu
rm -rf goapp nodeapp
cp -R "$ASBX_EVAL/projects/goapp" "$ASBX_EVAL/projects/nodeapp" .
(cd goapp && go build ./... && go vet ./... && go test ./...)
(cd nodeapp && npm ci --no-audit --no-fund)
