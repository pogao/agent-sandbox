#!/bin/sh
# Runs inside the sandbox: opencode server on one known loopback port, client against it.
export OPENCODE_SERVER_PASSWORD="$OC_PW"
/opt/homebrew/bin/opencode serve --hostname 127.0.0.1 --port "$OC_PORT" >"$TMPDIR/serve.log" 2>&1 &
S=$!
i=0; until /usr/bin/nc -z 127.0.0.1 "$OC_PORT" 2>/dev/null; do i=$((i+1)); [ $i -gt 100 ] && { cat "$TMPDIR/serve.log"; kill $S; exit 9; }; sleep 0.1; done
/opt/homebrew/bin/opencode run --server "http://127.0.0.1:$OC_PORT" --auto --model "$1" --title spike --format json "$2"
rc=$?; kill $S 2>/dev/null; wait $S 2>/dev/null; exit $rc
