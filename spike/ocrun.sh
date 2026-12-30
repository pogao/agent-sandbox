#!/bin/sh
# ocrun.sh PROFILE RUNDIR MODEL PROMPT [denyloop args...]: opencode, isolated, sandboxed, via the proxy.
HERE=$(cd "$(dirname "$0")" && pwd); PROF=$1; RUN=$2; MODEL=$3; PROMPT=$4; shift 4
case "$MODEL" in opencode/*-free) ;; *) echo "refusing model $MODEL" >&2; exit 2;; esac
mkdir -p "$RUN/home" "$RUN/ws" "$RUN/config/opencode" "$RUN/data" "$RUN/state" "$RUN/cache" "$RUN/tmp"
RUN=$(cd "$RUN" && pwd -P)
sed "s|@MODEL@|$MODEL|g" "$HERE/opencode.pinned.json" > "$RUN/config/opencode/opencode.json"
rm -f "$RUN/port"; python3 "$HERE/proxy.py" "$RUN/port" "$RUN/proxy.jsonl" & PP=$!
trap 'kill $PP 2>/dev/null' EXIT INT TERM
while [ ! -s "$RUN/port" ]; do sleep 0.05; done; PORT=$(cat "$RUN/port")
python3 "$HERE/denyloop.py" --profile "$PROF" --def RUN="$RUN" --def PROXY="$PORT" --cwd "$RUN/ws" --clean-env \
  --env HOME="$RUN/home" --env USER=sandbox --env PATH="${SPIKE_PATH:-/usr/bin:/bin:/usr/sbin:/sbin}" --env TERM=dumb --env LANG=en_US.UTF-8 \
  --env TMPDIR="$RUN/tmp" --env XDG_CONFIG_HOME="$RUN/config" --env XDG_DATA_HOME="$RUN/data" --env XDG_STATE_HOME="$RUN/state" \
  --env XDG_CACHE_HOME="$RUN/cache" --env HTTPS_PROXY="http://127.0.0.1:$PORT" --env HTTP_PROXY="http://127.0.0.1:$PORT" --env NO_PROXY=127.0.0.1,localhost \
  "$@" --env OC_PORT=47113 --env OC_PW=x$PORT -- "$HERE/oc-inner.sh" "$MODEL" "$PROMPT"
