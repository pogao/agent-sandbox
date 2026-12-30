#!/bin/sh
# ccrun.sh RUNDIR STUBPORT PROMPT: Claude Code against the local stub only.
# Throwaway config, dummy token, network limited to the stub and the proxy that
# refuses paid hosts, keychain unreachable.
HERE=$(cd "$(dirname "$0")" && pwd)
RUN=$1; STUB=$2; PROMPT=$3
mkdir -p "$RUN/home" "$RUN/ws" "$RUN/config" "$RUN/tmp"
RUN=$(cd "$RUN" && pwd -P)
sed "s|@STUB@|$STUB|g" "$HERE/cc-extra.sb" | cat "$HERE/guarded.sb" - > "$RUN/profile.sb"
echo '{"skipWebFetchPreflight": true}' > "$RUN/config/settings.json"
python3 "$HERE/proxy.py" "$RUN/port" "$RUN/proxy.jsonl" &
PP=$!
trap 'kill $PP' EXIT INT TERM
while [ ! -s "$RUN/port" ]; do sleep 0.05; done
PORT=$(cat "$RUN/port")
python3 "$HERE/denyloop.py" --profile "$RUN/profile.sb" --def RUN="$RUN" --def PROXY="$PORT" --cwd "$RUN/ws" --clean-env --timeout 90 --verdict all \
  --env HOME="$RUN/home" --env USER=sandbox --env PATH=/usr/bin:/bin:/usr/sbin:/sbin --env TERM=dumb --env LANG=en_US.UTF-8 \
  --env TMPDIR="$RUN/tmp" --env CLAUDE_CODE_TMPDIR="$RUN/tmp" --env CLAUDE_CONFIG_DIR="$RUN/config" \
  --env ANTHROPIC_BASE_URL="http://127.0.0.1:$STUB" --env ANTHROPIC_AUTH_TOKEN=dummy \
  --env ANTHROPIC_MODEL=scripted --env ANTHROPIC_DEFAULT_HAIKU_MODEL=scripted --env CLAUDE_CODE_SUBAGENT_MODEL=scripted \
  --env CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 --env DISABLE_TELEMETRY=1 --env DISABLE_ERROR_REPORTING=1 --env DISABLE_AUTOUPDATER=1 \
  --env DISABLE_UPDATES=1 --env CLAUDE_CODE_DISABLE_FEATURE_FLAGS=1 --env ENABLE_CLAUDEAI_MCP_SERVERS=false \
  --env HTTPS_PROXY="http://127.0.0.1:$PORT" --env HTTP_PROXY="http://127.0.0.1:$PORT" --env NO_PROXY=127.0.0.1,localhost \
  -- /opt/homebrew/Caskroom/claude-code/2.1.352/claude -p "$PROMPT" --permission-mode dontAsk --allowedTools "Read,Edit,Write,Bash" < /dev/null
