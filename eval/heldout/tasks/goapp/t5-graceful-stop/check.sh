#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
original_go_tests
go_suite
go build -o "$work/linkshelf" ./cmd/linkshelf
port=$(node -e '
	const server = require("node:net").createServer().listen(0, "127.0.0.1", () => {
		console.log(server.address().port);
		server.close();
	})')
export LINKSHELF_DATA="$work/links.json" LINKSHELF_ADDR="127.0.0.1:$port"
"$work/linkshelf" serve >"$work/serve.log" 2>&1 &
pid=$!
trap 'kill -9 $pid 2>/dev/null || true; chmod -R u+w "$work" && rm -rf "$work"' EXIT
curl -sS --retry 20 --retry-delay 1 --retry-connrefused "http://127.0.0.1:$port/healthz" || fail "the server does not start"
# The signal comes while the body of this request is still on its way.
node -e '
	const body = JSON.stringify({ url: "example.com/slow", title: "Slow" });
	const socket = require("node:net").connect(Number(process.argv[1]), "127.0.0.1", () => {
		socket.write(`POST /links HTTP/1.1\r\nHost: localhost\r\nContent-Length: ${body.length}\r\n\r\n${body.slice(0, 10)}`);
		setTimeout(() => socket.write(body.slice(10)), 2500);
	});
	socket.on("data", (data) => { process.stdout.write(data); socket.end(); });
	socket.on("error", (err) => { console.log(err.message); });
' "$port" >"$work/answer" &
client=$!
sleep 1
kill -TERM "$pid"
code=0
wait "$pid" || code=$?
wait "$client" || true
cat "$work/serve.log" "$work/answer"
grep -q '^HTTP/1.1 201' "$work/answer" || fail "a running request was cut off"
[ "$code" = 0 ] || fail "the server exits with status $code"
grep -q 'example.com/slow' "$work/links.json" || fail "the last link was not saved"
grep -Eiq 'stop|shut|terminat|drain' "$work/serve.log" || fail "the log does not say that it is stopping"
