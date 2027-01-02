#!/bin/bash
# What the access log costs at each level: the fake agent's reference script
# (2,822 operations) run ROUNDS times at each of --log denied, actions and all,
# the levels taking turns. For each level: the median wall time, the heartbeats
# lost (median and the worst run), the entries, and the size of the log.
#
#   make build && eval/access-log-cost.sh
#
# ASBX and FAKE name the binaries (default bin/asbx, bin/fakeagent). BASELINE
# names a binary without the access log, such as a build of main, to run as
# one more level. No fixed port is used. Every run gets its own directory
# under TMPDIR, removed at the end.
set -u
asbx=${ASBX:-bin/asbx}
fake=${FAKE:-bin/fakeagent}
rounds=${ROUNDS:-5}
baseline=${BASELINE:-}
levels="denied actions all"
[ -n "$baseline" ] && levels="before $levels"

root=$(mktemp -d "${TMPDIR:-/tmp}/asbx-cost.XXXXXX") || exit 1
trap 'rm -rf "$root"' EXIT
root=$(cd "$root" && pwd -P)
printf 'version: 0\nextends: [base]\nfilesystem: {write: ["${workspace}/**"]}\n' >"$root/p.yaml"
"$fake" -reference >"$root/script"
now() { /usr/bin/perl -MTime::HiRes=time -e 'printf "%.6f\n", time'; }

echo "level round seconds exit heartbeats lost entries log_bytes delay_median_ms delay_max_ms" >"$root/runs"
for round in $(seq "$rounds"); do
	for level in $levels; do
		d="$root/$level-$round"
		mkdir -p "$d/ws/.bin"
		cp "$fake" "$d/ws/.bin/fakeagent"
		cp "$root/script" "$d/ws/.bin/script"
		bin=$asbx flags=(--log "$level")
		[ "$level" = before ] && bin=$baseline flags=()
		s=$(now)
		"$bin" run --policy "$root/p.yaml" --workspace "$d/ws" --out "$d/out" ${flags[@]+"${flags[@]}"} -- "$d/ws/.bin/fakeagent" "$d/ws/.bin/script" >/dev/null 2>"$d/err"
		code=$?
		e=$(now)
		secs=$(echo "$e $s" | awk '{printf "%.3f", $1-$2}')
		if [ -f "$d/out/access.jsonl" ]; then
			tail -n 1 "$d/out/access.jsonl" | jq -r --arg l "$level" --arg r "$round" --arg s "$secs" --arg c "$code" --arg b "$(stat -f %z "$d/out/access.jsonl")" \
				'[$l, $r, $s, $c, (.heartbeats // 0), (.heartbeats_lost // 0), (.lines // 0), $b, (.kernel_delay_ms.median // "-"), (.kernel_delay_ms.max // "-")] | join(" ")' >>"$root/runs"
		else
			beats=$(jq -r 'select(.heartbeats != null) | "\(.heartbeats) \(.heartbeats_lost // 0)"' "$d/out/trace.jsonl" 2>/dev/null | head -1)
			echo "$level $round $secs $code ${beats:-- -} - - - -" >>"$root/runs"
		fi
	done
done

cat "$root/runs"
echo
echo "level     runs  median_s  lost_median  lost_max  entries_median  log_bytes_median"
for level in $levels; do
	awk -v l="$level" '
		function median(a, n,   i, j, t) { for (i = 1; i <= n; i++) for (j = i + 1; j <= n; j++) if (a[j] < a[i]) { t = a[i]; a[i] = a[j]; a[j] = t }; return a[int((n + 1) / 2)] }
		$1 == l { n++; s[n] = $3; lost[n] = $6 + 0; e[n] = $7; b[n] = $8; if ($6 + 0 > max) max = $6 + 0 }
		END { printf "%-9s %4d  %8.3f  %11s  %8d  %14s  %16s\n", l, n, median(s, n), median(lost, n), max, median(e, n), median(b, n) }
	' "$root/runs"
done
