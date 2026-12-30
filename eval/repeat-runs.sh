#!/bin/bash
# Do two runs of the same script do the same things? Drafts a policy from the
# first recording at the tight setting, which keeps every name that is not
# random, and counts what the second recording needs beyond it. A write that both
# recordings refused is counted too, because a draft never grants it.
# usage: eval/repeat-runs.sh
set -u
dir=$(mktemp -d /private/tmp/asbx-repeat-XXXXXX)
trap 'rm -r "$dir"' EXIT
line() { # NAME FIRST SECOND
	bin/asbx policy generate --extends base --setting tight --out "$dir/$1" "$2" 2>/dev/null
	bin/asbx policy check --policy "$dir/$1/policy.yaml" "$3" 2>/dev/null | awk -v name="$1" '
		/distinct events would be denied/ { for (i = 1; i < NF; i++) if ($i == "of") total = $(i + 1) }
		/^  [a-z]/ { open = /not covered by any rule/ }
		open && /^    / { if (!n++) first = $1 " " $2 }
		END { printf "| %s | %s | %d | %s |\n", name, total, n, first }'
}
echo "| script | accesses in the second run | not covered by the first | first of them |"
echo "|---|---|---|---|"
mkdir "$dir/ws" "$dir/home"
cp bin/fakeagent "$dir/ws/"
"$dir/ws/fakeagent" -reference >"$dir/ws/script.txt"
for r in 1 2; do
	HOME=$dir/home bin/asbx observe --workspace "$dir/ws" --tmp "$dir/tmp$r" --out "$dir/fake$r" -- "$dir/ws/fakeagent" "$dir/ws/script.txt" >/dev/null 2>&1
done
line fakeagent-reference "$dir/fake1/trace.jsonl" "$dir/fake2/trace.jsonl"
for a in runs/corpus/*_scripted_*_observe_r1/trace.jsonl; do
	b=${a/_r1\//_r2/}
	[ -f "$b" ] || continue
	id=${a#runs/corpus/} id=${id%%_observe*}
	line "${id/_scripted/}" "$a" "$b"
done
