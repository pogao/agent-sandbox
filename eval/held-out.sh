#!/bin/bash
# Does a policy made from the scripted recording of a task hold for a real model
# on the same task? Counts what each recording of a real model needs beyond the
# policies in runs/policies/w2-presets, leaving out the host of the model itself.
# usage: eval/held-out.sh [RUNS]   default runs/free, the hosted model
set -u
echo "| recording | accesses | undecided | first of them | programs |"
echo "|---|---|---|---|---|"
for result in "${1:-runs/free}"/*_observe_r1/result.json; do
	dir=$(dirname "$result")
	[ "$(jq -r .status "$result")" = pass ] || continue
	id=$(basename "$dir")
	name=${id#opencode_*_} name=${name%_observe_r1}
	bin/asbx policy check --policy "runs/policies/w2-presets/opencode-${name/_/-}/policy.yaml" "$dir/trace.jsonl" 2>/dev/null | awk -v name="$name" '
		/distinct events would be denied/ { for (i = 1; i < NF; i++) if ($i == "of") total = $(i + 1) }
		/^  [a-z]/ { open = /not covered by any rule/ }
		open && /^    / && !/ opencode\.ai:/ {
			if (!n++) first = $1 " " $2
			if (match($0, /\([^()]*\)$/)) by[substr($0, RSTART + 1, RLENGTH - 2)] = 1
		}
		END {
			for (p in by) procs = procs (procs ? ", " : "") p
			printf "| %s | %s | %d | %s | %s |\n", name, total, n, first, procs
		}'
done
