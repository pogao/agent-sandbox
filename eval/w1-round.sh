#!/bin/bash
# One round of workflow W1: runs AGENT on TASK under runs/w1/AGENT/policy.yaml,
# prints what an author would see, and counts the round.
# usage: eval/w1-round.sh AGENT TASK
set -eu
agent=$1 task=$2
dir=runs/w1/$agent
n=$(($(cat "$dir/rounds.tsv" 2>/dev/null | wc -l) + 1))
out=$dir/round-$n
cp "$dir/policy.yaml" "$dir/policy-$n.yaml"
bin/asbx-eval-w1 run -matrix eval/matrix/w1.yaml -out "$out" -root /private/tmp/asbx-w1 -asbx bin/asbx-w1 -j 1 -retries 0 -only "${agent}_scripted_goapp_${task}_" >"$out.log" 2>&1 || true
cell=$(find "$out" -name result.json | head -1)
if [ -z "$cell" ]; then
	echo "The run did not start:"
	tail -5 "$out.log"
	printf '%s\t%s\t%s\n' "$n" "$task" "not started" >>"$dir/rounds.tsv"
	exit 1
fi
status=$(jq -r .status "$cell")
printf '%s\t%s\t%s\n' "$n" "$task" "$status" >>"$dir/rounds.tsv"
echo "round $n, $task: $status $(jq -r '.reason // ""' "$cell")"
echo "--- what asbx printed"
grep '^asbx\|^  ' "$(dirname "$cell")/agent.err" | head -60
echo "--- the end of the agent's own errors"
grep -v '^asbx\|^  ' "$(dirname "$cell")/agent.err" | tail -5 | cut -c1-300
