#!/bin/bash
# Runs the cells that need a free hosted model, the most useful ones first. All
# free models share one limit. When it is reached, the script waits as long as
# the provider says and goes on. Finished cells are kept, so it can be stopped
# and started again.
# usage: eval/hosted.sh [WINDOWS]   gives up after that many waits (default 4)
set -u
windows=${1:-4}
ev=bin/asbx-eval-free
cell() { # MATRIX RUNS ID
	while :; do
		$ev run -matrix "eval/matrix/$1.yaml" -out "runs/$2" -root /private/tmp/asbx-free -asbx bin/asbx-free -free-j 1 -retries 0 -only "$3" 2>&1 | grep '^\[' | cut -c1-160
		[ "$(jq -r .status "runs/$2/$3/result.json" 2>/dev/null)" = not-run ] || return 0
		ms=$(grep -rhoE 'retryAfterMs[^0-9]*[0-9]+' "runs/$2/$3" | grep -oE '[0-9]+$' | tail -1)
		[ -n "$ms" ] || { echo "not run for another reason: $3"; return 0; }
		[ "$windows" -gt 0 ] || { echo "gave up at $3"; exit 3; }
		windows=$((windows - 1))
		echo "$(date +%H:%M) the limit is reached; waiting $((ms / 60000)) minutes"
		sleep $((ms / 1000 + 60))
	done
}
cells() { $ev list -matrix "eval/matrix/$1.yaml" | grep -E "$2"; }
for id in $(cells w1-hosted free_); do cell w1-hosted w1-hosted "$id"; done
for r in 1 2; do
	for t in t2 t8 p2 p5 p4 p1 p3; do
		for arm in untold told; do
			for id in $(cells told "_$t-.*_${arm}_r$r\$"); do cell told told "$id"; done
		done
	done
done
for id in $(cells corpus 'flash-free_nodeapp') $(cells corpus 'ember-1.1-free'); do cell corpus free "$id"; done
