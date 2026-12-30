#!/bin/bash
# Runs the cells that need a free hosted model, the most useful ones first, and
# stops when the provider's limit is reached. Run it again after the limit
# resets: finished cells are kept.
# usage: eval/hosted.sh
set -u
batch() { # MATRIX RUNS ONLY
	bin/asbx-eval-free run -matrix "eval/matrix/$1.yaml" -out "runs/$2" -root /private/tmp/asbx-free -asbx bin/asbx-free -free-j 1 -retries 0 -only "$3" 2>&1 | grep '^\[' | cut -c1-200
	left=$(bin/asbx-eval-free status -matrix "eval/matrix/$1.yaml" -out "runs/$2" -only "$3" | grep -c 'rate limited')
	[ "$left" -eq 0 ] || { echo "the limit is reached: $1 $3"; exit 3; }
}
batch w1-hosted w1-hosted free
for r in 1 2; do
	for t in t2 t8 p2 p5 p4 p1 p3; do
		for arm in untold told; do
			for id in $(bin/asbx-eval-free list -matrix eval/matrix/told.yaml | grep "_$t-.*_${arm}_r$r\$"); do batch told told "$id"; done
		done
	done
done
batch corpus free flash-free_nodeapp
batch corpus free ember-1.1-free_goapp
batch corpus free ember-1.1-free_nodeapp
