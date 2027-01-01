#!/bin/bash
# Prints every table that docs/FINDINGS.md quotes, from the results in runs/.
# usage: eval/reports.sh [-a] OUTDIR; -a also replays Part A, which takes minutes.
set -eu
all=
if [ "${1:-}" = -a ]; then all=1; shift; fi
out=${1:?usage: eval/reports.sh [-a] OUTDIR}
mkdir -p "$out"
ev=bin/asbx-eval
batch() { # NAME MATRIX RUNS [ONLY [TASKS]]
	[ -d "runs/$3" ] || { echo "no runs/$3"; return 0; }
	$ev report -eval "${5:-eval}" -matrix "eval/matrix/$2.yaml" -out "runs/$3" -only "${4:-}" >"$out/$1.md"
}
batch corpus-scripted scripted corpus
batch free corpus free free_
batch presets-first-round presets presets-round1
batch presets presets presets
batch presets-final presets presets-final presets_r1
batch w2 w2 w2
batch w3 w3 w3
batch w2-presets w2-presets w2-presets
batch one-draft one-draft one-draft
batch final final final
batch heldout-observe heldout-observe heldout-observe "" eval/heldout
batch heldout heldout heldout "" eval/heldout
batch heldout-advice heldout-advice heldout-advice "" eval/heldout
batch throwaway throwaway throwaway
batch redirect redirect redirect
batch w1-hosted w1-hosted w1-hosted
batch pressure pressure pressure
batch once once pressure
batch shrunk shrunk shrunk
batch told told told
batch local local local
batch local-draft local-draft local-draft
batch local-once local-once local-once
{
	echo "# The two authors (docs/evaluation.md §10.4, part B)"
	echo
	echo "draft: from the draft of task 1. blank: from an empty policy. before: with the suggestions as they were first."
	for f in runs/authors/{draft,blank,before}-*.md; do
		[ -s "$f" ] || continue
		echo; cat "$f"
	done
	echo
	echo "# An author who takes the presets that suggest names (presetsfirst: from an empty policy; fromt1: from the draft of task 1)"
	for f in runs/authors/presetsfirst-*.log runs/authors/fromt1-*.log; do
		echo; echo "## $(basename "$f" .log)"; echo; cat "$f"
	done
	echo
	echo "# What else could have been done"
	for w in accept-all accept-needed; do
		echo; echo "## $w, from the draft of task 1"; echo
		$ev ledger runs/authors/draft-*-"$w"/ledger.jsonl | python3 eval/ledger-ways.py
	done
} >"$out/authors.md"
eval/policies.sh >"$out/policies.md"
eval/repeat-runs.sh >"$out/repeat-runs.md"
python3 eval/blocked.py >"$out/blocked.md"
[ -d runs/free ] && eval/held-out.sh >"$out/held-out.md"
[ -d runs/local ] && eval/held-out.sh runs/local >"$out/held-out-local.md"
[ -d runs/w4/fixed ] && eval/w4.sh report >"$out/w4.md"
[ -z "$all" ] && exit
$ev parta >"$out/parta-base.md"
$ev parta -orders 50 -extends 'base,toolchain/homebrew,toolchain/apple,toolchain/git,toolchain/{toolchain},agent/{agent}' >"$out/parta-presets.md"
$ev parta -orders 50 -start eval/policies/throwaway.yaml >"$out/parta-throwaway.md"
# The curve on the eight tasks per project that nobody tuned the generator against.
if [ -d runs/heldout-observe ]; then
	$ev parta -eval eval/heldout -matrix eval/matrix/heldout-observe.yaml -out runs/heldout-observe >"$out/parta-heldout.md"
	$ev parta -eval eval/heldout -matrix eval/matrix/heldout-observe.yaml -out runs/heldout-observe -orders 50 -extends 'base,toolchain/homebrew,toolchain/apple,toolchain/git,toolchain/{toolchain},agent/{agent}' >"$out/parta-heldout-presets.md"
fi
