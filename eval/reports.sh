#!/bin/bash
# Prints every table that docs/FINDINGS.md quotes, from the results in runs/.
# usage: eval/reports.sh [-a] OUTDIR; -a also replays Part A, which takes minutes.
set -eu
all=
if [ "${1:-}" = -a ]; then all=1; shift; fi
out=${1:?usage: eval/reports.sh [-a] OUTDIR}
mkdir -p "$out"
ev=bin/asbx-eval
batch() { # NAME MATRIX RUNS [ONLY]
	[ -d "runs/$3" ] || { echo "no runs/$3"; return 0; }
	$ev report -matrix "eval/matrix/$2.yaml" -out "runs/$3" -only "${4:-}" >"$out/$1.md"
}
batch corpus-scripted scripted corpus
batch free corpus free free_
batch presets-first-round presets presets-round1
batch presets presets presets
batch presets-final presets presets-final presets_r1
batch w2 w2 w2
batch w3 w3 w3
batch pressure pressure pressure
batch once once pressure
batch shrunk shrunk shrunk
batch told told told
{
	echo "# The two authors (docs/evaluation.md §10.4, part B)"
	for f in runs/authors/draft-*.md runs/authors/blank-*.md; do
		[ -s "$f" ] || continue
		echo; cat "$f"; echo
		jq -rs '"Ledger: \(length) changes; kinds " + (group_by(.kind) | map("\(.[0].kind) \(length)") | join(", ")) + "; needed " + (group_by(.needed) | map("\(.[0].needed) \(length)") | join(", "))' "${f%.md}/ledger.jsonl"
	done
} >"$out/authors.md"
[ -z "$all" ] && exit
$ev parta >"$out/parta-base.md"
$ev parta -orders 50 -extends 'base,toolchain/homebrew,toolchain/apple,toolchain/git,toolchain/{toolchain},agent/{agent}' >"$out/parta-presets.md"
$ev parta -orders 50 -start eval/policies/throwaway.yaml >"$out/parta-throwaway.md"
