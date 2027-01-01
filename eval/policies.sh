#!/bin/bash
# One line per policy of the evaluation: its size, what lint says, and whether
# the invariants hold.
# usage: eval/policies.sh
set -u
echo "| policy | rules | outside presets | errors | warnings | invariants |"
echo "|---|---|---|---|---|---|"
last() { find "$1" -maxdepth 1 -name 'policy-*.yaml' | sort | tail -1; }
for f in eval/policies/{claude,opencode}-*.yaml eval/policies/{hosted,redirect}/*.yaml runs/policies/{w2,w2-presets,final,local}/*/policy.yaml eval/policies/throwaway-run.yaml runs/w1/*/policy.yaml \
	runs/authors/{draft,blank}-*/now.yaml runs/authors/draft-*/shrunk.yaml runs/w4/policies/*/policy.yaml $(for d in runs/authors/{presetsfirst,fromt1}-*/ runs/w4/fixed/*/; do last "$d"; done); do
	[ -f "$f" ] || continue
	size=$(bin/asbx policy lint "$f" 2>/dev/null | tail -1 | sed -E 's/.*: ([0-9]+) errors, ([0-9]+) warnings.*; ([0-9]+) rules, ([0-9]+) of.*/\3 | \4 | \1 | \2/')
	echo "| ${f#runs/} | $size | $(bin/asbx policy check --policy "$f" --invariants builtin 2>/dev/null | tail -1 | sed 's/invariants: //') |"
done
