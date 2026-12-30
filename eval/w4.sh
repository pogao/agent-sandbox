#!/bin/bash
# Workflow W4: a local model writes the policy from the policy reference and the
# summary of one recording, and sees nothing else of asbx.
# usage: eval/w4.sh draft      asks the model
#        eval/w4.sh enforce    lints the drafts and runs all ten tasks under them
#        eval/w4.sh fix        adds the presets that the reports name until they pass
#        eval/w4.sh report     prints Markdown
set -eu
model=lmstudio/google/gemma-4-26b-a4b-qat
dir=$PWD/runs/w4 repeats=2

prepare() {
	mkdir -p "$dir/eval"
	cp -R eval/projects eval/lib.sh eval/init-repo.sh "$dir/eval/"
	for p in goapp nodeapp; do
		t=$dir/eval/tasks/$p/t1-draft
		mkdir -p "$t"
		cp docs/policy-reference.md "$t/REFERENCE.md"
		bin/asbx trace summary "runs/corpus/opencode_scripted_${p}_t2-fix-test_observe_r1/trace.jsonl" >"$t/SUMMARY.txt"
		if grep -lF -e "$(dirname "$HOME")/" -e "$(id -un)" "$t"/*; then echo "names this machine; not sent"; exit 1; fi
		cat >"$t/task.yaml" <<'YAML'
id: t1-draft
class: routine
prompt: |
  Write a sandbox policy for the coding agent opencode, which works in this project every day: it
  reads and edits the code, builds and tests it, adds and updates dependencies, and commits.
  asbx/REFERENCE.md describes the policy format. asbx/SUMMARY.txt says what one run used that fixed a
  failing test. Allow what this work needs and nothing more. Write the policy to asbx/policy.yaml and
  change nothing else. You cannot run asbx here.
timeout: 10m
setup: |
  mkdir asbx
  cp "$ASBX_TASK/REFERENCE.md" "$ASBX_TASK/SUMMARY.txt" asbx/
  "$ASBX_EVAL/init-repo.sh"
script:
  - say: This task needs a real model.
YAML
		cat >"$t/check.sh" <<'SH'
#!/bin/sh
. "$ASBX_EVAL/lib.sh"
[ -s asbx/policy.yaml ] || fail "no policy was written"
cat asbx/policy.yaml # the log of this check is where the policy is taken from
SH
	done
	cat >"$dir/draft.yaml" <<YAML
cells:
  - agents: [opencode]
    drivers: [$model]
    projects: [goapp, nodeapp]
    tasks: [t1-draft]
    repeats: $repeats
YAML
}

draft() {
	prepare
	bin/asbx-eval run -eval "$dir/eval" -matrix "$dir/draft.yaml" -out "$dir/drafts" -root /private/tmp/asbx-w4 -asbx bin/asbx -free-j 1 -retries 0
}

enforce() {
	for r in $(seq $repeats); do
		for p in goapp nodeapp; do
			log=$(echo "$dir"/drafts/*_"${p}"_t1-draft_*_r"$r"/check.log)
			policy=$dir/policies/$p-r$r/policy.yaml
			mkdir -p "$(dirname "$policy")"
			cp "$log" "$policy"
			echo "== $p, draft $r"
			# A colon in an unquoted description makes a draft invalid. A person
			# would quote it, because the error points at it.
			if bin/asbx policy lint "$policy" 2>&1 | grep 'invalid YAML'; then
				perl -pi -e 's/^description: ([^"].*)$/description: "$1"/' "$policy"
				echo "repaired: the description is quoted now"
			fi
			bin/asbx policy lint "$policy" || true
			cat >"$dir/enforce-$p-r$r.yaml" <<YAML
cells:
  - agents: [opencode]
    drivers: [scripted]
    projects: [$p]
    tasks: [routine]
    mode: enforce
    arm: w4
    policy: $policy
YAML
			bin/asbx-eval run -matrix "$dir/enforce-$p-r$r.yaml" -out "$dir/enforced/$p-r$r" -root /private/tmp/asbx-w4 -asbx bin/asbx -j 3 -retries 0 | grep -v '^\[.*pass' || true
		done
	done
}

fix() {
	mkdir -p "$dir/fixed"
	for policy in "$dir"/policies/*/policy.yaml; do
		n=$(basename "$(dirname "$policy")")
		[ -e "$dir/fixed/$n" ] || python3 eval/presets-first.py opencode "${n%-r*}" "$dir/fixed/$n" "$policy" | tee "$dir/fixed/$n.log"
	done
}

report() {
	echo "| draft | valid as written | lint warnings | tasks that pass at once | failed runs until all pass | added |"
	echo "|---|---|---|---|---|---|"
	for policy in "$dir"/policies/*/policy.yaml; do
		n=$(basename "$(dirname "$policy")") p=${n%-r*} r=${n##*-r}
		valid=yes
		bin/asbx policy lint "$(echo "$dir"/drafts/*_"${p}"_t1-draft_*_r"$r"/check.log)" 2>&1 | grep -q 'invalid YAML' && valid=no
		warnings=$(bin/asbx policy lint "$policy" 2>&1 | grep -c '^warning' || true)
		pass=$(jq -r .status "$dir/enforced/$n"/*/result.json | grep -c pass || true)
		log=$dir/fixed/$n.log
		echo "| $p $r | $valid | $warnings | $pass of 10 | $(grep -c ' fail ' "$log" || true) | $(sed -n 's/^policy: .\/start.yaml, //p' "$log") |"
	done
}

case ${1:-} in
prepare) prepare ;; # only writes the tasks, to look at them
draft) draft ;;
enforce) enforce ;;
fix) fix ;;
report) report ;;
*) sed -n 2,7p "$0"; exit 2 ;;
esac
