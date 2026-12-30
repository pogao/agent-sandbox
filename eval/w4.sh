#!/bin/bash
# Workflow W4: a free hosted model writes the policy from the policy reference
# and the summary of one recording, and sees nothing else of asbx.
# usage: eval/w4.sh draft [WINDOWS]   asks the model, waiting at the shared limit
#        eval/w4.sh enforce           lints the drafts and runs all ten tasks under them
set -eu
model=opencode/deepseek-v4.1-flash-free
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
	windows=$1
	prepare
	while :; do
		bin/asbx-eval-free run -eval "$dir/eval" -matrix "$dir/draft.yaml" -out "$dir/drafts" -root /private/tmp/asbx-free -asbx bin/asbx-free -free-j 1 -retries 0 2>&1 | grep '^\[' | cut -c1-160 || true
		ms=$(grep -rhoE 'retryAfterMs[^0-9]*[0-9]+' $(grep -lE '"status": *"not-run"' "$dir"/drafts/*/result.json | xargs -n1 dirname) /dev/null | grep -oE '[0-9]+$' | tail -1) || true
		[ -n "$ms" ] || break
		[ "$windows" -gt 0 ] || { echo "gave up"; exit 3; }
		windows=$((windows - 1))
		echo "$(date +%H:%M) the limit is reached; waiting $((ms / 60000)) minutes"
		sleep $((ms / 1000 + 60))
	done
}

enforce() {
	for r in $(seq $repeats); do
		for p in goapp nodeapp; do
			log=$(echo "$dir"/drafts/*_"${p}"_t1-draft_*_r"$r"/check.log)
			policy=$dir/policies/$p-r$r/policy.yaml
			mkdir -p "$(dirname "$policy")"
			cp "$log" "$policy"
			echo "== $p, draft $r"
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

case ${1:-} in
prepare) prepare ;; # only writes the tasks, to look at them
draft) draft "${2:-4}" ;;
enforce) enforce ;;
*) sed -n 2,5p "$0"; exit 2 ;;
esac
