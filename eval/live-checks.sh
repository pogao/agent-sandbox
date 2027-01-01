#!/bin/bash
# The live checks and performance probes of PLAN.md §9.5 that need the real
# binary. Run it on a quiet machine: eval/live-checks.sh [BIN]
set -u
bin=$(cd "${1:-bin}" && pwd)
asbx=$bin/asbx
dir=$(mktemp -d /private/tmp/asbx-live-XXXXXX)
trap 'rm -r "$dir"' EXIT
mkdir "$dir/ws" "$dir/home" "$dir/tmp"
export HOME=$dir/home TMPDIR=$dir/tmp
bad=0
check() { # NAME WANT GOT: want is a regular expression
	if [[ $3 =~ $2 ]]; then echo "ok    $1"; else echo "FAIL  $1: want $2, got: $3"; bad=1; fi
}
cat >"$dir/p.yaml" <<'Y'
version: 0
extends: [base]
filesystem:
  write: ["${workspace}/**"]
Y
cat >"$dir/broad.yaml" <<'Y'
version: 0
extends: [base]
filesystem:
  write: ["~/**"]
network:
  allow: ["*"]
Y
printf 'version: 0\nextends: [base]\nfilesystem:\n  raed: [/x]\n' >"$dir/bad.yaml"
{
	echo '{"schema":1,"mode":"observe","home":"/h","real_home":"/h","workspace":"/w","tmp":"/private/tmp/r","start":"2026-01-01T00:00:00Z","end":"2026-01-01T00:00:01Z","exit_code":0}'
	echo '{"raw_op":"file-read-data","arg":"/w/a","verdict":"allow","count":1}'
	echo '{"raw_op":"file-read-data","arg":"/srv/b","verdict":"allow","count":1}'
} >"$dir/t.jsonl"

out=$("$asbx" policy check --policy "$dir/p.yaml" "$dir/t.jsonl" 2>&1); code=$?
check "policy check exits 1 and names what would be denied" '^1 .*1 of 2 distinct .*fs.read +/srv/b' "$code $(tr '\n' ' ' <<<"$out")"
out=$("$asbx" policy lint "$dir/bad.yaml" 2>&1)
check "an invalid policy is refused with line and column" 'bad.yaml:4:3' "$out"
out=$("$asbx" policy explain --policy "$dir/p.yaml" --workspace /w fs.write /w/x 2>&1)
check "explain names the deciding rule" 'filesystem.write .*p.yaml:4:11' "$(tr '\n' ' ' <<<"$out")"
out=$("$asbx" policy show --policy "$dir/p.yaml" --resolved --workspace /w 2>&1)
check "show prints the merged policy with origins" 'preset:base' "$out"
out=$("$asbx" policy usage --policy "$dir/p.yaml" "$dir/t.jsonl" 2>&1)
check "usage says which rules the traces need" 'filesystem.write' "$out"
out=$("$asbx" policy lint "$dir/broad.yaml" 2>&1); code=$?
check "lint refuses a broad policy and names each problem" '^1 .*broad-path.*any-host' "$code $(tr '\n' ' ' <<<"$out")"
out=$("$asbx" policy describe --policy "$dir/p.yaml" 2>&1)
check "describe tells an agent its rules" 'inside a sandbox' "$out"

median() { sort -n | awk '{v[NR]=$1} END {printf "%.3f", v[int((NR+1)/2)]}'; }
now() { /usr/bin/perl -MTime::HiRes=time -e 'printf "%.6f\n", time'; }
timed() { for _ in 1 2 3 4 5 6 7; do s=$(now); "$@" >/dev/null 2>&1; e=$(now); echo "$e $s" | awk '{print $1-$2}'; done | median; }
under() { awk -v a="$1" -v b="$2" 'BEGIN {print (a<b) ? "yes" : "no"}'; }

# Startup: how much later the command begins.
plain=$(timed /usr/bin/true)
start=$(timed "$asbx" run --policy "$dir/p.yaml" --workspace "$dir/ws" --out "$dir/o" -- /usr/bin/true)
first=$(for _ in 1 2 3 4 5 6 7; do s=$(now); e=$("$asbx" run --policy "$dir/p.yaml" --workspace "$dir/ws" --out "$dir/o" -- /usr/bin/perl -MTime::HiRes=time -e 'printf "%.6f\n", time' 2>/dev/null); echo "$e $s" | awk '{print $1-$2}'; done | median)
echo "time  asbx run: the command starts after ${first}s (budget 3 s); a whole run of true takes ${start}s against ${plain}s"
check "the command starts within 3 s" yes "$(under "$first" 3)"

# The same shell work with and without recording.
work='for i in 1 2 3 4 5 6 7 8; do cp /usr/share/dict/words "$0/w$i"; wc -l "$0/w$i"; grep -c aa "$0/w$i"; ls -R /usr/share/zoneinfo; find /usr/share/man -name "*.1" | head -500; rm "$0/w$i"; done'
a=$(timed /bin/sh -c "$work" "$dir/ws")
b=$(timed "$asbx" observe --workspace "$dir/ws" --out "$dir/o" -- /bin/sh -c "$work" "$dir/ws")
ratio=$(echo "$b $a" | awk '{printf "%.2f", $1/$2}')
echo "time  asbx observe: ${b}s against ${a}s without, ${ratio} times (budget 3)"
check "recording takes less than 3 times as long" yes "$(under "$ratio" 3)"

big=$(find runs -name trace.jsonl -size +1M -exec stat -f '%z %N' {} + 2>/dev/null | sort -rn | head -1 | cut -d' ' -f2-)
if [ -n "$big" ]; then
	t=$(timed "$asbx" policy generate --extends base --out "$dir/gen" "$big")
	echo "time  asbx policy generate on the largest trace ($(wc -l <"$big" | tr -d ' ') records): ${t}s (budget 5 s)"
	check "generate takes less than 5 s" yes "$(under "$t" 5)"
fi
exit $bad
