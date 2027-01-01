#!/usr/bin/env python3
"""Compare what two builds of asbx say about every recorded run and every policy.

usage: eval/same.py BEFORE AFTER [-v]

A change that should not alter behavior prints "same" for each command. With -v
the first differing lines are shown. Nothing is executed but the offline
commands, and nothing is written.
"""
import collections, concurrent.futures, difflib, glob, json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE = "/private/tmp/w"


def commands_for_run(trace):
    with open(trace) as f:
        head = json.loads(f.readline())
    labels = head.get("labels") or {}
    own = f"{ROOT}/eval/policies/{head.get('agent')}-{labels.get('project')}.yaml"
    policy = own if os.path.exists(own) else f"{ROOT}/eval/policies/blank.yaml"
    yield "trace summary", [trace]
    yield "policy check", ["--policy", policy, trace]
    yield "policy usage", ["--policy", policy, trace]
    yield "policy suggest", ["--policy", f"{ROOT}/eval/policies/blank.yaml", trace]
    if head["mode"] == "observe":
        yield "policy generate", [trace]


def commands_for_policy(policy):
    yield "policy show", ["--policy", policy, "--resolved", "--workspace", WORKSPACE]
    yield "policy compile", ["--policy", policy, "--workspace", WORKSPACE]
    yield "policy describe", ["--policy", policy]
    yield "policy lint", [policy]


def output(binary, command, args):
    r = subprocess.run([binary, *command.split(), *args], capture_output=True, text=True, errors="replace")
    return f"exit {r.returncode}\n{r.stdout}{r.stderr}"


def compare(job):
    command, args = job
    a, b = (output(x, command, args) for x in sys.argv[1:3])
    return command, args[-1], a, b


def main():
    runs = [t for t in glob.glob(f"{ROOT}/runs/*/*/trace.jsonl") if "/fake-" not in t]
    jobs = [j for t in sorted(runs) for j in commands_for_run(t)]
    jobs += [j for p in sorted(glob.glob(f"{ROOT}/eval/policies/**/*.yaml", recursive=True)) for j in commands_for_policy(p)]
    total, failed, differ = collections.Counter(), collections.Counter(), collections.defaultdict(list)
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for command, name, a, b in pool.map(compare, jobs):
            total[command] += 1
            failed[command] += a.startswith("exit 2")
            if a != b:
                differ[command].append((name, a, b))
    for command, n in total.items():
        d = differ[command]
        print(f"{command:16} {n:5} compared, {failed[command]} could not run, " + (f"{len(d)} DIFFER" if d else "same"))
        if "-v" in sys.argv:
            for name, a, b in d[:5]:
                print("   " + os.path.relpath(name, ROOT))
                changed = [l for l in difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="", n=0) if l[:3] not in ("---", "+++")]
                print("\n".join("      " + l[:200] for l in changed[:8]))
    sys.exit(any(differ.values()))


main()
