"""Plays an author who starts with a blank policy, or with the given one, and
takes the presets that "asbx policy suggest" names before any single rule.

usage: eval/presets-first.py AGENT PROJECT OUTDIR [START]
Prints one line per run. Compare with "asbx-eval authors -start
eval/policies/blank.yaml", whose authors get single rules only.
"""
import json, os, re, shutil, subprocess, sys

agent, project, out, *start = sys.argv[1:]
out = os.path.abspath(out)
os.makedirs(out)
tasks = sorted((t for t in os.listdir(f"eval/tasks/{project}") if re.match(r"t\d+-", t)), key=lambda t: int(t[1:t.index("-")]))
extends, runs = ["base"], 0
if start:
    shutil.copy(start[0], f"{out}/start.yaml")
    extends = ["./start.yaml"]


def write():
    path = f"{out}/policy-{runs + 1:02}.yaml"
    env = "env: {pass: [ANTHROPIC_BASE_URL]}\n" if agent == "claude" else ""  # the harness insists
    open(path, "w").write(f"version: 0\nextends: [{', '.join(extends)}]\n{env}")
    return path


for task in tasks:
    for attempt in range(8):
        path = write()
        runs += 1
        matrix, arm = f"{out}/matrix-{runs:02}.yaml", f"n{runs:02}"
        open(matrix, "w").write(
            f"cells:\n  - {{agents: [{agent}], drivers: [scripted], projects: [{project}], tasks: [{task}], mode: enforce, arm: {arm}, policy: {path}}}\n")
        subprocess.run(["bin/asbx-eval", "run", "-matrix", matrix, "-out", f"{out}/cells", "-root", "/private/tmp/asbx-pf-" + agent,
                        "-asbx", "bin/asbx", "-j", "1", "-retries", "0"], capture_output=True)
        cell = f"{out}/cells/{agent}_scripted_{project}_{task}_enforce_{arm}_r1"
        status = json.load(open(f"{cell}/result.json"))["status"]
        added = []
        recorded = f"runs/corpus/{agent}_scripted_{project}_{task}_observe_r1/trace.jsonl"
        for trace in [f"{cell}/trace.jsonl", recorded] if status != "pass" else []:
            advice = subprocess.run(["bin/asbx", "policy", "suggest", "--policy", path, "--overlay", f"{cell}/harness.yaml", "--pick", "general",
                                     trace], capture_output=True, text=True).stdout
            hint = re.search(r"Under extends, add: (.*)", advice)
            if hint:
                added = hint[1].split(", ")
            elif "Nothing to add" not in advice:
                added = [f"./rules-{runs:02}.yaml"]
                open(f"{out}/rules-{runs:02}.yaml", "w").write(advice)
            if added:  # a refusal that leaves no trace shows only in a recording
                extends += added
                break
        print(f"run {runs:2}  {task:18} {status:5} {' + '.join(added)}{', from the recording' if added and trace == recorded else ''}", flush=True)
        if status == "pass" or not added:
            break
print("policy:", ", ".join(extends))
