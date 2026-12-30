#!/usr/bin/env python3
"""Counts the enforced runs that passed although something undecided was refused.

A check judges the result, and a scripted agent goes on after an error. So a run
can pass while one of its steps failed, which a real agent would have noticed.
usage: eval/blocked.py [BATCH ...]   prints Markdown for runs/BATCH
"""
import collections, json, pathlib, re, sys

NAMES = [(r"tmp\.\w+", "tmp.*"), (r"\d{4,6}\.sock", "*.sock"), (r":\d{4,5}\b", ":PORT"), (r"go-build\d+", "go-build*")]
batches = sys.argv[1:] or ["final", "one-draft", "w2-presets", "w2", "presets", "presets-final", "shrunk", "throwaway", "redirect", "heldout", "heldout-advice", "local", "local-draft", "local-once"]


def undecided(text):
    """The accesses that no rule covers, from the report of asbx run."""
    out, on = [], False
    for line in text.splitlines():
        if "not covered by any rule" in line:
            on = True
        elif on and line.startswith("  "):
            line = " ".join(line.split())
            for pattern, name in NAMES:
                line = re.sub(pattern, name, line)
            out.append(line.split("  a direct")[0][:110])
        else:
            on = False
    return out


print("| batch | arm | runs | pass | of these with an undecided refusal |\n|---|---|---|---|---|")
seen = collections.defaultdict(collections.Counter)
for batch in batches:
    rows = collections.defaultdict(lambda: [0, 0, 0])
    for file in sorted(pathlib.Path("runs", batch).glob("*_enforce_*/result.json")):
        name = file.parent.name
        arm = re.sub(r"_r\d+$", "", name.split("_enforce_")[-1])
        row = rows[arm]
        row[0] += 1
        if json.loads(file.read_text())["status"] != "pass":
            continue
        row[1] += 1
        refused = undecided((file.parent / "agent.err").read_text(errors="replace"))
        row[2] += bool(refused)
        for what in sorted(set(refused)):
            seen[batch][what, name.split("_")[0], name.split("_")[2]] += 1
    for arm, row in sorted(rows.items()):
        print(f"| {batch} | {arm} | {row[0]} | {row[1]} | {row[2]} |")
print("\nWhat was refused in runs that passed:\n\n| batch | runs | agent, project | access |\n|---|---|---|---|")
for batch, counts in seen.items():
    for (what, agent, project), n in counts.most_common(12):
        print(f"| {batch} | {n} | {agent}, {project} | {what} |")
