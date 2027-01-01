"""Sorts the additions of an author by the need behind them, and by what else
could have been done about it.

usage: asbx-eval ledger LEDGER.jsonl... | eval/ledger-ways.py
Which need an addition serves and which way is best are a judgment.
eval/matrix/redirect.yaml and the enforced runs under the presets try each way.
"""
import collections, json, re, sys

GRANT, SETTING, REDIRECT, DENY = "grant it", "a setting that grants nothing", "keep the cache for one run", "leave it denied"
NEEDS = [
    ("Go's certificate check", SETTING, r"^env\.set SSL_CERT_FILE"),
    ("Go's module servers", GRANT, r"golang\.org"),
    ("npm's registry", GRANT, r"registry\.npmjs\.org"),
    ("the workspace", GRANT, r"\$\{workspace\}"),
    ("installed software", GRANT, r"/opt/homebrew/"),
    ("Go's build cache", REDIRECT, r"go-build|Library/Caches$"),
    ("Go's module store", REDIRECT, r"~/go\b"),
    ("npm's cache", REDIRECT, r"~/\.npm"),
    ("Go's telemetry", DENY, r"Application Support"),
    ("the agent's sockets in /tmp", DENY, r"cc-socks|opencode-pty"),
    ("a log directory", DENY, r"claude-cli-nodejs"),
    ("creating ~/Library", DENY, r"~/Library$"),
    ("a local port", DENY, r"localhost"),
]
steps, where = collections.defaultdict(int), collections.defaultdict(set)
kinds, needed, total = collections.Counter(), collections.Counter(), 0
for line in sys.stdin:
    entry = json.loads(line)
    for added in entry["added"]:
        total += 1
        kinds[entry["kind"]] += 1
        needed[entry["needed"]] += 1
        need = next(n for n, _, p in NEEDS if re.search(p, added))
        steps[need] += 1
        where[need].add(entry["where"])
print(f"{total} additions; kinds {dict(kinds)}; needed {dict(needed)}\n")
print("| need | another way | additions | policies |\n|---|---|---|---|")
by = collections.defaultdict(lambda: [0, 0])
for need, way, _ in NEEDS:
    if steps[need]:
        print(f"| {need} | {way} | {steps[need]} | {len(where[need])} |")
        by[way][0] += steps[need]
        by[way][1] += len(where[need])
print()
for way, (n, needs) in by.items():
    print(f"{way}: {n} additions, {needs} needs")
