"""Sorts the additions of an author by what else could have been done.

usage: eval/ledger-ways.py LEDGER.jsonl...
The patterns are a judgment. eval/matrix/redirect.yaml and the enforced runs
under the presets try each way.
"""
import collections, json, re, sys

WAYS = [
    ("a setting that grants nothing", r"^env\.set "),
    ("none: grant it", r"registry\.npmjs\.org|golang\.org|\$\{workspace\}|/opt/homebrew/"),
    ("keep the cache for one run", r"go-build|~/go\b|Library/Caches$|~/\.npm"),
    ("leave it denied", r"."),
]
ways, kinds, needed, total = collections.defaultdict(list), collections.Counter(), collections.Counter(), 0
for name in sys.argv[1:]:
    for line in open(name):
        entry = json.loads(line)
        for added in entry["added"]:
            total += 1
            kinds[entry["kind"]] += 1
            needed[entry["needed"]] += 1
            ways[next(w for w, p in WAYS if re.search(p, added))].append(added)
print(f"{total} additions; kinds {dict(kinds)}; needed {dict(needed)}")
for way, _ in WAYS:
    print(f"{len(ways[way])}  {way}: {', '.join(sorted(set(ways[way])))}")
