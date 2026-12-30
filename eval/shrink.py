"""Drops from a policy the rules that "asbx policy usage" says can go.

usage: eval/shrink.py AGENT PROJECT FINAL.yaml SHRUNK.yaml, after
"asbx-eval authors". Judged by the observed recordings in runs/corpus.
"""
import re,subprocess,sys,glob
agent,project,src,dst=sys.argv[1:5]
tr=sorted(glob.glob(f'runs/corpus/{agent}_scripted_{project}_t*_observe_r1/trace.jsonl'))
out=subprocess.run(['bin/asbx','policy','usage','--policy',src]+tr,capture_output=True,text=True).stdout
drop=set(); on=False
for l in out.splitlines():
    if not l.startswith('  '): on=l.startswith(('Not used','Can go')); continue
    m=re.search(r'final\.yaml:(\d+):\d+',l)
    if on and m: drop.add(int(m[1]))
lines=open(src).read().split('\n')
kept=[l for i,l in enumerate(lines,1) if i not in drop]
# a list that lost every entry goes too
res=[]
for i,l in enumerate(kept):
    if re.match(r'  \w+:$',l) and not (i+1<len(kept) and kept[i+1].startswith('    ')): continue
    res.append(l)
res=[l for i,l in enumerate(res) if not (re.match(r'\w+:$',l) and not (i+1<len(res) and res[i+1].startswith('  ')))]
open(dst,'w').write('\n'.join(res))
print(agent,project,'dropped',len(drop))
