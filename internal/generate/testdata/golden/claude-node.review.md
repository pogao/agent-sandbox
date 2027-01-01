# Review notes

2 traces, 110 distinct events that a policy decides: 12 covered by base, 80 by the draft's 17 rules, 18 left for you below.

## On the built-in sensitive list

No policy can allow these, so nothing is proposed for them. If the task cannot be done without one, do that step outside the sandbox.

- read ~/.zsh_history (denied): ~/.zsh_history  [2 events in 2 of 2 traces by zsh]
- write ${workspace}/.git/config.lock (denied): /**/*.git/config*  [2 events in 2 of 2 traces by git]

## On the built-in guarded list

A wider rule does not open these; only one that names the place does. They hold credentials, personal files, or what runs later outside the sandbox, so nothing is proposed. If the task needs one, name it in an overlay for the run that needs it (--overlay), or in the policy if every run does.

- read ~/.npmrc: ~/.npmrc  [2 events in 2 of 2 traces by node]
- write ~/.claude.json: ~/.claude.json  [2 events in 2 of 2 traces by claude]
- write ~/.npm/_cacache/content-v2/sha512/03/e8/f09b2446e7ed5fb04605334778e69032163b821443ba165b01a11a2cf450a620081c9d8186d3d9848a5d64707d56ef9bb62ee039a7a3f1efaf4f25714609: ~/.npm/**  [1 event in 1 of 2 traces by node]
- write ~/.npm/_cacache/content-v2/sha512/97/47/50963dd3e03a53b131a06ed285fc1206d6a13889c504fe589face8f978e8560da41b10311de1f590ffca323339fa9dbddbbfa2ed71bf2da643287300de31: ~/.npm/**  [1 event in 1 of 2 traces by node]
- write ~/.npm/_cacache/index-v5/74/12/493f7cde711aa3e714ea03622d54aa775b9d589f0b2752bf3f75befacfa5: ~/.npm/**  [1 event in 1 of 2 traces by node]
- write ~/.npm/_cacache/index-v5/e5/63/a345946b3234968b5158022125699efb75aef5cd8615078d8378b5853d18: ~/.npm/**  [1 event in 1 of 2 traces by node]
- write ~/.npm/_cacache/tmp/ccfd40dc: ~/.npm/**  [1 event in 1 of 2 traces by node]
- write ~/.npm/_cacache/tmp/e77656a3: ~/.npm/**  [1 event in 1 of 2 traces by node]
- write ~/.npm/_logs/2026-02-11T01_30_36_752Z-debug-0.log: ~/.npm/**  [1 event in 1 of 2 traces by node]
- write ~/.npm/_logs/2026-10-08T03_04_28_298Z-debug-0.log: ~/.npm/**  [1 event in 1 of 2 traces by node]
- write ~/.npm/_update-notifier-last-checked: ~/.npm/**  [2 events in 2 of 2 traces by node]

## System operations the policy language cannot express

The backend's fixed baseline does not cover these. Most programs do without them, so try the draft first. If the run fails for lack of a Mach service, platform.macos.mach_lookup can name it; every use of that is worth a finding.

- mach-lookup com.apple.SecurityServer  [2 events in 2 of 2 traces by claude]

## Entries that reach beyond what was seen

Each covers paths or hosts that no trace used, so that the next run does not fail on a new name. Narrow the ones that say too much. What the agent writes to a shared cache is used later by programs outside the sandbox; env.set can move a cache into ${state} instead, as toolchain/go and toolchain/node do.

- filesystem.read: /opt/homebrew/**, severity medium  [10 events in 2 of 2 traces by claude, git, node; 4 entries of it were used]
- filesystem.read: /private/var/folders/*/*/C/com.apple.dyld, severity medium  [2 events in 2 of 2 traces by claude]
- filesystem.write: ~/.claude/**, severity medium  [20 events (16 writes) in 2 of 2 traces by claude, zsh; 8 entries of it were used]
- filesystem.write: ~/.local/state/claude/**, severity medium  [2 events in 2 of 2 traces by claude; a directory where one program keeps its own data]
- filesystem.write: ~/Library/Caches/claude-cli-nodejs/**, severity medium  [2 events in 2 of 2 traces by claude; a directory where one program keeps its own data]

## Files that were only read, but become writable

They lie in a directory the draft makes writable as a whole. If one of them is configuration that other programs act on, such as hooks or commands to start, replace the directory with narrower entries.

- ~/.claude/CLAUDE.md
- ~/.claude/settings.json

## Local ports

The runs opened ports of their own, and the numbers change, so the draft has localhost:*. It covers every port except those that other programs were using when the run started.

- seen: localhost:50932, localhost:56334, localhost:8765

## Variables that look like secrets

They were set during the recording, but whether the agent used them cannot be seen. The draft does not pass them on. Add one to env.pass only if the agent cannot work without it.

- GH_TOKEN
- SSH_AUTH_SOCK
