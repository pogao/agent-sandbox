# Review notes

2 traces, 136 distinct events that a policy decides: 14 covered by base, 118 by the draft's 22 rules, 4 left for you below.

## On the built-in sensitive list

No policy can allow these, so nothing is proposed for them. If the task cannot be done without one, do that step outside the sandbox.

- write ${workspace}/.git/config.lock (denied): /**/*.git/config*  [2 events in 2 of 2 traces by git]

## Denied by a rule

Somebody decided this already, so nothing is proposed. To change the decision, edit the rule that is named.

- read ~/.CFUserTextEncoding: filesystem.deny ${realhome}/.CFUserTextEncoding (preset:base:30:7)  [2 events in 2 of 2 traces by opencode]

## System operations the policy language cannot express

The backend's fixed baseline does not cover these. Most programs do without them, so try the draft first. If the run fails for lack of a Mach service, platform.macos.mach_lookup can name it; every use of that is worth a finding.

- mach-lookup com.apple.SystemConfiguration.configd, com.apple.trustd.agent  [4 events in 2 of 2 traces by opencode]

## Entries that reach beyond what was seen

Each covers paths or hosts that no trace used, so that the next run does not fail on a new name. Narrow the ones that say too much. What the agent writes to a shared cache is used later by programs outside the sandbox; env.set can move a cache into ${tmp} instead (GOCACHE, GOMODCACHE, npm_config_cache), and then it needs no entry.

- filesystem.read: ~/go/pkg/**, severity medium  [6 events in 2 of 2 traces by compile, go; a store of downloaded packages]
- filesystem.read: /opt/homebrew/Cellar/go/1.27.5/libexec/**, severity medium  [10 events in 2 of 2 traces by compile, go; 4 entries of it were used]
- filesystem.write: ~/.cache/opencode/**, severity medium  [6 events in 2 of 2 traces by opencode; a directory where one program keeps its own data]
- filesystem.write: ~/.config/opencode/**, severity medium  [14 events (8 writes) in 2 of 2 traces by opencode; 3 entries of it were used]
- filesystem.write: ~/.local/share/opencode/**, severity medium  [20 events (18 writes) in 2 of 2 traces by git, opencode; a directory where one program keeps its own data]
- filesystem.write: ~/.local/state/opencode/**, severity medium  [4 events in 2 of 2 traces by opencode; a directory where one program keeps its own data]
- filesystem.write: ~/Library/Caches/go-build/**, severity medium  [10 events (8 writes) in 2 of 2 traces by compile, go; a directory where one program keeps its own data]

## Files that were only read, but become writable

They lie in a directory the draft makes writable as a whole. If one of them is configuration that other programs act on, such as hooks or commands to start, replace the directory with narrower entries.

- ~/.config/opencode/AGENTS.md
- ~/.config/opencode/opencode.json

## Files that may hold credentials

They are not on the sensitive list, so the draft allows what the runs did. An agent needs its own login; it does not need anybody else's. Remove the entries it can do without, or deny the file.

- ~/.local/share/opencode/auth.json by opencode

## Local ports

The runs opened ports of their own, and the numbers change, so the draft has localhost:*. It covers every port except those that other programs were using when the run started.

- seen: localhost:0, localhost:49680, localhost:59053

## Variables that look like secrets

They were set during the recording, but whether the agent used them cannot be seen. The draft does not pass them on. Add one to env.pass only if the agent cannot work without it.

- GH_TOKEN
- SSH_AUTH_SOCK
