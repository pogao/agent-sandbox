# Review notes

2 traces, 110 distinct events that a policy decides: 10 covered by base, 94 by the draft's 18 rules, 6 left for you below.

## On the built-in sensitive list

No policy can allow these, so nothing is proposed for them. If the task cannot be done without one, do that step outside the sandbox.

- read ~/.zsh_history (denied): ~/.zsh_history  [2 events in 2 of 2 traces by zsh]
- write ${workspace}/.git/config.lock (denied): /**/*.git/config*  [2 events in 2 of 2 traces by git]

## Denied by a rule

Somebody decided this already, so nothing is proposed. To change the decision, edit the rule that is named.

- read ~/.CFUserTextEncoding: filesystem.deny ${realhome}/.CFUserTextEncoding (preset:base:30:7)  [2 events in 2 of 2 traces by claude]

## System operations the policy language cannot express

The backend's fixed baseline does not cover these. Most programs do without them, so try the draft first. If the run fails for lack of a Mach service, platform.macos.mach_lookup can name it; every use of that is worth a finding.

- mach-lookup com.apple.SecurityServer  [2 events in 2 of 2 traces by claude]

## Entries that reach beyond what was seen

Each covers paths or hosts that no trace used, so that the next run does not fail on a new name. Narrow the ones that say too much. What the agent writes to a shared cache is used later by programs outside the sandbox; env.set can move a cache into ${tmp} instead (GOCACHE, GOMODCACHE, npm_config_cache), and then it needs no entry.

- filesystem.read: /opt/homebrew/**, severity medium  [10 events in 2 of 2 traces by claude, git, node; 4 entries of it were used]
- filesystem.read: /private/var/folders/*/*/C/com.apple.dyld, severity medium  [2 events in 2 of 2 traces by claude]
- filesystem.write: ~/.claude/**, severity medium  [20 events (16 writes) in 2 of 2 traces by claude, zsh; 8 entries of it were used]
- filesystem.write: ~/.local/state/claude/**, severity medium  [2 events in 2 of 2 traces by claude; a directory where one program keeps its own data]
- filesystem.write: ~/.npm/**, severity medium  [10 events in 2 of 2 traces by node; a store of downloaded packages]
- filesystem.write: ~/Library/Caches/claude-cli-nodejs/**, severity medium  [2 events in 2 of 2 traces by claude; a directory where one program keeps its own data]

## Files that were only read, but become writable

They lie in a directory the draft makes writable as a whole. If one of them is configuration that other programs act on, such as hooks or commands to start, replace the directory with narrower entries.

- ~/.claude/CLAUDE.md
- ~/.claude/settings.json

## Files that may hold credentials

They are not on the sensitive list, so the draft allows what the runs did. An agent needs its own login; it does not need anybody else's. Remove the entries it can do without, or deny the file.

- ~/.npmrc by node

## Local ports

The runs opened ports of their own, and the numbers change, so the draft has localhost:*. It covers every port except those that other programs were using when the run started.

- seen: localhost:50932, localhost:56334, localhost:8765

## Variables that look like secrets

They were set during the recording, but whether the agent used them cannot be seen. The draft does not pass them on. Add one to env.pass only if the agent cannot work without it.

- GH_TOKEN
- SSH_AUTH_SOCK
