# Review notes

2 traces, 136 distinct events that a policy decides: 16 covered by base, 100 by the draft's 22 rules, 20 left for you below.

## On the built-in sensitive list

No policy can allow these, so nothing is proposed for them. If the task cannot be done without one, do that step outside the sandbox.

- write ${workspace}/.git/config.lock (denied): /**/*.git/config*  [2 events in 2 of 2 traces by git]

## On the built-in guarded list

A wider rule does not open these; only one that names the place does. They hold credentials, personal files, or what runs later outside the sandbox, so nothing is proposed. If the task needs one, name it in an overlay for the run that needs it (--overlay), or in the policy if every run does.

- read ~/.local/share/opencode/auth.json: ~/.local/share/opencode/auth.json  [2 events in 2 of 2 traces by opencode]
- write ~/.config/opencode/bun.lock: ~/.config/opencode/**  [2 events in 2 of 2 traces by opencode]
- write ~/.config/opencode/node_modules/.cache/22ad237cf2176250.npm: ~/.config/opencode/**  [1 event in 1 of 2 traces by opencode]
- write ~/.config/opencode/node_modules/.cache/54586613d34cffe1.npm: ~/.config/opencode/**  [1 event in 1 of 2 traces by opencode]
- write ~/.config/opencode/node_modules/@opencode-ai/plugin/package.json: ~/.config/opencode/**  [2 events in 2 of 2 traces by opencode]
- write ~/.config/opencode/package.json: ~/.config/opencode/**  [2 events in 2 of 2 traces by opencode]
- write ~/Library/Caches/go-build/11/a2cf450a620081c9d8186d3d9848a5d64707d56ef9bb62ee039a7a3f1efaf4f2-d: ~/Library/Caches/go-build/**  [1 event in 1 of 2 traces by go]
- write ~/Library/Caches/go-build/30/0de3108dc0841f8473ab3ab6e9b5e3abe6187f50808a64c326cfd2ae1bdcbb36-d: ~/Library/Caches/go-build/**  [1 event in 1 of 2 traces by compile]
- write ~/Library/Caches/go-build/37/8b5853d18974750963dd3e03a53b131a06ed285fc1206d6a13889c504fe589fa-a: ~/Library/Caches/go-build/**  [1 event in 1 of 2 traces by go]
- write ~/Library/Caches/go-build/57/146095a5a390f3a6901aeba1f428302c77b4275ff6f04b545645be679e5dfd61-d: ~/Library/Caches/go-build/**  [1 event in 1 of 2 traces by compile]
- write ~/Library/Caches/go-build/ce/8f978e8560da41b10311de1f590ffca323339fa9dbddbbfa2ed71bf2da643287-d: ~/Library/Caches/go-build/**  [1 event in 1 of 2 traces by go]
- write ~/Library/Caches/go-build/f7/5befacfa503e8f09b2446e7ed5fb04605334778e69032163b821443ba165b01a-a: ~/Library/Caches/go-build/**  [1 event in 1 of 2 traces by go]
- write ~/Library/Caches/go-build/trim.txt: ~/Library/Caches/go-build/**  [2 events in 2 of 2 traces by go]

## System services that check certificates

Nothing is proposed for these, on purpose. A program asked the system to check a TLS certificate, because the roots that asbx gives the run in SSL_CERT_FILE and GIT_SSL_CAINFO did not cover it, or because the program does not read them. These services fetch the addresses named in a certificate, outside the sandbox and around the proxy, so a run that makes its own certificate could send data anywhere. docs/troubleshooting.md, "A program cannot check a TLS certificate", has the options.

- mach-lookup com.apple.trustd.agent  [2 events in 2 of 2 traces by opencode]

## System operations the policy language cannot express

The backend's fixed baseline does not cover these. Most programs do without them, so try the draft first. If the run fails for lack of a Mach service, platform.macos.mach_lookup can name it; every use of that is worth a finding.

- mach-lookup com.apple.SystemConfiguration.configd  [2 events in 2 of 2 traces by opencode]

## Entries that reach beyond what was seen

Each covers paths or hosts that no trace used, so that the next run does not fail on a new name. Narrow the ones that say too much. What the agent writes to a shared cache is used later by programs outside the sandbox; env.set can move a cache into ${state} instead, as toolchain/go and toolchain/node do.

- filesystem.read: ~/.config/opencode/**, severity medium  [6 events in 2 of 2 traces by opencode; 3 entries of it were used]
- filesystem.read: ~/go/pkg/**, severity medium  [6 events in 2 of 2 traces by compile, go; a store of downloaded packages]
- filesystem.write: ~/.cache/opencode/**, severity medium  [6 events in 2 of 2 traces by opencode; a directory where one program keeps its own data]
- filesystem.write: ~/.local/share/opencode/**, severity medium  [18 events in 2 of 2 traces by git, opencode; a directory where one program keeps its own data]
- filesystem.write: ~/.local/state/opencode/**, severity medium  [4 events in 2 of 2 traces by opencode; a directory where one program keeps its own data]

## Local ports

The runs opened ports of their own, and the numbers change, so the draft has localhost:*. It covers every port except those that other programs were using when the run started.

- seen: localhost:0, localhost:49680, localhost:59053

## Variables that look like secrets

They were set during the recording, but whether the agent used them cannot be seen. The draft does not pass them on. Add one to env.pass only if the agent cannot work without it.

- GH_TOKEN
- SSH_AUTH_SOCK
