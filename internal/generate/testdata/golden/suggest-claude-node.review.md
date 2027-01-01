# Review notes

1 trace: 41 events not allowed by the policy. 15 suggestions would cover 28 of them; the rest are below.

## On the built-in sensitive list

No policy can allow these, so nothing is proposed for them. If the task cannot be done without one, do that step outside the sandbox.

- read ~/.zsh_history (denied): ~/.zsh_history  [1 event by zsh]
- write ${workspace}/.git/config.lock (denied): /**/*.git/config*  [1 event by git]

## On the built-in guarded list

A wider rule does not open these; only one that names the place does. They hold credentials, personal files, or what runs later outside the sandbox, so nothing is proposed. If the task needs one, name it in an overlay for the run that needs it (--overlay), or in the policy if every run does.

- read ~/.npmrc (denied): ~/.npmrc  [1 event by node]
- write ~/.claude.json (denied): ~/.claude.json  [1 event by claude]
- write ~/.npm/_cacache/content-v2/sha512/97/47/50963dd3e03a53b131a06ed285fc1206d6a13889c504fe589face8f978e8560da41b10311de1f590ffca323339fa9dbddbbfa2ed71bf2da643287300de31 (denied): ~/.npm/**  [1 event by node]
- write ~/.npm/_cacache/index-v5/e5/63/a345946b3234968b5158022125699efb75aef5cd8615078d8378b5853d18 (denied): ~/.npm/**  [1 event by node]
- write ~/.npm/_cacache/tmp/ccfd40dc (denied): ~/.npm/**  [1 event by node]
- write ~/.npm/_logs/2026-10-08T03_04_28_298Z-debug-0.log (denied): ~/.npm/**  [1 event by node]
- write ~/.npm/_update-notifier-last-checked (denied): ~/.npm/**  [1 event by node]

## Direct connections

The system reports only the port, not the host. If the port belongs to a service on this machine, add localhost:PORT, or localhost:* if the run opens the port itself. Otherwise the client ignores the proxy settings, and no rule can allow it, because only the proxy can reach other machines. Then the options are: configure the tool to use HTTPS_PROXY, use HTTPS where it used another protocol (git over https instead of ssh), do the step outside the sandbox, or leave it blocked.

- connect to direct:56334 (denied)  [1 event by node]
- connect to direct:8765 (denied)  [1 event by claude]

## System operations the policy language cannot express

The backend's fixed baseline does not cover these. Most programs do without them, so try the draft first. If the run fails for lack of a Mach service, platform.macos.mach_lookup can name it; every use of that is worth a finding.

- mach-lookup com.apple.SecurityServer  [1 event by claude]
