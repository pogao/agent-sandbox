# Review notes

1 trace: 42 events not allowed by the policy. 17 suggestions would cover 35 of them; the rest are below.

## On the built-in sensitive list

No policy can allow these, so nothing is proposed for them. If the task cannot be done without one, do that step outside the sandbox.

- read ~/.zsh_history (denied): ~/.zsh_history  [1 event by zsh]
- write ${workspace}/.git/config.lock (denied): /**/*.git/config*  [1 event by git]

## Denied by a rule

Somebody decided this already, so nothing is proposed. To change the decision, edit the rule that is named.

- read ~/.CFUserTextEncoding (denied): filesystem.deny ${realhome}/.CFUserTextEncoding (preset:base:32:7)  [1 event by claude]

## Direct connections

The system reports only the port, not the host. If the port belongs to a service on this machine, add localhost:PORT, or localhost:* if the run opens the port itself. Otherwise the client ignores the proxy settings, and no rule can allow it, because only the proxy can reach other machines. Then the options are: configure the tool to use HTTPS_PROXY, use HTTPS where it used another protocol (git over https instead of ssh), do the step outside the sandbox, or leave it blocked.

- connect to direct:56334 (denied)  [1 event by node]
- connect to direct:8765 (denied)  [1 event by claude]

## System operations the policy language cannot express

The backend's fixed baseline does not cover these. Most programs do without them, so try the draft first. If the run fails for lack of a Mach service, platform.macos.mach_lookup can name it; every use of that is worth a finding.

- mach-lookup com.apple.SecurityServer  [1 event by claude]
