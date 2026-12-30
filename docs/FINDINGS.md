# Findings

What the MVP measured. The questions Q1 to Q7 are in `../PLAN.md` §1.1, the protocol and the
thresholds in `evaluation.md` §10. Each statement below is measured unless it says "inferred" or
"judgment".

Machine: one Apple silicon Mac, macOS 27.2.1 (26B131), System Integrity Protection on. Agents: opencode 2.6.7,
Claude Code 2.1.352. Dates are local time.

<!-- The answers to Q1 to Q7 go here once the evaluation has run. -->

## Part 1. The spike (M0), 2026-12-29 and 30

**Go.** Seatbelt can carry the experiment. The three things that need care are the lossy log, the
port rules, and nested sandboxes, all described below.

| # | Question | Answer |
|---|----------|--------|
| 1 | Does a free model answer at zero cost? | Yes, with empty state, no login, and no credentials. `opencode stats --cost` reports 0. |
| 2 | What baseline does deny-default need? | Fork, exec, metadata, sysctl reads, reads of `/`, `/bin`, `/sbin`, `/usr`, `/System`, `/Library/Apple`, `/private/etc`, `/dev`, and `file-ioctl` on `/dev/dtracehelper`. `sh`, `ls` and `opencode --version` then run. |
| 3 | Does `opencode run --standalone` work with only the proxy? | Yes, if it may also bind and reach a random loopback port, where it starts its own server. It contacts `opencode.ai` and `models.opencode.ai`, and needs no credentials for free models. |
| 4 | Does all the work happen inside the sandboxed tree? | Yes. The file write came from `opencode`, the command from `zsh`, both in the trace, and nothing was left running. |
| 5 | How slow is reporting everything, and is the log complete? | 1.3 times the plain wall time (1.18 s against 1.49 s for 2,822 operations, median of 5). The log is **not** complete under load. See below. |
| 6 | Do interactive sessions work? | Yes: size, resize, Ctrl-C and exit code all pass through, given `pseudo-tty` and `file-ioctl` on the terminal. |
| 7 | Do `open -a` and AppleScript fail? | Yes, under deny-default. So do `launchctl submit`, signals to outside processes, and name lookups. |
| 8 | How reliable are the free models? | 10 of 10 edit-and-test runs passed (5 on DeepSeek V4.1 Flash, 5 on Muse Ember 1.1), 14 to 21 s each, no rate limit hit, cost 0. |
| 9 | Do both agents run against a scripted endpoint? | Yes. Claude Code contacted no outside host at all, opencode only `models.opencode.ai`. |
| 10 | Reuse an existing backend? | No. Fence, greywall and sandbox-runtime build profiles from path lists with their own glob code. We need one glob tree behind both the offline check and the profile. The idea of blocking renames of parent directories is theirs. |

### Seatbelt behavior that anyone building on it should know

1. **The log loses reports, silently.** The kernel drops sandbox reports in bursts of 15 to 45 when
   the machine is busy. Two independent readers lose the same ones, `log show` does not have them,
   and no loss event appears. With the load average above 100, 16 of 25 runs lost something, up to
   76 of 1,839 distinct records.
   *What we do:* a second sandboxed process causes a numbered, harmless denial every 5 ms. In 25
   loaded runs, all 10 that lost records also lost a beat, and none of the 9 with every beat lost a
   record. A trace with lost beats is marked incomplete.
2. **A port deny can be ignored, depending on the port number.** Take a blanket `(deny network*)`,
   then an allow for `localhost:*`, then a deny for one port. If that last deny has the same action
   and message as the blanket one, it had no effect for about half of all port numbers (28 of 60 and
   32 of 60 trials held). The result is stable for a given port, so a single test can pass by luck.
   Giving it its own message made it hold in 360 of 360 trials. Path rules did not show this.
3. **Operation names must match exactly.** A later `(deny file-read* X)` does not undo an earlier
   `(allow file-read-data X)`.
4. **Listing the ports in use fails silently.** `netstat`, and the sysctl behind it, return an empty
   list with exit code 0 to any descendant of a program without a proper signature. Homebrew's
   Python and Node and every Go build are in that group. We find ports by trying to bind them.
5. **Rules match resolved paths, ignoring case and accent encoding,** with full case folding: a
   rule for `.ssh` also stops `.ſſh`.
6. **Renaming a parent directory escapes a path deny** unless the parents are pinned as well.
7. **Sandboxes do not nest.** Of ten outer profiles, only the two that restrict nothing let a second
   `sandbox-exec` start. An agent must have its own sandbox switched off.
8. **TLS checks can need a hole.** Programs that verify certificates through the system, such as
   `/usr/bin/curl` and Go programs, need the Mach service `com.apple.trustd.agent`. That service
   fetches addresses named inside certificates, outside the sandbox (inferred from its purpose and
   from sandbox-runtime's documentation, not tested). It is therefore not in the baseline.

### What the agents do that a policy author would not expect

- opencode looks for local model servers on loopback ports 1234, 11434 and 8000, and creates
  `/private/tmp/opencode-pty-<uid>`.
- Claude Code asks for the login Keychain and carries on when refused. It tries to bind a Unix
  socket in its temporary directory.
- `/usr/bin/git` is a stub that needs the whole Xcode developer directory.

## Part 2. Desk research (D1)

Other people's data, in [research-exceptions.md](research-exceptions.md).
