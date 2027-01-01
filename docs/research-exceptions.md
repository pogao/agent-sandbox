# What users of other agent sandboxes ask to be allowed

**This is other people's data. It is not a measurement of our tool.** It comes from the public issue trackers and documentation of five other tools, read on 2026-12-29 and 2026-12-30. None of it counts toward the exception ledger or the thresholds in [evaluation.md](evaluation.md). It is background for PLAN.md §9.5, box D1.

Tools: [Codex](https://github.com/openai/codex), [Claude Code](https://github.com/anthropics/claude-code), [sandbox-runtime](https://github.com/anthropics/sandbox-runtime) (`srt`, which Claude Code's sandbox is built on), [Fence](https://github.com/fencesandbox/fence), and [greywall](https://github.com/GreyhavenHQ/greywall).

## 1. Short answer

- 60 requests are classified below. 25 are open with no outcome. Only 2 were refused outright.
- 24 of 60 belong in a preset, by our judgment: every user of that toolchain or system would hit them.
- 20 of 60 ask to lift a protection that the tool applies on purpose. One of those became a default.
- 3 of 60 ask for something temporary or decided case by case. One of the three got it.
- We found no feature in any of the five tools that shrinks a policy, or reports a rule nobody uses.

## 2. How the sample was made

- **Fence, greywall, srt:** we listed every issue by title (about 105, 58, and 230), and opened about 30 from each whose title suggested a block or a request for an exception.
- **Codex, Claude Code:** too many issues to list. We searched titles for "sandbox" plus one word, sorted by comments, looked at the top 14 to 20 per search, and opened the relevant ones. Words for Codex: keychain, localhost, docker, ssh, network, git, cache, allow, macos, linux, blocks. Also: seatbelt, network_access, writable_roots, unix socket, always allow approval, index.lock, and the Codex discussions. Words for Claude Code: denied, allowlist, keychain, localhost, docker, ssh, excludedCommands, allowWrite, cache, read, gh, tls, tmp, git worktree, network domain prompt, allowUnixSockets, temporarily, session allow, credentials.
- **Cut-off:** 2026-12-29. The oldest row is from July 2025. **Left out:** Windows-only setup failures, cloud sandboxes, crashes, sandboxes that fail to start, and reports that a sandbox allowed too much (a few are in §7).
- We opened 160 issues, read up to 60 comments on each, and kept 60. When one tool had several issues for one need, we usually kept one or two. The others are linked in §5.

**What it cannot show.**

- It is a chosen sample, not a random one. The counts describe these 60 rows, not how often things happen.
- It shows people who file issues. Users who quietly accepted a prompt, or turned the sandbox off, are missing.
- It cannot show whether exceptions run out for one user over time. That is what our experiment is for.
- Rows are issues, not independent needs. Chromium's Mach registration appears once each for Codex, srt, and Fence.
- Many issue texts were written with an AI agent. We did not reproduce any of them.
- "No staff reply found" means none in the thread that we could recognize. GitHub does not label all staff.

**How rows were classified.** Every classification is a judgment by one reader. "Kind" uses the ledger's five kinds (evaluation.md §10.4) and judges what the user *asked for*, not the best fix.

- *preset*: any user of that toolchain, agent, or system would need it.
- *project*: needed by that project or setup.
- *one-task*: wanted for a limited time, or decided case by case.
- *noise*: the work succeeded without it, or it was not shown to be needed.
- *widening*: lifts a protection the tool applies on purpose, or opens a whole class (all hosts, all ports, credentials).

We added one outcome to the planned list: *closed without a decision* (by a bot, by the reporter, or for missing details). Where staff gave a workaround, the row says *documented workaround*, even if a bot closed the issue later (claude-code#87008) or it is still open (fence#188).

## 3. Counts

| What was blocked | permanent default allow | new config knob | documented workaround | redirect or fix of the cause | refused | closed without a decision | open | Total |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| file read | 0 | 0 | 0 | 1 | 0 | 0 | 3 | **4** |
| file write | 1 | 0 | 2 | 5 | 0 | 3 | 6 | **17** |
| network host | 1 | 1 | 1 | 1 | 1 | 0 | 2 | **7** |
| loopback or socket | 1 | 4 | 1 | 0 | 0 | 2 | 3 | **11** |
| exec | 0 | 0 | 0 | 0 | 1 | 0 | 1 | **2** |
| platform service | 2 | 3 | 0 | 0 | 0 | 1 | 9 | **15** |
| env or credentials | 0 | 0 | 2 | 0 | 0 | 1 | 1 | **4** |
| **Total** | **5** | **8** | **6** | **7** | **2** | **7** | **25** | **60** |

| Kind (our judgment) | permanent default allow | new config knob | documented workaround | redirect or fix of the cause | refused | closed without a decision | open | Total |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| preset | 4 | 2 | 1 | 6 | 0 | 1 | 10 | **24** |
| project | 0 | 4 | 2 | 0 | 0 | 0 | 5 | **11** |
| one-task | 0 | 1 | 0 | 0 | 1 | 0 | 1 | **3** |
| noise | 0 | 0 | 0 | 1 | 0 | 1 | 0 | **2** |
| widening | 1 | 1 | 3 | 0 | 1 | 5 | 9 | **20** |

Three patterns in these rows:

- Platform services have the most open rows (9 of 15). Users cannot fix them, because the setting often does not exist.
- No loopback row was refused, and 4 of 11 led to a new setting.
- Of the 24 preset rows, 10 were fixed for everyone, 10 are open, 3 were left to a setting or a workaround, and 1 was closed undecided.

## 4. The 60 requests

Quotation marks hold exact words from the issue. "Staff" means a maintainer.

| Issue | Opened | Blocked | What the user wanted | What the maintainers did | Outcome | Kind |
|---|---|---|---|---|---|---|
| [codex#7071](https://github.com/openai/codex/issues/7071) | 2025-11-21 | file write | Commit from inside the sandbox; `.git` is read-only | No staff reply found | open | widening |
| [codex#14338](https://github.com/openai/codex/issues/14338) | 2026-03-11 | file write | Make the current worktree's git directory writable | Staff: the Linux change "brings the linux sandbox behavior in line with macOS where writes to .git are not allowed" | open | widening |
| [codex#10695](https://github.com/openai/codex/issues/10695) | 2026-02-05 | env or credentials | Let the `gh` skill use the keychain or `GH_TOKEN` | Staff: `gh` "should work fine with the macOS keychain" | open | widening |
| [codex#11095](https://github.com/openai/codex/issues/11095) | 2026-02-08 | loopback or socket | Reach a local Docker service from `npx convex dev` | Staff: "By default, the sandbox does not allow network access. This is by design"; later reopened | open | project |
| [codex#6737](https://github.com/openai/codex/issues/6737) | 2025-11-16 | loopback or socket | Bind to local addresses (Elixir Mix) | `allow_local_binding` "is implemented across policy, sandbox, config, and tests" | new config knob | preset |
| [codex#4915](https://github.com/openai/codex/issues/4915) | 2025-10-08 | platform service | Run `dotnet build`; `CSSM_ModuleLoad()` fails | Staff invited "a root cause analysis"; a user switched to "full access" for a time | open | preset |
| [codex#7099](https://github.com/openai/codex/issues/7099) | 2025-11-21 | platform service | Read the `hw.optional.neon` sysctl; Qt builds stop with "Incompatible processor" | No staff reply found | open | preset |
| [codex#21292](https://github.com/openai/codex/issues/21292) | 2026-05-06 | platform service | Start Chromium under Playwright (Mach service registration) | No staff reply found | open | preset |
| [codex#15698](https://github.com/openai/codex/issues/15698) | 2026-03-24 | platform service | Watch directories (`com.apple.FSEvents`) | Staff: "would be good to find a long term fix" | open | preset |
| [codex#2444](https://github.com/openai/codex/issues/2444) | 2025-08-19 | file write | Allow `~/.cache` for uv and pre-commit | Pointed to the existing `writable_roots` setting; closed the same day | documented workaround | preset |
| [codex#1457](https://github.com/openai/codex/issues/1457) | 2025-07-03 | file write | Run uv: its cache is outside the workspace, and it panics | Staff: "`uv` is now working correctly with the default Codex sandbox rules"; a later user still saw errors | redirect or fix of the cause | preset |
| [codex#16910](https://github.com/openai/codex/issues/16910) | 2026-04-06 | loopback or socket | Allow sandbox-local Unix sockets on Linux (sccache) | Closed, then reopened; no staff reply found | open | preset |
| [codex#24742](https://github.com/openai/codex/issues/24742) | 2026-05-27 | platform service | Add their own Seatbelt rules from a file | No staff reply found | open | widening |
| [codex#9286](https://github.com/openai/codex/issues/9286) | 2026-01-15 | file read | `git push` over SSH; the sandbox shows the SSH config as owned by nobody | No staff reply found | open | preset |
| [codex#44111](https://github.com/openai/codex/issues/44111) | 2026-09-09 | exec | A project-scoped "Always allow" for commands | No staff reply found | open | project |
| [codex#24461](https://github.com/openai/codex/issues/24461) | 2026-05-25 | file write | Write under `.agents/` | Staff: it is "read-only by default"; showed a narrow profile that opens one subfolder | documented workaround | widening |
| [codex#13361](https://github.com/openai/codex/issues/13361) | 2026-03-03 | network host | Restrict files but leave the network open | "This feature request hasn't received enough upvotes, so I'm closing it" | refused | widening |
| [codex#11210](https://github.com/openai/codex/issues/11210) | 2026-02-09 | platform service | `os.cpus()` returns nothing, which breaks yarn and npm | Rule added to the built-in policy three days later | permanent default allow | preset |
| [claude-code#28018](https://github.com/anthropics/claude-code/issues/28018) | 2026-02-24 | loopback or socket | Reach Docker services on localhost for integration tests | No staff reply found; the docs offer all of localhost (macOS) or an unsandboxed command (Linux) | open | project |
| [claude-code#23416](https://github.com/anthropics/claude-code/issues/23416) | 2026-02-05 | platform service | Go tools (`gh`, terraform) verify TLS through `trustd` | No staff reply found; the docs say to run such tools unsandboxed | open | widening |
| [claude-code#87008](https://github.com/anthropics/claude-code/issues/87008) | 2026-08-15 | env or credentials | Reach the keychain; tools "blame the credential" | Staff named `excludedCommands` or an unsandboxed run; later closed as stale | documented workaround | widening |
| [claude-code#17374](https://github.com/anthropics/claude-code/issues/17374) | 2026-01-10 | file write | Run at all inside a git worktree | "fixed as of Claude Code 2.1.326" | redirect or fix of the cause | preset |
| [claude-code#10221](https://github.com/anthropics/claude-code/issues/10221) | 2025-10-24 | file write | Run pytest through uv, whose cache is in `~/.cache` | Closed by the inactivity bot | closed without a decision | preset |
| [claude-code#35686](https://github.com/anthropics/claude-code/issues/35686) | 2026-03-18 | loopback or socket | A wildcard for the SSH agent socket, to sign commits | Closed by the inactivity bot; the user filed it again | closed without a decision | widening |
| [claude-code#11481](https://github.com/anthropics/claude-code/issues/11481) | 2025-11-12 | network host | List domains in advance; git fails with no prompt | Staff: a `WebFetch` rule "will also allow the domain in the sandbox" | documented workaround | project |
| [claude-code#70684](https://github.com/anthropics/claude-code/issues/70684) | 2026-06-24 | network host | git over SSH, broken by the sandbox's own proxy login | "fixed as of Claude Code 2.1.327" | redirect or fix of the cause | preset |
| [claude-code#61909](https://github.com/anthropics/claude-code/issues/61909) | 2026-05-23 | file write | Install the project's own git hooks | Closed by the inactivity bot | closed without a decision | widening |
| [claude-code#27119](https://github.com/anthropics/claude-code/issues/27119) | 2026-02-20 | file write | Free reads and writes in `/tmp` | Closed by the duplicate bot | closed without a decision | widening |
| [claude-code#90717](https://github.com/anthropics/claude-code/issues/90717) | 2026-08-30 | env or credentials | Reach the keyring under `/run/user` so `gh` works | Closed by the inactivity bot; the user found `allowRead` was enough | closed without a decision | widening |
| [claude-code#21654](https://github.com/anthropics/claude-code/issues/21654) | 2026-01-29 | file write | Stop a `/tmp/claude-501/cwd-*` error after every command | "Fix coming in the next release". The commands had worked all along | redirect or fix of the cause | noise |
| [claude-code#13108](https://github.com/anthropics/claude-code/issues/13108) | 2025-12-05 | platform service | Use the GPU on Linux | No staff reply found; users swap in a wrapper for `bwrap` | open | project |
| [srt#19](https://github.com/anthropics/sandbox-runtime/issues/19) | 2025-10-31 | network host | Allow a domain for a short time, to read docs | Staff: "Makes sense, yeah" | open | one-task |
| [srt#83](https://github.com/anthropics/sandbox-runtime/issues/83) | 2026-01-08 | platform service | Name extra Mach services (1Password CLI) | Added `allowMachLookup` | new config knob | project |
| [srt#87](https://github.com/anthropics/sandbox-runtime/issues/87) | 2026-01-11 | platform service | Run PostgreSQL `initdb` (shared memory) | No staff reply found; a user's pull request was closed unmerged | open | project |
| [srt#118](https://github.com/anthropics/sandbox-runtime/issues/118) | 2026-02-05 | platform service | Go TLS checks, after `trustd` access was removed | Added `enableWeakerNetworkIsolation`; the README warns about it | new config knob | widening |
| [srt#159](https://github.com/anthropics/sandbox-runtime/issues/159) | 2026-03-01 | file write | Let git and package managers write `.idea` | No staff reply found; a user built "a whole thingamajig to bypass the sandbox entirely for known-safe git commands" | open | widening |
| [srt#210](https://github.com/anthropics/sandbox-runtime/issues/210) | 2026-04-06 | platform service | Start Chromium under Playwright (Mach service registration) | No staff reply found; one user pull request closed unmerged, one still open | open | preset |
| [srt#253](https://github.com/anthropics/sandbox-runtime/issues/253) | 2026-05-07 | network host | Turn network isolation off, keep the file sandbox | No staff reply found | open | widening |
| [srt#294](https://github.com/anthropics/sandbox-runtime/issues/294) | 2026-06-03 | file write | A writable private `/tmp`, without exposing the real one | No staff reply found | open | preset |
| [srt#889](https://github.com/anthropics/sandbox-runtime/issues/889) | 2026-12-10 | loopback or socket | Reach one localhost port without opening all of them | Added `allowLocalPorts` (macOS); closed ten days later | new config knob | project |
| [fence#30](https://github.com/fencesandbox/fence/issues/30) | 2026-02-07 | file read | DNS on WSL: `/etc/resolv.conf` was not readable | Fixed in v0.1.21 | redirect or fix of the cause | preset |
| [fence#44](https://github.com/fencesandbox/fence/issues/44) | 2026-02-19 | network host | Install with Homebrew: `formulae.brew.sh` got a 403 | Host added to the `code` template | permanent default allow | preset |
| [fence#66](https://github.com/fencesandbox/fence/issues/66) | 2026-03-11 | exec | Let the agent ask, and a person approve, when something is denied | Staff: "overall not very feasible"; a Seatbelt profile "is static once launched" | refused | one-task |
| [fence#116](https://github.com/fencesandbox/fence/issues/116) | 2026-04-14 | platform service | Configure Mach access (Chromium) | Added `macos.mach` the same day | new config knob | preset |
| [fence#117](https://github.com/fencesandbox/fence/issues/117) | 2026-04-14 | file write | Stop `.idea`/`.vscode` denies from hitting paths outside the workspace | "They're meant to be scoped to the workspace"; scoped | redirect or fix of the cause | preset |
| [fence#122](https://github.com/fencesandbox/fence/issues/122) | 2026-04-14 | file read | Drop one inherited deny (`~/.docker/**`) without copying the template | Staff "agree with the gap here"; design under discussion | open | widening |
| [fence#128](https://github.com/fencesandbox/fence/issues/128) | 2026-04-19 | loopback or socket | Reach localhost on Linux | Added `allowLocalOutboundPorts`; the user's workaround had been `"allowedDomains": ["*"]` | new config knob | project |
| [fence#137](https://github.com/fencesandbox/fence/issues/137) | 2026-04-23 | platform service | Allow `mach-issue-extension` for Playwright | Staff asked whether the log lines "are actually the cause or just a symptom"; no answer | closed without a decision | noise |
| [fence#168](https://github.com/fencesandbox/fence/issues/168) | 2026-05-13 | platform service | DNS lookups in Node 26, new after an upgrade | Service added to the built-in policy | permanent default allow | preset |
| [fence#188](https://github.com/fencesandbox/fence/issues/188) | 2026-06-23 | env or credentials | Let an MCP server read the gcloud credentials that the sandbox denies | Staff: run that server outside the sandbox; "classic tradeoffs of security vs. convenience" | documented workaround | widening |
| [fence#193](https://github.com/fencesandbox/fence/issues/193) | 2026-07-11 | loopback or socket | All local ports on Linux, because testcontainers picks random ones | Staff was not sure it could be done; the user judged it "a no go" and closed it | closed without a decision | widening |
| [fence#197](https://github.com/fencesandbox/fence/issues/197) | 2026-07-21 | file write | Create `.claude/agents` in a worktree | Removed the hard-coded deny: "awkward and overly restrictive" | permanent default allow | widening |
| [greywall#3](https://github.com/GreyhavenHQ/greywall/issues/3) | 2026-03-12 | file write | Edit `.claude/agents` in the project | No reply | open | widening |
| [greywall#42](https://github.com/GreyhavenHQ/greywall/issues/42) | 2026-03-20 | loopback or socket | Reach services on the host's localhost from Linux | Added port forwarding the same day | new config knob | project |
| [greywall#62](https://github.com/GreyhavenHQ/greywall/issues/62) | 2026-03-25 | file write | Write one listed file (`~/.claude.json`) by temp file and rename | Staff: Linux primitives "simply cannot express" it | open | preset |
| [greywall#71](https://github.com/GreyhavenHQ/greywall/issues/71) | 2026-04-05 | loopback or socket | Play audio on Linux (sound sockets hidden) | Those two sockets are now exposed by default | permanent default allow | preset |
| [greywall#76](https://github.com/GreyhavenHQ/greywall/issues/76) | 2026-04-10 | network host | Keep the hosts allowed in one session out of the next, other than by "manually erasing all the Allow rules" | Added a per-session proxy user | new config knob | one-task |
| [greywall#85](https://github.com/GreyhavenHQ/greywall/issues/85) | 2026-04-20 | loopback or socket | Reach PostgreSQL on localhost | Staff: forward the port with `-f 5432` | documented workaround | project |
| [greywall#11](https://github.com/GreyhavenHQ/greywall/issues/11) | 2026-03-12 | file write | A private temp directory "Instead of allowing the whole `/tmp`" | Built it: one `TMPDIR` per session | redirect or fix of the cause | preset |
| [greywall#110](https://github.com/GreyhavenHQ/greywall/issues/110) | 2026-10-17 | file read | Read `.env.example`; the `.env.*` mask makes git see it as changed | No reply. (One of four problems in the report) | open | preset |

## 5. The five most repeated requests

Counted over every issue we opened, not only the 60 rows. An issue is counted once.

1. **macOS platform services missing from the built-in policy** (29 issues, 4 tools): Mach, sysctl, IOKit, shared memory. Chromium, .NET, Qt, Python process pools, file watching, the clipboard, and `ps` all hit this.
   codex [4915](https://github.com/openai/codex/issues/4915), [7099](https://github.com/openai/codex/issues/7099), [11210](https://github.com/openai/codex/issues/11210), [15698](https://github.com/openai/codex/issues/15698), [17644](https://github.com/openai/codex/issues/17644), [21292](https://github.com/openai/codex/issues/21292), [23505](https://github.com/openai/codex/issues/23505), [24742](https://github.com/openai/codex/issues/24742), [28921](https://github.com/openai/codex/issues/28921); claude-code [36611](https://github.com/anthropics/claude-code/issues/36611), [81032](https://github.com/anthropics/claude-code/issues/81032), [82660](https://github.com/anthropics/claude-code/issues/82660); srt [30](https://github.com/anthropics/sandbox-runtime/issues/30), [78](https://github.com/anthropics/sandbox-runtime/issues/78), [83](https://github.com/anthropics/sandbox-runtime/issues/83), [87](https://github.com/anthropics/sandbox-runtime/issues/87), [104](https://github.com/anthropics/sandbox-runtime/issues/104), [210](https://github.com/anthropics/sandbox-runtime/issues/210), [287](https://github.com/anthropics/sandbox-runtime/issues/287), [378](https://github.com/anthropics/sandbox-runtime/issues/378), [430](https://github.com/anthropics/sandbox-runtime/issues/430), [560](https://github.com/anthropics/sandbox-runtime/issues/560), [761](https://github.com/anthropics/sandbox-runtime/issues/761); fence [116](https://github.com/fencesandbox/fence/issues/116), [137](https://github.com/fencesandbox/fence/issues/137), [156](https://github.com/fencesandbox/fence/issues/156), [168](https://github.com/fencesandbox/fence/issues/168), [210](https://github.com/fencesandbox/fence/issues/210), [211](https://github.com/fencesandbox/fence/issues/211).
2. **Writing git metadata and protected project folders** (19 issues, 5 tools): `.git`, worktrees, hooks, `.idea`, `.vscode`, `.claude`, `.agents`.
   codex [7071](https://github.com/openai/codex/issues/7071), [14338](https://github.com/openai/codex/issues/14338), [23661](https://github.com/openai/codex/issues/23661), [24461](https://github.com/openai/codex/issues/24461); claude-code [13195](https://github.com/anthropics/claude-code/issues/13195), [17374](https://github.com/anthropics/claude-code/issues/17374), [33615](https://github.com/anthropics/claude-code/issues/33615), [53891](https://github.com/anthropics/claude-code/issues/53891), [61909](https://github.com/anthropics/claude-code/issues/61909), [62259](https://github.com/anthropics/claude-code/issues/62259); srt [72](https://github.com/anthropics/sandbox-runtime/issues/72), [98](https://github.com/anthropics/sandbox-runtime/issues/98), [159](https://github.com/anthropics/sandbox-runtime/issues/159), [540](https://github.com/anthropics/sandbox-runtime/issues/540); fence [57](https://github.com/fencesandbox/fence/issues/57), [117](https://github.com/fencesandbox/fence/issues/117), [197](https://github.com/fencesandbox/fence/issues/197), [241](https://github.com/fencesandbox/fence/issues/241); greywall [3](https://github.com/GreyhavenHQ/greywall/issues/3).
3. **Local services on loopback** (14 issues, 5 tools): databases, Docker services, test servers, random test ports.
   codex [6737](https://github.com/openai/codex/issues/6737), [6807](https://github.com/openai/codex/issues/6807), [11095](https://github.com/openai/codex/issues/11095), [51779](https://github.com/openai/codex/issues/51779); claude-code [28018](https://github.com/anthropics/claude-code/issues/28018); srt [43](https://github.com/anthropics/sandbox-runtime/issues/43), [188](https://github.com/anthropics/sandbox-runtime/issues/188), [889](https://github.com/anthropics/sandbox-runtime/issues/889); fence [128](https://github.com/fencesandbox/fence/issues/128), [171](https://github.com/fencesandbox/fence/issues/171), [193](https://github.com/fencesandbox/fence/issues/193); greywall [42](https://github.com/GreyhavenHQ/greywall/issues/42), [85](https://github.com/GreyhavenHQ/greywall/issues/85), [101](https://github.com/GreyhavenHQ/greywall/issues/101).
4. **Credentials, Go TLS checks, and git over SSH** (14 issues, 4 tools): the keychain, `gh`, `trustd`, SSH config and agent.
   codex [9286](https://github.com/openai/codex/issues/9286), [10695](https://github.com/openai/codex/issues/10695); claude-code [23416](https://github.com/anthropics/claude-code/issues/23416), [24091](https://github.com/anthropics/claude-code/issues/24091), [30619](https://github.com/anthropics/claude-code/issues/30619), [35686](https://github.com/anthropics/claude-code/issues/35686), [44195](https://github.com/anthropics/claude-code/issues/44195), [70684](https://github.com/anthropics/claude-code/issues/70684), [87008](https://github.com/anthropics/claude-code/issues/87008), [90717](https://github.com/anthropics/claude-code/issues/90717), [114929](https://github.com/anthropics/claude-code/issues/114929); srt [118](https://github.com/anthropics/sandbox-runtime/issues/118), [125](https://github.com/anthropics/sandbox-runtime/issues/125); fence [188](https://github.com/fencesandbox/fence/issues/188).
5. **Tool caches and temp folders outside the workspace** (11 issues, 4 tools): uv, Go, `~/.cache`, `xcrun`, `/tmp`.
   codex [1457](https://github.com/openai/codex/issues/1457), [2444](https://github.com/openai/codex/issues/2444), [3720](https://github.com/openai/codex/issues/3720), [24796](https://github.com/openai/codex/issues/24796), [25991](https://github.com/openai/codex/issues/25991); claude-code [10221](https://github.com/anthropics/claude-code/issues/10221), [11480](https://github.com/anthropics/claude-code/issues/11480), [21654](https://github.com/anthropics/claude-code/issues/21654), [27119](https://github.com/anthropics/claude-code/issues/27119); srt [294](https://github.com/anthropics/sandbox-runtime/issues/294); greywall [11](https://github.com/GreyhavenHQ/greywall/issues/11).

## 6. How the tools' policy models differ from ours

| | Reads denied by default | Floor no setting can cross | Exception for one run | Anything shrinks a policy |
|---|---|---|---|---|
| **asbx** (design.md §5.1) | yes | yes, reads and writes; no override in v0 | yes, `--overlay` | `usage` reports unused rules; a person removes them |
| **Codex** | no; a profile can deny paths | no; `.git`, `.agents`, `.codex`, `.aws` are read-only "unless you explicitly override those rules" | approve one command | none found |
| **Claude Code** | no; hides a list of credential paths, which a setting can reopen | partly; some project files stay write-protected | network prompt: **Yes** lasts for the session | none found |
| **srt** | no; "read access is allowed everywhere" | writes only; `filesystem.default: "allow"` switches it off | none in the settings; asked for in srt#19 | none found |
| **Fence** | no; `defaultDenyRead` is optional | writes only, "regardless of config" | none; fence#66 was refused | none found |
| **greywall** | yes, with a broad built-in list | yes: shell startup files, git hooks, `.env` | yes, `--allow-path`: "Nothing is persisted" | none found |

Sources: Codex [approvals](https://learn.chatgpt.com/docs/agent-approvals-security), [permissions](https://learn.chatgpt.com/docs/permissions), [rules](https://learn.chatgpt.com/docs/agent-configuration/rules); Claude Code [reference](https://code.claude.com/docs/en/sandbox-reference), [setup](https://code.claude.com/docs/en/sandbox-setup), [troubleshooting](https://code.claude.com/docs/en/sandbox-troubleshooting); [srt README](https://github.com/anthropics/sandbox-runtime/blob/main/README.md); Fence [concepts](https://github.com/fencesandbox/fence/blob/main/docs/concepts.md); greywall [concepts](https://github.com/GreyhavenHQ/greywall/blob/main/docs/concepts.md), [command line](https://github.com/GreyhavenHQ/greywall/blob/main/docs/cli-reference.md).

Details that matter for us:

- **"Always" for a command leaves the sandbox.** In Codex, a command added to the allow list is saved to `~/.codex/rules/default.rules`, and rules "control which commands Codex can run outside the sandbox". In Claude Code, `excludedCommands` "can run unsandboxed". One accepted exception then covers files, network, and everything else. (For a host, Claude Code's **Yes, and don't ask again** saves a rule for that domain only.)
- **Claude Code says its sandbox "isn't a security boundary".** Its troubleshooting page sends `gh`, `gcloud`, `terraform`, and `docker` outside the sandbox.
- **greywall's default reads are wide.** The [built-in list](https://github.com/GreyhavenHQ/greywall/blob/main/internal/sandbox/dangerous.go) includes `/etc`, `/opt`, `/tmp`, `~/Library/Preferences`, and `~/Library/Keychains`.
- **Fence's denies only add up.** To remove one inherited deny, a user must copy the whole template (fence#122).

### greywall's learning mode

Read from the [documentation](https://github.com/GreyhavenHQ/greywall/blob/main/docs/learning-mode.md) and the [code](https://github.com/GreyhavenHQ/greywall/blob/main/internal/sandbox/learning.go) at commit `60ab1b5`. We did not run it.

- **Yes, it generates a policy from observation.** `greywall --learning -- CMD` traces file access (`strace` on Linux, `eslogger` with `sudo` on macOS) and saves one profile per command. Later runs of that command load it.
- **Files only.** Network rules are not learned.
- **How it generalizes.** Under `~/.cache`, `~/.config`, `~/.local/share` and three similar directories, two or more paths in one application's directory become that directory. Every other path becomes its *parent directory*. The one exception is a file directly in the home directory, which stays exact. `~/Library` has no special case. By our reading, one touched file directly in `~/.config` would open all of `~/.config`.
- **No evidence is kept.** Learning again replaces the profile. Nothing records which run needed which rule.
- **Sensitive paths are left out** even if the command read them: SSH keys, GnuPG, `.env` files.
- **Its own warning:** the profile is "a starting point rather than a finished contract".
- **Documentation and code disagree.** The page says "network isolation remains in effect". The code allows all traffic while learning and prints "all network traffic allowed for this session".

Reported problems (only a handful of issues mention learning, so this is thin):

- [greywall#9](https://github.com/GreyhavenHQ/greywall/issues/9): the learned profile for `claude` allowed only `.` for writes, and then "The system simply freezes". The fix was to ship built-in profiles.
- [greywall#85](https://github.com/GreyhavenHQ/greywall/issues/85): "Everything works in learning mode, but I don't see any new entries in the JSON file." The missing need was a localhost port, which learning does not record.
- [greywall PR 44](https://github.com/GreyhavenHQ/greywall/pull/44): the profile learned from the Claude desktop app was applied to the `claude` command, because macOS ignores case in file names. The command then hung.

## 7. Requests in the other direction

These users asked for *less* access. They are not in the counts.

- [codex#2847](https://github.com/openai/codex/issues/2847), "A way to exclude sensitive files": 474 reactions, more than any other issue we opened. Answered with deny rules in permission profiles.
- [srt#2](https://github.com/anthropics/sandbox-runtime/issues/2) (open), [srt#10](https://github.com/anthropics/sandbox-runtime/issues/10), [fence#18](https://github.com/fencesandbox/fence/issues/18), [claude-code#84863](https://github.com/anthropics/claude-code/issues/84863): deny reads by default, or report that reads are unrestricted.
- [srt#225](https://github.com/anthropics/sandbox-runtime/issues/225) and [fence#236](https://github.com/fencesandbox/fence/issues/236): a setting meant for localhost opened *all* outbound traffic on macOS. Both used `local ip` where `remote ip` was needed. Both are fixed.

## 8. Lessons for our design

Each one is a suggestion from other tools' experience. Our own runs decide.

1. **Expect the first wave to be preset gaps, and fix them once.** 24 of 60 rows are of this kind, and 8 of the 15 platform-service rows. The tail is long, and upgrades reopen it: Node 26 needed a new service (fence#168). So a new denial after an OS or toolchain upgrade is not a sign that a policy is failing. Record the versions with each trace.
2. **If the policy language cannot name a need, people leave the sandbox.** Users went to full access (codex#4915), to a script that bypasses it (srt#159), to a replaced `bwrap` (claude-code#13108), or to `"*"` (fence#128). This supports our `platform` block (design.md §5.2), with every use counted. No exception should ever mean "run this unsandboxed".
3. **Loopback needs single ports from the start.** All-or-nothing settings came first and per-port ones were added later (srt#889, fence#128, greywall#42). Random ports have no answer yet (fence#193), so decide what `suggest` says about them. Test that a loopback rule does not open other hosts: two tools got this wrong (§7).
4. **A floor made of file names collides with ordinary git work, and then it erodes.** Checking out or creating tracked files under `.idea`, `.claude`, or `.env.*` failed (srt#159, fence#197, greywall#110). Fence dropped two entries after one report. Our floor has `.git/hooks`, `.git/config`, and `.env` files, so expect claude-code#61909 and greywall#110 to happen to us. Keep the list short, and decide in advance about `.env.example`. On macOS, deny patterns can also break renaming a directory ([codex#40565](https://github.com/openai/codex/issues/40565), opened but not a row), and we plan to block renames of parent directories (decisions.tsv).
5. **Look for the cause before granting anything.** Seven rows ended with no new grant for the user to accept. A private temp directory replaced access to `/tmp` (greywall#11). A proxy bug looked like a network denial (claude-code#70684). An error after every command was harmless (claude-code#21654). `suggest` should offer a redirect or "leave denied" before a rule.
6. **Temporary access is asked for, and "always" is easier to get.** One user asked for another way than "manually erasing all the Allow rules" (greywall#76), another still waits for a temporary domain (srt#19), and nothing we found shrinks a policy. That is weak support for overlays and `usage`: other tools lack them, but nobody has shown that they work. Denials are also misread as bad credentials (claude-code#87008), so `asbx run` should say plainly that the sandbox caused the failure.
