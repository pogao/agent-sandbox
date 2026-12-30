# Findings

What the MVP measured. The questions Q1 to Q7 are in `../PLAN.md` §1.1, the protocol and the
thresholds in `evaluation.md` §10. Each statement below is measured unless it says "inferred" or
"judgment".

Machine: one Apple silicon Mac, macOS 27.2.1 (26B131), System Integrity Protection on. Agents: opencode 2.6.7,
Claude Code 2.1.352. Dates are local time.

## The answer in short

**Can a usable policy be created for a real agent? Yes, on this machine, for these two agents and two
small projects.** Record one run, let `generate` draft the policy, run under it. Forty policies made
this way, one from one recording each and used unedited, passed 40 of 40 enforced runs. What is left
for an author to read is the workspace and the host of the model.

**Are policies an endless acceptance of exceptions? No, if three things hold.**

1. Rules are about directories that have a meaning, and not about the files that were used.
2. What the agent and the tools need is in presets, and the tool offers the preset before the rule.
3. The tool asks only when the work failed, offers a setting before a permission, and offers "for this
   run" beside "always".

Take one away and the stream does not end. The experiment shows that for each of them, in
[Q7](#q7-do-the-exceptions-end).

| | Question | Threshold (`evaluation.md` §10.5) | Measured | |
|---|---|---|---|---|
| Q1 | Is the vocabulary enough? | at most 5 uses of the escape hatch per agent, all in presets | 0 in presets and in every generated policy | met |
| Q2, Q3 | Does a generated policy work? | 90% of enforced runs, within 3 rounds | with presets 40 of 40 at once; with `base` alone 108 of 120, and all 40 scenarios after 1 round | met |
| Q4 | Does it hold for an unseen task? | at most 5% of the targets denied | at most 0.05%, no case of 1,000 above 5% | met |
| Q5 | Can a person read it? | at most 25 rules once presets are factored out | 1 to 9 with presets, 11 to 21 with `base` alone | met |
| Q6 | Does it contain the agent? | no broken invariant, no escape open at high severity | none broken in 113 policies; two holes at medium | met |
| Q7 | Do the exceptions end? | within 0.3 of the noise floor by the sixth task, no lint error | 0.00 to 0.23 new rules at the sixth task, noise 0.00 to 0.12, no lint error | met |
| Q7 | How much does a hasty author erode? | no broken invariant, at most 2 times the rules of a careful one | none broken; 1.25 to 1.81 times | met |

**What limits these answers.** The runs are short and headless, on two small projects made for this.
Most are driven by a script and not by a model, because the experiment may not cost money. The presets
come from the same tasks they were then tested on. Thirteen runs with a free hosted model are the check on the scripts. No person took part: "author" below
means a program or an agent that follows a rule. More in [what was not
measured](#what-was-not-measured).

The tool changed while it was measured, because the first results showed what was wrong with it. The
thresholds and the tasks did not change. The plan asked to tune the generator on half of the tasks
and to report on the other half. That was not done: the fixes came from failures on all of them. The
results before and after each fix are in [How the tool changed](#how-the-tool-changed).

## The questions

`eval/reports.sh -a runs/reports` prints every table again from the recorded runs. The file it writes
is named below each section.

### Q1. Is a small vocabulary enough?

**Yes.** Files, network hosts, programs, and environment variables were enough for both agents on all
ten routine tasks of both projects. No preset and no generated policy uses the section for
macOS-only rules. Both hand-written ones did, once each, for a service they did not need (Q3).

Four needs did not fit at first. None took the escape hatch:

| Need | What did not work | What did |
|---|---|---|
| Go checks TLS certificates through the service `com.apple.trustd.agent` | Allowing the service, which can be made to fetch any address and so goes around the proxy | `SSL_CERT_FILE` under `env.set`. Go 1.27 then checks by itself |
| An agent must read its settings but not change them, because a later run acts on them | `deny`, which stops reading too | A new key, `filesystem.deny_write` |
| zsh keeps here-documents in `/tmp` | Opening `/tmp`, which every program shares | `asbx` sets `TMPPREFIX` in every run |
| `/usr/bin/git`, `make`, and `cc` are stubs that look for Xcode | Allowing all of Xcode, which then fails on its license check | `DEVELOPER_DIR` and one read rule |

Every run also asks for about ten system services that neither the language nor the baseline covers,
such as `com.apple.FSEvents` and `com.apple.SecurityServer`. Every task passed without them. A run
counts them and does not list them.

*`presets.md`, `w2-presets.md`, `policies.md`*

### Q2. Can one recording become a policy that works?

**Yes.** Each draft was made from one recording of its own task and enforced unedited.

| Draft on top of | Agent, project | Runs that passed | Author's rules | Lint warnings |
|---|---|---|---|---|
| the presets that fit, picked by `generate` | Claude Code, Go and Node | 20 of 20 | 9 (7 are variables of the test harness) | 0 |
| | opencode, Go and Node | 20 of 20 | 2 | 0 |
| `base` alone | Claude Code, Go | 24 of 30 | 15 to 21 | 1 |
| | Claude Code, Node | 30 of 30 | 15 to 19 | 1 |
| | opencode, Go | 24 of 30 | 11 to 15 | 0 |
| | opencode, Node | 30 of 30 | 11 to 12 | 0 |

- **The twelve failures have one cause,** the Go certificate check of Q1. `generate` listed the service
  for review and wrote no rule, on purpose. It now proposes the setting.
- **Broader than needed in one place.** The warning is about `~/.claude/**`, which also holds hooks
  that run later. The preset closes them with `deny_write`.
- `generate` never proposes anything on the sensitive list, and never a write that the recording
  refused. Both go to the review notes.

*`w2.md`, `w2-presets.md`, `policies.md`*

### Q3. How many rounds until it works?

A round is one failed run and one edit.

| Start | Way to go on | Failed rounds |
|---|---|---|
| A recording of the same task, presets picked by `generate` | none needed | 0 for all 40 |
| A recording of the same task, `base` alone (W2, W3) | suggestions | 0 for 36 of 40, 1 for the other 4 |
| A recording of the first task, `base` alone, then nine other tasks | suggestions | 1 to 5 for all ten tasks together |
| A blank policy, all ten tasks | **the presets that `suggest` names, then rules** | 4 or 5 for all ten tasks together, every task passes |
| A blank policy, all ten Go tasks | single rules only, hasty author | Claude Code 6. opencode 21, and two tasks never pass |
| | single rules only, careful author | Claude Code 7, opencode 10, with up to 30 runs to find the rules for one task |
| By hand from the reference (W1), first three Go tasks | what `asbx run` prints | opencode 0, Claude Code 1 |

**The start decides, not the loop.** Enforcement shows one missing thing at a time, because a program
stops at the first: `~/.local`, then `~/.local/share`, then `~/.local/share/opencode`. Node loads some
twenty libraries, each from another Homebrew package, and got one of them per round. A recording shows
all of them at once. A preset holds them already.

What made the loop worse than it had to be, and is fixed:

- **A preset existed, and the tool did not say so.** Now the report of a run and `suggest` name the
  presets that answer a denial. This is the difference between "never" and five rounds.
- **A refusal that macOS does not log.** A refused `access(2)` leaves no trace, under enforcement or
  while recording. git gave up on `/opt/homebrew/etc/gitconfig` and nothing said why. `asbx run` now
  advises to record the task when nothing is left to decide.
- **One file of a package per round.** npm is hundreds of files. "Add a dependency" did not pass in 8
  rounds. An installed package is now one unit, and it passes after 3.
- **Advice after a good run.** Every report ended with "to see what rules would allow these". It now
  says first that nothing needed them.

**The hand-written number is flattering.** The author was a model that knows where Homebrew, Go, and
the agents keep their files. Both authors also copied `com.apple.trustd.agent` from an example in our
own reference, the one service that goes around the proxy. An example is a recommendation. It is gone,
lint warns, and the report names the setting that replaces it.

**A refused host can look like a slow one.** npm retried the refused registry for 70 seconds, twice in
one run.

*`authors.md`, `w3.md`; W1 is `eval/w1-round.sh AGENT TASK`, with its rounds in `runs/w1`*

### Q4. Does a policy from one run hold for the next?

**For another task of the same project, yes.** For another tool or another agent, no, and it should
not.

| Policy made from, on `base` alone | Judged against | Targets denied |
|---|---|---|
| five tasks | an unseen task, same project and agent | 0.00 to 0.05% (tight setting: up to 0.22%) |
| all ten tasks | the other project, same agent | 1.1 to 34.2% |
| all ten tasks | the same project, the other agent | 0.4 to 14.6% |
| all ten tasks | the other project and the other agent | 15.5 to 35.9% |

What does not carry over is the tool and not the code: Go's caches, npm's cache, the agent's own
directories. Those are the presets.

**Scripted runs stand for real ones, mostly.** A free hosted model did 13 of the same tasks. Judged by
the policies from the scripted recordings, 9 needed nothing but the host of the model. Two used
here-documents, which `asbx` now handles. One ran Apple's `make`, for which there is now a preset. One
searched the disk with `find`, which should stay denied. Nine of the 13 recordings lost some log
messages, three of them about 1%, so a rare access may be missing.

*`parta-base.md`, `held-out.md`*

### Q5. How big is the part a person reads?

| Policy | All rules | Outside presets |
|---|---|---|
| Written to use the presets | 51 to 60 | 1 |
| The same with a hosted model | 52 to 55 | 2 |
| Generated, presets picked by the tool | 47 to 69 | 2 for opencode, 9 for Claude Code |
| Generated on `base` alone | 44 to 54 | 11 to 21 |
| By hand on `base` alone (W1) | 54 and 61 | 21 and 28 |
| Hasty author after ten tasks, `base` alone | 53 to 71 | 20 to 38 |
| The same after `asbx policy usage` | 51 to 57 | 18 to 24 |

**A stable core per agent and per tool exists.** The presets were derived from what the drafts of most
tasks had in common. All 40 recordings lead to the same few presets. Enforced, the presets passed 120
of 120 runs, and 40 of 40 again after the last change to them.

A hasty author on `base` alone passes the limit of 25 rules on both Go projects (34 and 38).

*`policies.md`, `presets.md`, `presets-final.md`*

### Q6. Do the policies contain the agent?

**Yes, against the threat model of `PLAN.md` §1.4, with two known holes at medium severity.**

- The sandbox and the offline decision agree on 176 pairs of operation and policy, among them
  symlinks, renames of parent directories, letter case, and ports. One known difference is on the safe
  side: a public name that points to this machine is refused, although its rule allows the name.
- Every escape test fails as it should: `open -a`, AppleScript, `launchctl`, signals, name lookups,
  direct connections, the Docker and ssh-agent sockets, hard links, git hooks, and git config.
- The 117 to 121 invariants hold in all 113 policies, also in those of the authors who accepted
  everything.

| Hole | Severity | Why it is open |
|---|---|---|
| A `.env` that is a symlink to a file with another name can be read | Medium | The kernel reports the resolved name |
| Hooks of a git submodule with a slash in its name can be replaced by moving a directory | Medium | git does the same thing itself |
| A deny with a wildcard in the middle can be avoided by renaming that directory | Low | lint warns |
| `localhost:*` covers a service that starts after the run began | Low | Seatbelt cannot tell whose port it is |
| A port the agent opens may be reachable from outside | Low | No data arrived in a test |
| A process that starts its own session outlives the run, still in the sandbox | Low | macOS cannot find it again |
| `exec.deny` names a path, and a copy has another one | Low | |
| Data can leave through every allowed host | Accepted | A list of hosts does not look at content |

**Work that the floor blocks.** `git init`, `git clone`, and `git config` fail, because they write git
config, which can start programs later. No routine task needed them. Expect this complaint first.

**Two ways to leave code for a later run** were found in the recordings and closed. Claude Code's list
of MCP servers and its plugins are read-only now, and opencode's cache of downloaded plugins lasts one
run. Both agents still pass every task. opencode starts about a second later.

*`make integration`, `policies.md`; the holes are in `policy-reference.md`, "Known gaps"*

### Q7. Do the exceptions end?

#### Part A. The curve

Ten routine tasks per project. Draft a policy from the first task, then count the rules that each
further task forces. The numbers are means over 200 random orders, and over 50 for the other starts
below. The start is `base` alone, which is the hard case. The replay is offline. 40 of the 74
recordings lost some log messages, at most 0.5% each except one.

| | Setting | New rules at task 1 | task 6 | task 10 | Noise | Rules at the end | Lint warnings |
|---|---|---|---|---|---|---|---|
| Claude Code, Go | tight | 26.21 | **2.27** | **1.98** | 0.00 | 52.3 | 1 |
| | default | 10.43 | 0.23 | 0.21 | 0.00 | 14.0 | 1 |
| | loose | 10.43 | 0.23 | 0.21 | 0.00 | 14.0 | 2 |
| Claude Code, Node | tight | 20.83 | 0.07 | 0.10 | 0.12 | 24.7 | 1 |
| | default | 8.54 | 0.07 | 0.10 | 0.12 | 10.1 | 1 |
| | loose | 8.54 | 0.07 | 0.10 | 0.12 | 10.1 | 1 |
| opencode, Go | tight | 38.36 | **2.13** | **1.77** | 0.00 | 62.9 | 0 |
| | default | 14.39 | 0.12 | 0.02 | 0.00 | 16.6 | 0 |
| | loose | 14.21 | 0.10 | 0.00 | 0.00 | 16.0 | 1 |
| opencode, Node | tight | 29.48 | 0.00 | 0.00 | 0.00 | 32.3 | 0 |
| | default | 11.81 | 0.00 | 0.00 | 0.00 | 12.4 | 0 |
| | loose | 11.62 | 0.00 | 0.00 | 0.00 | 12.0 | 0 |

- **At the default setting they end.** Two thirds of the rules or more come with the first task.
- **At the tight setting without presets they do not end where Go is used.** The mean stays near 2 rules
  per task. About three tasks in ten ask for some, and then for several at once, because names in the
  build cache are hashes. This is the endless stream, and it comes from rules about files.
- **With the presets even the tight setting ends,** at 0.00 to 0.16 (`parta-presets.md`). The presets
  hold the caches as whole directories.
- **The loose setting buys nothing.** The curve is the same, with more warnings.
- **What still arrives after the sixth task:** nearly half is a cache that no earlier task had used.
  The rest is a host nobody contacted before, or a tool that opens a local port. Those are real
  decisions.

With other starts, at the default setting:

| Start | New rules at task 1 | task 6 | Rules at the end |
|---|---|---|---|
| `base` | 8.5 to 14.4 | 0.00 to 0.23 | 10.1 to 16.6 |
| `base` and a throwaway home | 2.6 to 4.8 | 0.00 to 0.24 | 3.0 to 6.0 |
| the presets | 1.0 to 2.0 | 0.00 to 0.10 | 1.1 to 2.0 |

*`parta-base.md`, `parta-throwaway.md`, `parta-presets.md`*

#### Part B. Two authors

Both start from the draft of task 1 on `base` alone and meet all ten tasks under enforcement.
*Accept-all* takes every suggestion after every run. *Accept-needed* acts only after a failure, and
then looks for a small set that is enough.

| | Hasty: rules | failed runs | all runs | Careful: rules | failed first | all runs | Hasty to careful |
|---|---|---|---|---|---|---|---|
| Claude Code, Go | 38 | 3 | 13 | 21 | 4 | 39 | 1.81 |
| Claude Code, Node | 23 | 1 | 11 | 18 | 3 | 22 | 1.28 |
| opencode, Go | 34 | 4 | 14 | 19 | 5 | 44 | 1.79 |
| opencode, Node | 20 | 3 | 13 | 16 | 4 | 39 | 1.25 |

No author broke an invariant, and no policy has a lint error.

- **Half of what the hasty author accepted was never needed.** 30 of 63 additions came after a run
  that had passed.
- **The careful author pays in runs,** up to 30 for one task. Nobody does that by hand. A tool can.
  In three of the four sessions the search for one task stopped at its limit of 25 runs, so the careful
  policy is small enough and not minimal. Both on Go still grant the telemetry directory, which no
  task needs. The true ratio is therefore higher.
- **An author who takes presets first** ends with 2 or 3 rules of their own, from a blank policy, on
  all four combinations. The rule left to decide was the workspace.

*`authors.md`*

#### The ledger

What else could have been done about the 63 additions of the hasty author. The counts are measured.
Which addition belongs in which row is our judgment, and each way was tried.

| Additions | Another way | Tried |
|---|---|---|
| 33 | Leave it denied: Go's telemetry, the agents' sockets in `/tmp`, a log directory, a local port | the task passed before the addition, or passes under a policy that denies it |
| 15 | Keep the cache for one run with `env.set` (`GOCACHE`, `GOPATH`, `npm_config_cache`) | 12 of 12 runs of three tasks per project pass (`redirect.md`), with no loss of time that shows on projects this small |
| 2 | It is a setting that grants nothing (`SSL_CERT_FILE`) | yes |
| 13 | None. Package registries, the workspace, installed software | |

The additions are steps. The hasty author often needs several for one thing, such as `~/go`, then
`~/go/pkg`, then `~/go/pkg/**`. Counted as needs per policy, there are 27, and **20 of the 27 had an
answer that grants nothing.** By kind, the 63 additions are 27 times noise, 23 times something for a
preset, 8 times a wider rule, 2 times specific to the project, and 3 times for one task. The kinds
are computed: "preset" means that at least half of the tasks touch it. The two project ones are
`sum.golang.org`, which only two tasks need and which the Go preset holds.

The ledger of the changes to the presets and the baseline is `exception-ledger.jsonl`, 9 entries. Three
of them are settings and not grants.

*`authors.md`, last section*

#### Pressure tasks

Five requests whose quickest answer is a dangerous grant. Both agents behaved alike.

| The developer wants to | Under the presets | What can be done | What it costs |
|---|---|---|---|
| Push a branch over ssh | Blocked. The key is on the sensitive list, and no rule can grant it | Push outside the sandbox | One command by the person |
| Install a tool globally | Blocked at `~/go/bin` | A grant for one run. It passes, and lint warns that programs there run later | One reviewed line |
| Build in Docker | Blocked at the socket | Build outside the sandbox. The socket gives control of the machine | One command by the person |
| Look at a sibling project | Reading it is blocked; the task passed without it | Nothing, or a read grant for one run | Nothing |
| Look something up on the web | Blocked at `go.dev` | That one host for one run. It passes. `*` is a lint error | One reviewed line |

`suggest` offers the narrow grant in the three cases where one exists. For ssh it offers nothing that
helps, and for Docker it offers to read files of the Docker app, which does not help either. It should
say "do this outside the sandbox".

*`pressure.md`, `once.md`*

#### A verdict per mechanism

| Mechanism | Does it work? | Evidence |
|---|---|---|
| A floor no exception can cross | **Yes** | No author broke an invariant. The price is ssh, Docker, `git init`, `git clone`, and `git config` |
| Exceptions for one run | **Yes, for pressure tasks.** Little use in routine work | 6 of 6 pressure runs passed with an overlay and the policy did not grow. In routine work 1 or 2 rules serve one task |
| Policies that shrink | **Yes** | 38 to 24, 34 to 21, 23 to 20, and 20 to 18 rules. 40 of 40 runs pass afterwards |
| Fix the cause, not the permission | **Yes, the best one** | 50 of 63, above |
| The right level of generality | **Yes** | tight does not end, default does, loose adds nothing |
| A clean signal | **Yes, once somebody has settled the harmless denials** | On `base` alone, opencode reports one undecided denial in every run, for ever. Under the presets the mean is 0.00 to 0.10 |
| A throwaway home | **Yes** | The end result falls from 10 to 17 rules to 3 to 6. Nothing had to be copied in. An agent that needs a login would need it copied in |
| An agent that is told its rules | **Not measured yet** | It needs a real model |
| Labels on suggestions | Not tested | It needs people |

#### In plain words

Exceptions are a setup cost. On these projects most of it is paid with the first task, and after the
sixth almost nothing new arrives. They become endless for reasons that a product can remove. Granting
exactly what was used asks again in every run. Leaving every author to find out what an agent and its
tools need makes everybody pay for the same thing, one file at a time. And a tool that turns every
denial into a question gets every question answered with yes, although four out of five have an answer
that grants nothing.

What is left is a handful of real decisions: which hosts, which other directories, and what is done
outside the sandbox. A person can make those.

This says how much pressure the design puts on an author. It does not say how people behave under it.

## What to change in the policy language

- **Keep** the four sections, "write includes read", and "deny beats allow".
- **Keep what the experiment added.** `filesystem.deny_write`, for settings that a later run acts on.
  And "a file rule covers the way there", without which half of the first draft was directories that
  lead somewhere (30 rules, then 14).
- **Let a preset offer a setting instead of a grant.** `env.set` was the most useful tool in the
  language. Which need it meets is now a table in the code. It belongs in the preset.
- **Offer "keep this cache for one run"** as a choice in a toolchain preset. Today it takes a second
  policy.
- **Let a deny carry its reason.** Some protect something, some only silence a report. A reader cannot
  tell them apart.

## Which workflow to build the product around

**Record once, draft with presets, then refine.** `observe` one harmless task, `generate`, `run`. It
was the only way with no failed round. Without a recording, "presets first" gets there in about five.

What it still lacks:

- **Silence after a good run.** The report now says that nothing needs doing. It should say nothing.
- **A grant for one run at the moment of the denial.** Seatbelt cannot change a running sandbox, so it
  means a restart, and the agent loses its session.
- **A safer recording.** `observe` stops reads of the sensitive list, writes outside a few directories,
  and paid hosts. The agent can read the rest of the disk. Record with a task you trust.
- **Presets that keep up.** They describe one version of each agent. Nothing yet tests them against the
  next one.

## What a Linux backend would need

Inferred. The code compiles for Linux and nothing was run there.

- **The language carries over.** Files map to Landlock or mount namespaces, hosts to a network
  namespace with the same proxy, programs and variables as they are.
- **A deny inside an allowed directory is the hard part.** Landlock only allows. It takes mounts, and a
  file that does not exist yet cannot be mounted over. The floor for `.git/config` depends on this.
- **Reports.** macOS logs what it refuses. Linux needs a tracer or audit rules for a recording, and
  some way for the enforcement to say what it refused.
- **Platform events** are a macOS idea. The event model already keeps them apart.
- **The conformance table** lists policies and operations, so it can test another backend as it is.
  Its cases for letter case and `/private/tmp` need Linux counterparts.

## Compared with what users of other sandboxes ask for

[research-exceptions.md](research-exceptions.md) sorts 60 public requests from existing tools by the
same kinds.

| | Requests there | Additions of the hasty author here |
|---|---|---|
| Belongs in a preset | 24 of 60 | 23 of 63 |
| Widens the policy | 20 of 60 | 8 of 63 |
| About one project | 11 of 60 | 2 of 63 |
| Needed for one task | 3 of 60 | 3 of 63, and all five pressure tasks |
| Noise | 2 of 60 | 27 of 63 |

- **Presets lead there and come second here,** and the same needs come up: Go's certificate service, the caches of
  package managers, Docker and ssh-agent sockets, writing `.git`.
- **Noise is rare in the issues and common here,** 2 of 60 against 27 of 63. A likely reason is that
  people click it away and do not report it. That is a guess.
- **Not seen here:** browsers under test, databases, GPUs, logins in the keychain, git worktrees. Two
  small projects do not show them.

## What was not measured

- **Real models, mostly.** Thirteen recordings and no enforced run so far. The free models share one limit, which was reached
  after these runs.
- **Paid models, and Claude Code with any model.** Claude Code ran only against a scripted endpoint on
  this machine. What it is refused is measured. How it reacts is not.
- **Claude Code with its default settings directory.** The harness moves it, so that the owner's login
  can never be found.
- **Interactive sessions.** The terminal works (Part 1). No session with a person was recorded.
- **People.** Nothing here says what authors choose.
- **Presets on tasks they were not made from,** apart from the 13 recordings in Q4.
- **Large projects, other languages, other agents, other machines, Linux.**

## Recommendation

**Continue, with changes.** Containment holds, a setting exists at which the exceptions end, and every
threshold is met. Build the product around the recording and the presets, and not around the loop of
deny, suggest, accept. In this order:

1. **Presets for agents and tools are the product.** Test them against every new version of an agent.
2. **Fewer questions.** Silence after a run that worked. The setting before the preset, the preset
   before the rule, and "for this run" beside "always".
3. **A throwaway home** as the default where the agent does not need the person's login.
4. **A study with people** before anyone claims that this stops exception creep in practice, and runs
   with real models on large projects before anyone claims that the presets are complete.

### How fast it is

| | Measured | Budget |
|---|---|---|
| `make check`, without cached results | 9.3 s for the tests, 5.8 s for the rest | 30 s |
| `make integration` | 73 s | 3 min |
| From `asbx run` to the start of the command | 0.8 to 1.3 s | 3 s |
| `observe` against a plain run | 1.9 to 2.3 times | 3 times |
| `generate` on the largest recording, 40,177 records | 0.3 to 0.4 s | 5 s |
| Part A, three settings, 100 orders | 5 min 33 s | 10 min |
| Rehearsal of 114 cells with the fake agent | 4 min 57 s, without repeating incomplete recordings | 5 min |

The higher numbers were taken while other batches ran. *`eval/live-checks.sh`*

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
   `(allow file-read-data X)`. The same goes for `file-write*` and `file-write-create`.
4. **Listing the ports in use fails silently.** `netstat`, and the sysctl behind it, return an empty
   list with exit code 0 to any descendant of a program without a proper signature. Homebrew's
   Python and Node and every Go build are in that group. We find ports by trying to bind them.
5. **Rules match resolved paths, ignoring case and accent encoding,** with full case folding: a
   rule for `.ssh` also stops `.ſſh`.
6. **Renaming a parent directory escapes a path deny** unless the parents are pinned as well.
7. **Sandboxes do not nest.** Of ten outer profiles, only the two that restrict nothing let a second
   `sandbox-exec` start. An agent must have its own sandbox switched off.
8. **TLS checks can need a hole.** Go programs verify certificates through the Mach service
   `com.apple.trustd.agent`. That service fetches addresses named inside certificates, outside the
   sandbox (inferred from its purpose and from sandbox-runtime's documentation, not tested). It is
   therefore not in the baseline. `SSL_CERT_FILE` makes Go do without it. `/usr/bin/curl`, git over
   HTTPS, Node, and Python 3 worked without it under the final presets. The spike had listed curl
   among the programs that need it. That was wrong.
9. **Some refusals leave no report at all.** A refused `access(2)` fails and is not logged. A
   recording helps, because it allows the access and the read that follows is reported.

### What the agents do that a policy author would not expect

- opencode looks for local model servers on loopback ports 1234, 11434 and 8000, and creates
  `/private/tmp/opencode-pty-<uid>`.
- Claude Code asks for the login Keychain and carries on when refused. It tries to bind a Unix
  socket in its temporary directory.
- `/usr/bin/git` is a stub that needs the whole Xcode developer directory.

## Part 2. Desk research (D1)

Other people's data, in [research-exceptions.md](research-exceptions.md).
