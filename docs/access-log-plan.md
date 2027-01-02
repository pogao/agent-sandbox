# Plan: an access log for every run

Status: implemented in pull request 6; what was found for each point to verify is at the end.
Owner's request: more transparency over what an agent does inside the
sandbox, starting with a log, kept outside the sandbox, of the paths and URLs the agent tried to
reach and whether each was allowed or denied.

## What this is for

After a run, and while it goes, the owner can answer: what did the agent try to read, write, run,
and connect to, in what order, which of it was refused, and which rule decided. Today the answer is
partly there and hard to read.

## How to read the evidence

- **Read**: taken from the code or the documents on `main` (e18039f).
- **Measured**: a number already in `docs/FINDINGS.md`.
- **To verify**: believed, not checked. The implementer checks it and reports what was found.
- **Judgment**: a choice. Each one is listed again under "Choices taken".

## What exists today

| Fact | Evidence |
|------|----------|
| Every run writes `OUT/trace.jsonl`, and the run may not change `OUT` (`guard(p, s.out)`) | Read: `cmd/asbx/session.go` |
| The trace is a merged set: one record per distinct operation, target, and verdict, with a count that is a lower bound. It has no times and no order | Read: `internal/event/event.go`, `Record` |
| It is written once, when the run ends, complete or not at all. A killed `asbx` leaves nothing | Read: `Trace.WriteFile` |
| In `run`, the kernel reports refusals only. Allowed operations are reported only with `--report-allows` | Read: `seatbelt.Options.ReportAllows` |
| Reporting everything costs 1.3 times the wall time, and the kernel drops reports in bursts without saying so. A heartbeat beside the run estimates the loss | Measured: `docs/FINDINGS.md`; Read: `collector_darwin.go` |
| Kernel reports reach `asbx` through `log stream`, filtered to the kernel's Sandbox sender and the run's random tag. Each line carries a time that `asbx` throws away. Reports arrive in order | Read: `collector_darwin.go` |
| The proxy records each distinct `host:port` with its verdict, once. No time, no URL, no byte counts. It sees the full URL of plain `http` requests and only the host of `https` ones | Read: `internal/netproxy/proxy.go` |
| Connections to loopback ports that the profile allows do not pass the proxy, so they are seen only when allowed operations are reported | Read: `compile.go`, `network` |
| `asbx trace summary` is the only reader | Read: `cmd/asbx/trace_summary.go` |

So the data is mostly collected already. What is missing: time and order, allowed operations by
default, detail about network traffic, a log that survives a killed run and can be followed while
the run goes, and a reader made for people.

## The design

### The file

`OUT/access.jsonl`, beside the trace, for `run` and for `observe`. The trace keeps its format and
its meaning; the policy tools go on reading it. The log is for people and for other tools.

- Created before the command starts, exclusively (`O_CREATE|O_EXCL`, never through a link), with
  mode 0600: it names the owner's files and hosts. If it cannot be created, the run does not start.
- Appended while the run goes, and flushed at least once a second and when the run ends or `asbx`
  is interrupted. A reader sees a line at most about a second after `asbx` got it.
- JSON lines. The first line is a header, the last a footer. A file without a footer belongs to a
  run that is still going or that was killed.
- If a write fails after the start, `asbx` stops logging, lets the run finish, and says so on
  standard error at the end. It never stops or changes the run because of the log.

Header: schema version, mode, level, start time, home, real home, workspace, temporary directory,
policy hash. Footer: end time, exit code, number of lines, heartbeats sent and lost, and the same
`incomplete` text as the trace.

One line per observation, in the order `asbx` received it:

```json
{"t":"2027-01-02T12:00:01.123Z","src":"kernel","kind":"fs.read","target":"/Users/me/.ssh/id_ed25519","verdict":"deny","by":"sensitive list","rule":"~/.ssh/**","proc":"git","pid":4242,"op":"file-read-data"}
{"t":"2027-01-02T12:00:02.001Z","src":"proxy","kind":"net.connect","target":"registry.npmjs.org:443","verdict":"allow","by":"rule","rule":"network.allow registry.npmjs.org","origin":"preset:toolchain/node","conn":7}
{"t":"2027-01-02T12:00:02.950Z","src":"proxy","kind":"net.close","conn":7,"sent":1840,"received":52311,"ms":949}
{"t":"2027-01-02T12:00:03.100Z","src":"proxy","kind":"net.http","method":"GET","url":"http://example.com/a/b","query_bytes":31,"status":200,"sent":212,"received":1256,"ms":88,"verdict":"allow","by":"rule","rule":"network.allow example.com:80"}
```

- `kind` and `target` are the trace's own (`event.Event`), so a line can be given to
  `asbx policy explain KIND TARGET` as it is.
- `verdict` is what happened. `by`, `rule`, and `origin` are what `policy.Decide` names for that
  event. If `Decide` disagrees with what happened, the line carries `"differs": true`, and the run's
  report says how many lines do. That should never happen, and is worth knowing when it does.
- Kernel lines are the kernel's reports, one line each. The kernel merges repeats, so one line can
  stand for several operations. Proxy lines are exact.

### What the log never holds

File contents, program arguments, environment values, request or response headers and bodies, the
user name and password of a URL, and the query of a URL. A query often carries a token, so only its
length is logged (`query_bytes`). For `https`, the proxy sees a host and a port and nothing else,
and the log says exactly that. `asbx` does not open TLS connections to look inside (judgment: it
would need a certificate authority inside the sandbox, break clients that pin certificates, and
put every secret the agent sends into a file).

### Levels

`asbx run --log LEVEL`:

| Level | Kernel reports added | Compiled profile |
|-------|----------------------|------------------|
| `denied` (default) | none: every refusal, as today | unchanged, byte for byte |
| `actions` | allowed writes, deletions, renames, program starts, listening, and connections to loopback | `(with report)` on those allows only |
| `all` | every allowed operation, reads and metadata too | as `--report-allows` today |

At every level the log holds every refusal and every connection through the proxy, allowed or
denied. `--report-allows` stays and means `--log all`. `observe` always reports everything.
Whatever the kernel reports also goes into the trace, as it does today with `--report-allows`.

The default stays `denied` (judgment): more reports cost time and, worse, make the kernel drop
reports, refusals among them, and the refusals are what the policy tools live on. To verify, and to
write into `docs/policy-reference.md` as a table: wall time and heartbeats lost at each level, on
one fixed workload that reads and writes a few thousand files, median of five runs. With those
numbers the owner can change the default later.

### The reader

`asbx log [--follow] [--verdict allow|deny] [--kind KIND]... [--proc NAME] [--hosts] DIR|FILE`

- One line per entry: local time, verdict, kind, target with `~` for the home, program, and what
  decided. Denials stand out without colour being needed.
- `--hosts` prints one row per host: connections allowed and denied, bytes sent and received.
- `--follow` keeps printing as the file grows, until the footer arrives.
- It says so when the file has no footer, and when the footer reports lost heartbeats.
- Every string that came from the run (paths, hosts, URLs, program names) is printed with control
  characters and escape sequences made visible. A file name must not be able to move the cursor,
  clear the screen, or look like a second entry.

`asbx run` and `asbx observe` end with one more line: where the log is, how many entries it has,
and how many are denials.

## Threats the implementation must answer

This is a record the owner will trust, so each of these needs a test that fails when the defence is
removed.

| Threat | Required |
|--------|----------|
| The run changes the log: appends, truncates, deletes, renames, or replaces `access.jsonl` or `OUT` | Refused, in a live run. The file is the same afterwards apart from `asbx`'s own lines |
| The run forges or hides entries with crafted names: a path or host holding a newline, an escape sequence, quotes, a JSON fragment, or text shaped like a kernel report | One entry per operation, properly encoded in the file, and harmless in the reader's output |
| The run injects reports into the system log | To verify: the collector accepts only the kernel's Sandbox sender and a tag the run is never told. Show that the tag is in no variable, file, or argument the run can read, or write down the gap |
| A secret leaks into the log through a URL | The query and the user information never reach the file, in either of the proxy's paths |
| Logging weakens the sandbox | At the default level the compiled profile is identical to `main`'s. At no level does a report flag change a verdict: the conformance suite passes at every level |
| A killed or interrupted `asbx` loses the record | After SIGINT or SIGTERM the file has everything received and a footer. After SIGKILL it is valid JSON lines without a footer, and the reader says so |
| A flood of operations fills the disk or stalls the run | To verify and to bound: the writer never blocks the run, and the documents say how large a log at `all` gets for the measured workload |

## Work units

Each is one or more commits, with its tests.

1. **Time and order.** The collector keeps each report's time and order. The proxy stamps its own
   events, counts bytes, and keeps the method, the URL without query and user information, and
   the status of plain `http` requests. Where: `internal/backend/seatbelt`, `internal/netproxy`,
   `internal/event`.
2. **The writer.** The file, header, footer, flushing, signals, the write-failure rule, and the
   line at the end of a run. Where: a new package, and `cmd/asbx/session.go`.
3. **What decided.** `by`, `rule`, `origin`, and `differs`, from `policy.Decide`, computed once per
   distinct event.
4. **Levels.** `--log`, `--report-allows` as `all`, the profile at `actions`, and the measurement.
   The golden profiles for the default level must not change.
5. **The reader.** `asbx log`.
6. **The threats.** The tests of the table above, live where the table says live.
7. **Documents.** `docs/policy-reference.md` (the file, the levels with the measured table, what
   the log never holds, known gaps), `docs/design.md` (the CLI synopsis).

## Known gaps to write down

| Gap | Rating |
|-----|--------|
| For `https`, the log has the host, the time, and the byte counts, not the URL | Limit |
| At the default level, allowed file operations and allowed loopback connections are not logged | Limit; `--log actions` or `all` |
| The kernel can drop reports in bursts. The footer says how many heartbeats were lost; the proxy's lines are exact | Low |
| The arguments of programs are not recorded: the kernel reports the program's path only | Limit |
| A process that outlives the run is not logged after the run ends | Low |
| The log is not protected against the owner's own programs outside the sandbox: it is not signed | Not a hole |
| The log names files and hosts. It is mode 0600 and lives in `OUT` | Not a hole |

## Choices taken

1. **A new file beside the trace**, not a change to the trace. The other way: add times to the
   trace, which every policy tool would then have to read past.
2. **The default level reports what is reported today.** The other way: `actions` by default, which
   tells more and risks losing refusals under load. Decide with the measured table.
3. **No look inside TLS.** The other way is a project of its own.
4. **Queries are dropped, not masked.** The other way: keep parameter names. Names can be secrets
   too.
5. **The log cannot stop a run once it has started**, and a run does not start without it.
6. **The reader is a command of `asbx`**, so that escaping is done once and correctly, instead of
   leaving people to `cat` a file that holds names chosen by the agent.

## Where this plan is weakest

- How late `log stream` delivers a report is not measured, so "about a second" may not hold for
  kernel lines. Measure it and state the real number.
- Whether reporting allowed writes and program starts alone is cheap enough is the point of the
  measurement in unit 4; the plan does not know the answer.
- Kernel lines and proxy lines come from two clocks' worth of code. They are written in arrival
  order and each carries its own time; a reader that needs strict order sorts by `t`.
- Two pull requests are open against `main` (4 and 5) and touch `cmd/asbx/run.go`, `session.go`,
  and `docs/policy-reference.md`. This work starts from `main` and may have to be brought up to
  date when they merge.

## What was found

Each point marked "To verify" above, and each weak point, as checked while the plan was built.

- **The cost of each level.** Measured, and written into `docs/policy-reference.md` as a table: on
  the fake agent's reference script (2,822 operations), five runs a level taking turns, at a load
  average between 110 and 210, the medians were 2.21 s without the log, 2.25 s at `denied`, 2.02 s
  at `actions`, and 2.17 s at `all`, smaller than the spread between runs (1.85 to 2.94 s). No level
  lost a heartbeat in its median run; the worst was one lost at `actions`. The default stays
  `denied`, as planned; the numbers do not argue against `actions`.
- **Injected reports.** Checked. The collector takes only messages of process 0 from the Sandbox
  sender, and counts a report as the run's only when the tag is its whole last line, so a name
  that holds the tag does not do (those are counted as `foreign`); only the heartbeat's own process
  can beat. Tests: `TestIntegrationLogReportsCannotBeForged`,
  `TestIntegrationLogHeartbeatsCannotBeForged`, `TestIntegrationLogOtherRunsCannotInject`. The tag
  is in no variable or argument of the run, but it is in the profile file in `asbx`'s temporary
  directory, which observe mode can read, and so can a run whose policy allows reading that
  directory. That is written down as a gap that is not a hole: knowing the tag lets a run do
  nothing more than the tests above show. Found since: the kernel cuts a report at 1,011
  characters, and the tag with it; see the gap about long paths in `docs/policy-reference.md`.
- **A flood.** Checked and bounded. The writer never waits on the disk
  (`TestWriterIsBoundedAndNeverWaits` holds a write stuck in a pipe); at most 64 MiB wait in memory
  and the file stops at 1 GiB, with what is left out counted. A log at `all` for the reference
  script is 1.66 MB for 4,871 entries, about 340 bytes an entry. A flood of 20,000 refused reads
  took 5.1 to 6.4 s with the log and without, made a 4.6 MB log at the default level, and lost about
  3% of the reports to the kernel, which the footer reported as lost heartbeats. An entry keeps at
  most a stated length of each name the run chose, so one operation cannot make a giant entry.
- **How late the kernel's reports arrive.** Measured: 0.2 to 0.9 ms after the kernel's time (medians
  of the runs), at most 61 ms, not "about a second". The footer gives both for each run.
- **Whether `actions` is cheap enough.** Measured with the cost of each level above: on that
  machine, yes.
- **Two clocks.** Lines are written in the order they arrive, each with its own time. On the
  measured runs kernel lines arrived within a millisecond or so; a reader that needs strict order
  sorts by `t`.
- **Pull requests 4 and 5.** Merged into `main` while this work went on, and merged into this
  branch with one conflict in `cmd/asbx/session.go`, kept from both sides.
