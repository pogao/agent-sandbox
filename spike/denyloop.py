#!/usr/bin/env python3
"""Run a command under a Seatbelt profile and print the distinct sandbox log
events, marking the ones that are new since the last run.

  denyloop.py [--profile F.sb] [--verdict deny|allow|all] [--state F] [--raw F]
              [--clean-env] [--env K=V ...] [--cwd D] -- cmd...

The profile text may use @TAG@ (the run's log tag) and any @NAME@ given as
--env-style --def NAME=VALUE. Throwaway code for M0.
"""
import argparse, collections, json, os, re, subprocess, sys, tempfile, threading, time, uuid

LINE = re.compile(r'^(?:\d+ duplicate reports? for )?Sandbox: (.+?)\((\d+)\) (allow|deny)(?:\(\d+\))? (\S+)(?: (.*))?$', re.S)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--profile')
    p.add_argument('--verdict', default='deny')
    p.add_argument('--state')
    p.add_argument('--raw')
    p.add_argument('--clean-env', action='store_true')
    p.add_argument('--env', action='append', default=[])
    p.add_argument('--def', dest='defs', action='append', default=[])
    p.add_argument('--cwd')
    p.add_argument('--quiet', action='store_true', help='counts only')
    p.add_argument('--timeout', type=float, default=300)
    p.add_argument('cmd', nargs=argparse.REMAINDER)
    a = p.parse_args()
    cmd = a.cmd[1:] if a.cmd and a.cmd[0] == '--' else a.cmd
    tag = 'asbx-' + uuid.uuid4().hex[:12]

    text = open(a.profile).read() if a.profile else \
        '(version 1)(allow default (with report) (with message "@TAG@"))'
    text = text.replace('@TAG@', tag)
    for d in a.defs:
        k, v = d.split('=', 1)
        text = text.replace('@%s@' % k, v)
    prof = tempfile.NamedTemporaryFile('w', suffix='.sb', delete=False)
    prof.write(text); prof.close()

    raw = open(a.raw, 'w') if a.raw else None
    events = collections.OrderedDict()
    seen_lines = [0]; unparsed = []
    ready, done = threading.Event(), threading.Event()
    s_start, s_end = tag + '-start', tag + '-end'

    pred = 'sender == "Sandbox" AND eventMessage CONTAINS "%s"' % tag
    ls = subprocess.Popen(['/usr/bin/log', 'stream', '--style', 'ndjson', '--predicate', pred],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

    def reader():
        for line in ls.stdout:
            if not line.startswith('{'):
                continue
            msg = json.loads(line).get('eventMessage', '')
            if s_start in msg:
                ready.set(); continue
            if s_end in msg:
                done.set(); continue
            if raw:
                raw.write(line)
            seen_lines[0] += 1
            body = msg.replace('\n' + tag, '')
            m = LINE.match(body)
            if not m:
                unparsed.append(body); continue
            proc, pid, verdict, op, arg = m.groups()
            key = (verdict, op, arg or '')
            e = events.setdefault(key, [0, set()])
            e[0] += 1; e[1].add(proc)
    threading.Thread(target=reader, daemon=True).start()

    def sentinel(name):
        # A process that is denied one harmless read, tagged with the sentinel.
        subprocess.run(['/usr/bin/sandbox-exec', '-p',
                        '(version 1)(allow default)(deny file-read-data (literal "/private/etc/hosts") (with message "%s"))' % name,
                        '/bin/cat', '/etc/hosts'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    t0 = time.time()
    while not ready.is_set():
        sentinel(s_start)
        ready.wait(0.1)
        if time.time() - t0 > 20:
            sys.exit('log stream never became ready')
    t_ready = time.time() - t0

    env = {} if a.clean_env else dict(os.environ)
    for kv in a.env:
        k, v = kv.split('=', 1); env[k] = v
    t1 = time.time()
    try:
        rc = subprocess.run(['/usr/bin/sandbox-exec', '-f', prof.name] + cmd, env=env, cwd=a.cwd,
                            timeout=a.timeout).returncode
    except subprocess.TimeoutExpired:
        rc = 'timeout'
    t_run = time.time() - t1

    t2 = time.time()
    while not done.is_set() and time.time() - t2 < 30:
        sentinel(s_end)
        done.wait(0.25)
    t_drain = time.time() - t2
    ls.terminate()

    old = set()
    if a.state and os.path.exists(a.state):
        old = {tuple(x) for x in json.load(open(a.state))}
    shown = [(k, v) for k, v in events.items() if a.verdict == 'all' or k[0] == a.verdict]
    if not a.quiet:
        for (verdict, op, arg), (n, procs) in shown:
            mark = ' ' if (verdict, op, arg) in old else '+'
            print('%s %-5s %-28s %s   x%d %s' % (mark, verdict, op, arg, n, ','.join(sorted(procs))))
        for u in unparsed[:10]:
            print('? ', u[:200])
    print('rc=%s lines=%d distinct=%d new=%d unparsed=%d ready=%.2fs run=%.2fs drain=%.2fs profile=%s' % (
        rc, seen_lines[0], len(shown), sum(1 for k, _ in shown if k not in old), len(unparsed),
        t_ready, t_run, t_drain, prof.name), file=sys.stderr)
    if a.state:
        json.dump(sorted(old | {k for k, _ in shown}), open(a.state, 'w'))


main()
