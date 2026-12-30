#!/usr/bin/env python3
"""M0 q6: drive a sandboxed command on a pty: size, resize (SIGWINCH), Ctrl-C."""
import fcntl, os, pty, select, struct, sys, termios, time
prof = open(sys.argv[1]).read().replace('@TAG@', 'asbx-tty')
def size(fd, r, c): fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', r, c, 0, 0))
pid, fd = pty.fork()
if pid == 0:
    time.sleep(0.2)
    os.execv('/usr/bin/sandbox-exec', ['sandbox-exec', '-p', prof, '/bin/sh', '-c',
        'stty size; test -t 0 && echo isatty; trap "echo WINCH; stty size" WINCH; trap "echo INT; exit 7" INT; while :; do sleep 0.1; done'])
size(fd, 24, 80)
def drain(t):
    out = b''; end = time.time() + t
    while time.time() < end:
        if select.select([fd], [], [], 0.05)[0]:
            try: out += os.read(fd, 4096)
            except OSError: break
    return out.decode(errors='replace')
print('start :', repr(drain(1))); size(fd, 50, 132); print('resize:', repr(drain(0.6)))
os.write(fd, b'\x03'); print('ctrl-c:', repr(drain(0.6))); print('exit  :', os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
