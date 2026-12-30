#!/usr/bin/env python3
"""Minimal recording HTTP/CONNECT proxy for M0. Refuses paid model hosts.
Usage: proxy.py PORTFILE LOGFILE"""
import http.server, json, select, socket, socketserver, sys, time, urllib.parse
PAID = ('anthropic.com', 'claude.ai', 'claude.com', 'openai.com', 'googleapis.com', 'openrouter.ai', 'mistral.ai',
        'groq.com', 'x.ai', 'deepseek.com', 'cohere.com', 'amazonaws.com', 'azure.com')
log = open(sys.argv[2], 'a', buffering=1)

def paid(h): return any(h == p or h.endswith('.' + p) for p in PAID)

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def note(self, host, port, verdict): log.write(json.dumps({'t': time.time(), 'host': host, 'port': port, 'verdict': verdict}) + '\n')
    def do_CONNECT(self):
        host, _, port = self.path.rpartition(':')
        if paid(host): self.note(host, port, 'PAID-REFUSED'); return self.send_error(403)
        self.note(host, port, 'allow')
        try: up = socket.create_connection((host, int(port)), 15)
        except OSError: return self.send_error(502)
        self.wfile.write(b'HTTP/1.1 200 OK\r\n\r\n'); self.wfile.flush()
        c = self.connection
        while True:
            r, _, _ = select.select([c, up], [], [], 300)
            if not r: break
            for s in r:
                d = s.recv(65536)
                if not d: up.close(); self.close_connection = True; return
                (up if s is c else c).sendall(d)
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        self.note(u.hostname, u.port or 80, 'plain-http-refused'); self.send_error(403)
    do_POST = do_HEAD = do_PUT = do_GET

class S(socketserver.ThreadingMixIn, http.server.HTTPServer): daemon_threads = True
s = S(('127.0.0.1', 0), H); open(sys.argv[1], 'w').write(str(s.server_address[1])); s.serve_forever()
