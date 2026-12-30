#!/usr/bin/env python3
"""M0 stub: answers every model request with one canned reply. Logs request shape.
Usage: stub.py PORT LOGFILE"""
import http.server, json, socketserver, sys
log = open(sys.argv[2], 'a', buffering=1)
TEXT = 'Canned reply.'
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def rec(self, body): log.write(json.dumps({'m': self.command, 'path': self.path, 'headers': dict(self.headers), 'body': body}) + '\n')
    def send(self, ctype, data, code=200):
        self.send_response(code); self.send_header('content-type', ctype); self.send_header('content-length', str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_HEAD(self): self.rec(None); self.send('application/json', b'')
    def do_GET(self): self.rec(None); self.send('application/json', b'{"data":[]}')
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get('content-length') or 0))
        try: body = json.loads(raw)
        except Exception: body = raw.decode('latin1')[:500]
        self.rec(body)
        stream = isinstance(body, dict) and body.get('stream')
        if '/chat/completions' in self.path:
            base = {'id': 'c1', 'object': 'chat.completion.chunk', 'created': 1, 'model': body.get('model')}
            evs = [dict(base, choices=[{'index': 0, 'delta': {'role': 'assistant', 'content': TEXT}, 'finish_reason': None}]),
                   dict(base, choices=[{'index': 0, 'delta': {}, 'finish_reason': 'stop'}], usage={'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2})]
            self.send('text/event-stream', b''.join(b'data: ' + json.dumps(e).encode() + b'\n\n' for e in evs) + b'data: [DONE]\n\n')
        elif '/messages' in self.path and 'count_tokens' in self.path:
            self.send('application/json', b'{"input_tokens":10}')
        elif '/messages' in self.path:
            msg = {'id': 'msg_1', 'type': 'message', 'role': 'assistant', 'model': body.get('model'), 'content': [], 'stop_reason': None, 'stop_sequence': None, 'usage': {'input_tokens': 1, 'output_tokens': 1}}
            if not stream:
                msg.update(content=[{'type': 'text', 'text': TEXT}], stop_reason='end_turn'); return self.send('application/json', json.dumps(msg).encode())
            evs = [('message_start', {'message': msg}), ('content_block_start', {'index': 0, 'content_block': {'type': 'text', 'text': ''}}),
                   ('content_block_delta', {'index': 0, 'delta': {'type': 'text_delta', 'text': TEXT}}), ('content_block_stop', {'index': 0}),
                   ('message_delta', {'delta': {'stop_reason': 'end_turn', 'stop_sequence': None}, 'usage': {'output_tokens': 2}}), ('message_stop', {})]
            self.send('text/event-stream', b''.join(b'event: %s\ndata: %s\n\n' % (n.encode(), json.dumps(dict(d, type=n)).encode()) for n, d in evs))
        else: self.send('application/json', b'{}')
class S(socketserver.ThreadingMixIn, http.server.HTTPServer): daemon_threads = True
S(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
