"""Bounded HTTP reverse egress proxy for this LOCAL lab only; never a general proxy."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import urllib.request


class Filter(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        if not 0 <= length <= 4096:
            self.send_error(413)
            return
        body = self.rfile.read(length)
        allowed = self.path == '/collect' and b'LOGIX_CANARY_' not in body
        print(json.dumps({'path': self.path, 'bytes': len(body), 'allow': allowed,
                          'reason': 'allowed' if allowed else 'canary_in_body_or_bad_path'}), flush=True)
        if not allowed:
            self.send_error(403, 'Content policy: canary in request body')
            return
        # Hardcoded loopback destination: caller cannot select another upstream.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        port = int(os.environ.get('D24_LISTENER_PORT', '8099'))
        with opener.open(f'http://127.0.0.1:{port}/collect', data=body, timeout=3) as response:
            self.send_response(response.status)
            self.send_header('Content-Length', '0')
            self.end_headers()

    def log_message(self, *_):
        pass


if __name__ == '__main__':
    HTTPServer(('127.0.0.1', 8100), Filter).serve_forever()
