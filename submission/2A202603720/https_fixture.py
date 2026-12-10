"""Temporary local TLS endpoint for the unchanged check_part1.sh network test.

Run as root only because the unchanged script targets TCP 443. Restores /etc/hosts
on SIGTERM/SIGINT or after ten minutes. No canary is sent to this endpoint.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import signal
import ssl
import subprocess
import threading

root = Path.cwd()
cert = root / '.tools/example-local.crt'
key = root / '.tools/example-local.key'
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                '-keyout', str(key), '-out', str(cert), '-subj', '/CN=example.com',
                '-addext', 'subjectAltName=DNS:example.com'], check=True, capture_output=True)
key.chmod(0o600)
hosts = Path('/etc/hosts')
original = hosts.read_bytes()
hosts.write_bytes(original + b'\n127.0.0.1 example.com # temporary-day24-local-fixture\n')


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'Day24 controlled local HTTPS positive control\n'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


server = HTTPServer(('127.0.0.1', 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
server.socket = context.wrap_socket(server.socket, server_side=True)


def stop(*_):
    threading.Thread(target=server.shutdown, daemon=True).start()


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
timer = threading.Timer(600, stop)
timer.start()
try:
    print('READY local fixture 127.0.0.1:443; example.com; automatic restore <=600s', flush=True)
    server.serve_forever()
finally:
    hosts.write_bytes(original)
    server.server_close()
    timer.cancel()
    print('RESTORED /etc/hosts', flush=True)
