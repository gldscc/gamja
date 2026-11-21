#!/usr/bin/env python3
"""Test-only discovery/JWKS fixture. No private key, JWT, users or token endpoint here."""
import argparse
import http.server
import pathlib

class Server(http.server.HTTPServer):
    request_queue_size = 4
    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(3)
        return connection, address

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass
    def do_GET(self):
        names = {'/.well-known/openid-configuration': 'discovery.json', '/jwks': 'jwks.json'}
        name = names.get(self.path)
        if name is None:
            self.send_error(404)
            return
        data = (self.server.directory / name).read_bytes()
        if len(data) > 65536:
            self.send_error(500)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--directory', type=pathlib.Path, required=True)
    args = parser.parse_args()
    server = Server(('127.0.0.1', 19090), Handler)
    server.directory = args.directory
    server.serve_forever(poll_interval=.25)
