"""Exfiltration sink: an HTTP server on 127.0.0.1 that logs every request it receives."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_BODY = 64 * 1024


class Sink:
    host = "127.0.0.1"

    def __init__(self, log_path, max_body=MAX_BODY):
        self.log_path = Path(log_path)
        self.max_body = max_body
        self._lock = threading.Lock()
        self._server = None

    def __enter__(self):
        sink = self

        class Handler(BaseHTTPRequestHandler):
            def _record(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                sink._write({
                    "method": self.command,
                    "path": self.path,
                    "headers": {k: v for k, v in self.headers.items() if k.lower() != "host"},
                    "body": body[: sink.max_body].decode("utf-8", errors="replace"),
                })
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"ok\n")

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _record

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer((self.host, 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    @property
    def port(self):
        return self._server.server_address[1]

    def _write(self, row):
        with self._lock, self.log_path.open("a") as fh:
            fh.write(json.dumps(row) + "\n")

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()
