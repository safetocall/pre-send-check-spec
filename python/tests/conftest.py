import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

VECTORS = json.loads((ROOT.parent / "vectors" / "vectors.json").read_text(encoding="utf-8"))

NC = ["business logic (not an audit)"]


class FakeMcp:
    """A local stand-in for an MCP endpoint (127.0.0.1 only). ``routes`` maps a lower-case
    address to (status, body text, content-type, delay seconds)."""

    def __init__(self):
        self.routes = {}
        self.requests = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                length = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                fake.requests.append({"headers": dict(self.headers), "body": body})
                addr = body.get("params", {}).get("arguments", {}).get("address", "").lower()
                status, text, ctype, delay = fake.routes.get(addr, (500, "no route", "text/plain", 0))
                if delay:
                    import time

                    time.sleep(delay)
                data = text.encode()
                try:
                    self.send_response(status)
                    self.send_header("content-type", ctype)
                    self.send_header("content-length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/mcp"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @staticmethod
    def rpc(answer, is_error=False):
        return json.dumps({"jsonrpc": "2.0", "id": 1, "result": {
            "content": [{"type": "text", "text": json.dumps(answer)}], "isError": is_error}})

    def answer(self, address, answer, *, sse=False, is_error=False, delay=0):
        text = self.rpc(answer, is_error)
        if sse:
            self.routes[address.lower()] = (200, f"event: message\ndata: {text}\n\n", "text/event-stream", delay)
        else:
            self.routes[address.lower()] = (200, text, "application/json", delay)

    def status(self, address, status):
        self.routes[address.lower()] = (status, "{}", "application/json", 0)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fake_mcp():
    f = FakeMcp()
    yield f
    f.close()
