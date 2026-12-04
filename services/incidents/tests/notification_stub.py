"""A stand-in for the Notification service: a real HTTP server on a free local port.

Used by the tests and the profiling scripts so that the Incident service makes REAL
HTTP calls (``ServiceClient`` -> ``requests``), like in Docker Compose::

    with notification_stub("ok") as stub:        # answers 201, like the real service
        app.config["SERVICE_URLS"] = {"notifications": stub.url}
        ...
    stub.received                                # the JSON bodies it received
    stub.tokens                                  # the Authorization header of each call

Modes:

* ``"ok"``     answers ``201`` with a success body
* ``"error"``  answers ``500`` (the service is broken)
* ``"bad"``    answers ``400`` (the request was refused: the caller's mistake)
* ``"hang"``   waits ``hang_seconds`` before answering (the service is overloaded / stuck)
* ``"down"``   nothing listens on the port (the container is stopped)

``stub.mode`` can be changed while it runs (e.g. the service comes back up), except
from or to ``"down"``.
"""

import json
import socket
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATUS = {"ok": 201, "error": 500, "bad": 400, "hang": 201}


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        stub = self.server.stub
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)) or 0)
        stub.received.append(json.loads(body or b"{}"))
        stub.tokens.append(self.headers.get("Authorization"))
        if stub.mode == "hang":
            stub.released.wait(stub.hang_seconds)
        status = STATUS.get(stub.mode, 201)
        answer = ({"status": "success", "data": {"notification_id": len(stub.received)}} if status < 400
                  else {"status": "error", "message": f"Notification service answered {status}"})
        payload = json.dumps(answer).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except OSError:              # the caller gave up (timeout) and closed the connection
            pass

    def log_message(self, *args):    # keep the test and profiling output clean
        pass


class NotificationStub:
    def __init__(self, mode, hang_seconds):
        self.mode = mode
        self.hang_seconds = hang_seconds
        self.received = []
        self.tokens = []
        self.released = threading.Event()
        self.url = None


def _free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@contextmanager
def notification_stub(mode="ok", hang_seconds=5):
    """Run the stub for the duration of the ``with`` block (see the module description)."""
    stub = NotificationStub(mode, hang_seconds)
    if mode == "down":
        stub.url = f"http://127.0.0.1:{_free_port()}"       # nothing listens there
        yield stub
        return
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    server.stub = stub
    stub.url = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield stub
    finally:
        stub.released.set()              # let hanging requests finish
        server.shutdown()
        server.server_close()
