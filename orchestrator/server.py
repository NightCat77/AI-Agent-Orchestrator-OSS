"""Loopback-only HTTP API. No CORS, shell endpoints, arbitrary downloads or remote binding."""
from __future__ import annotations
import hmac
import ipaddress
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

MAX_BODY = 32_768
STATIC = Path(__file__).parent / "static"


class Application:
    def __init__(self, engine):
        self.engine = engine
        self.csrf = secrets.token_urlsafe(32)
        self.guard = threading.Lock()
        self.workers = {}
        self.errors = {}

    def start(self, mission_id, accept_git_change=False):
        missions = self.engine.snapshot()["missions"]
        if not any(m["id"] == mission_id for m in missions):
            raise ValueError("Unknown mission")
        with self.guard:
            if any(t.is_alive() for t in self.workers.values()):
                raise RuntimeError("A mission is already running; stop or wait before starting another")
            self.errors.pop(mission_id, None)
            def work():
                try:
                    self.engine.run(mission_id, accept_git_change=accept_git_change)
                except Exception as exc:
                    # Do not expose exception text: provider errors can contain credentials.
                    self.errors[mission_id] = type(exc).__name__ + ": runner stopped; inspect mission history"
            thread = threading.Thread(target=work, name="mission-" + mission_id, daemon=True)
            self.workers[mission_id] = thread
            thread.start()


def make_server(engine, host="127.0.0.1", port=8765):
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("Only loopback binding is supported")
    app = Application(engine)

    class Handler(BaseHTTPRequestHandler):
        server_version = "Orchestrator"

        def log_message(self, *_args):
            pass  # Never log mission input, headers or credentials.

        def respond(self, status, value, content_type="application/json; charset=utf-8"):
            data = json.dumps(value, ensure_ascii=False).encode() if not isinstance(value, bytes) else value
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            self.end_headers()
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass  # Browser navigation can cancel an otherwise valid response.

        def trusted(self):
            if not ipaddress.ip_address(self.client_address[0]).is_loopback:
                return False
            expected = {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}
            if self.headers.get("Host") not in expected:
                return False
            origin = self.headers.get("Origin")
            if origin and origin not in {"http://" + h for h in expected}:
                return False
            if self.headers.get("Sec-Fetch-Site") == "cross-site":
                return False
            return True

        def do_GET(self):
            if not self.trusted():
                return self.respond(403, {"error": "Untrusted origin or host"})
            path = urlsplit(self.path).path
            if path == "/api/session":
                return self.respond(200, {"csrf_token": app.csrf})
            if path == "/api/state":
                state = app.engine.snapshot()
                state["runner_errors"] = dict(app.errors)
                return self.respond(200, state)
            files = {"/": ("index.html", "text/html; charset=utf-8"),
                     "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                     "/style.css": ("style.css", "text/css; charset=utf-8"),
                     "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
                     "/static/style.css": ("style.css", "text/css; charset=utf-8")}
            if path not in files:
                return self.respond(404, {"error": "Not found"})
            name, mime = files[path]
            try:
                return self.respond(200, (STATIC / name).read_bytes(), mime)
            except OSError:
                return self.respond(503, {"error": "Dashboard assets unavailable"})

        def do_POST(self):
            if not self.trusted() or not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), app.csrf):
                return self.respond(403, {"error": "Invalid origin or CSRF token"})
            if self.headers.get("Transfer-Encoding"):
                return self.respond(400, {"error": "Transfer encoding unsupported"})
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if size < 0 or size > MAX_BODY:
                    return self.respond(413, {"error": "Request too large"})
                if self.headers.get_content_type() != "application/json":
                    return self.respond(415, {"error": "JSON required"})
                body = json.loads(self.rfile.read(size))
                if not isinstance(body, dict):
                    raise ValueError("JSON object required")
                path = urlsplit(self.path).path
                if path == "/api/missions":
                    goal = body.get("goal")
                    if not isinstance(goal, str) or not 3 <= len(goal.strip()) <= 4000:
                        raise ValueError("Goal must contain 3–4000 characters")
                    return self.respond(201, app.engine.create_mission(goal.strip(), mode=body.get('mode', 'audit')))
                parts = path.strip("/").split("/")
                if len(parts) != 4 or parts[:2] != ["api", "missions"]:
                    return self.respond(404, {"error": "Not found"})
                mission_id, action = parts[2:]
                if action == "stop":
                    app.engine.stop(mission_id)
                elif action in ("run", "resume"):
                    accept = body.get("accept_git_change", False)
                    if not isinstance(accept, bool):
                        raise ValueError("accept_git_change must be boolean")
                    app.start(mission_id, accept_git_change=accept)
                else:
                    return self.respond(404, {"error": "Unknown action"})
                return self.respond(202, {"mission_id": mission_id, "action": action, "accepted": True})
            except (ValueError, KeyError, TypeError):
                return self.respond(400, {"error": "Invalid request or unknown mission"})
            except RuntimeError:
                return self.respond(409, {"error": "Runner is busy or mission state prevents this action"})
            except Exception:
                return self.respond(500, {"error": "Operation failed; inspect persisted mission history"})

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    server.app = app
    return server
