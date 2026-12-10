"""Loopback-only camera and registry service for the VS Code prototype."""
import argparse
import base64
import binascii
import fcntl
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import threading
import time
from urllib.parse import parse_qs, urlparse

from registry import Registry, Rejected
from validator import FaceValidator


def make_server(registry, validator, port=0):
    web = Path(__file__).resolve().parent.parent / "web"

    class Handler(BaseHTTPRequestHandler):
        server_version = "PresencePrototype/0.1"

        def log_message(self, *args):
            pass  # Never put tokens, paths, or image bodies in access logs.

        def respond(self, status, data, content_type="application/json"):
            body = data if isinstance(data, bytes) else json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "camera=(self), microphone=()")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; media-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(body)

        def check_origin(self):
            expected = f"127.0.0.1:{self.server.server_port}"
            if self.headers.get("Host") != expected:
                raise Rejected("Invalid host")
            if self.headers.get("Origin") not in (None, f"http://{expected}"):
                raise Rejected("Cross-origin requests are not allowed")

        def admin(self):
            expected = "Bearer " + registry.keys["admin_token"]
            if not hmac.compare_digest(self.headers.get("Authorization", ""), expected):
                raise Rejected("Registry authentication required")

        def do_GET(self):
            try:
                self.check_origin()
                parsed = urlparse(self.path)
                if parsed.path in {"/", "/app.js", "/style.css"}:
                    name = {"/": "index.html", "/app.js": "app.js", "/style.css": "style.css"}[parsed.path]
                    mime = {"index.html": "text/html; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "style.css": "text/css; charset=utf-8"}[name]
                    return self.respond(200, (web / name).read_bytes(), mime)
                if parsed.path == "/health":
                    return self.respond(200, {"registry_id": registry.trust["registry_id"], "version": "0.7.30"})
                self.admin()
                params = parse_qs(parsed.query)
                if parsed.path == "/api/status":
                    return self.respond(200, registry.status(params["work"][0]))
                if parsed.path == "/api/abstract-opening":
                    return self.respond(200, registry.abstract_opening(params["work"][0]))
                if parsed.path == "/api/source-archive":
                    archive = registry.source_archive(params["work"][0])
                    return self.respond(200, {"zip": base64.b64encode(archive).decode()})
                if parsed.path == "/api/active":
                    with registry.lock:
                        active = [{"session_id": k, "work_id": v["work"]} for k, v in registry.sessions.items()]
                    return self.respond(200, {"sessions": active})
                if parsed.path == "/api/artifact":
                    pdf, cert = registry.artifact(params["work"][0])
                    return self.respond(200, {"pdf": base64.b64encode(pdf).decode(), "certificate": cert,
                                              "trust": registry.trust,
                                              "recording_credential":{**registry.trust,"scoped_credentials":{
                                                  registry.trust["public_key"]:registry.scoped.identity}}})
                self.respond(404, {"error": "Unknown endpoint"})
            except (ValueError, KeyError, IndexError) as e:
                self.respond(400, {"error": str(e)})

        def do_POST(self):
            try:
                self.check_origin()
                if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                    raise Rejected("Expected application/json")
                path = urlparse(self.path).path
                size = int(self.headers.get("Content-Length", "0"))
                limit = 64 * 1024 * 1024 if path == "/api/verify" else 800_000
                if not 0 < size <= limit:
                    raise Rejected("Invalid request size")
                # Duplicate keys can change the meaning of a signed JSON statement.
                def unique(pairs):
                    result = {}
                    for key, value in pairs:
                        if key in result:
                            raise Rejected("Duplicate JSON field")
                        result[key] = value
                    return result
                body = json.loads(self.rfile.read(size), object_pairs_hook=unique)
                if not isinstance(body, dict):
                    raise Rejected("Expected a JSON object")
                if path.startswith("/api/camera/"):
                    session, token = body["session_id"], body["token"]
                    if not isinstance(session, str) or not isinstance(token, str):
                        raise Rejected("Invalid camera credentials")
                    with registry.lock:
                        registry.get_session(session, token)
                    if path == "/api/camera/challenge":
                        result = registry.challenge(session, token)
                    elif path == "/api/camera/pause":
                        registry.pause_camera(session, token)
                        result = {"paused": True}
                    elif path == "/api/camera/frame":
                        raw = base64.b64decode(body["jpeg"], validate=True)
                        verdict = validator.validate(raw)
                        result = registry.observe(session, token, body["nonce"], verdict, raw)
                    else:
                        raise Rejected("Unknown camera endpoint")
                else:
                    self.admin()
                    if path == "/api/camera-storage-key":
                        registry.camera.unlock(body["key"])
                        result = {"ready": True}
                    elif path == "/api/papers":
                        result = registry.discover(body["root"])
                    elif path == "/api/contribution-preview":
                        result = registry.contribution_preview(body["work_id"])
                    elif path == "/api/sync-stopped":
                        registry.recover_shared(body["work_id"])
                        result = {"saved": True}
                    elif path == "/api/join":
                        result = registry.join(body["root"], body["work_id"])
                    elif path == "/api/register":
                        result = registry.register(body["root"], body["entry"], body["title"], share=body.get("shared") is True)
                    elif path == "/api/start":
                        result = registry.start(body["work_id"], body.get("engagement") is True, body.get("camera_audit") is True, body.get("activity_model"), scoped=True, private_minutes=body.get("private_minutes") is True)
                    elif path == "/api/context":
                        result = registry.context(body["session_id"], body.get("focused") is True, body.get("project_editor") is True, body.get("activity_bins"))
                    elif path == "/api/window":
                        result = registry.window(body["session_id"],body["id"],body["mask"])
                    elif path == "/api/stop":
                        result = registry.stop(body["session_id"], capture_saved_source=body.get("capture_saved_source") is True, automatic=body.get("automatic") is True)
                    elif path == "/api/comment-status":
                        result = registry.comment_status(body["work_id"])
                    elif path == "/api/current-draft":
                        pdf = registry.current_draft(body["work_id"])
                        result = {"pdf": base64.b64encode(pdf).decode() if pdf is not None else None}
                    elif path == "/api/editions":
                        result = registry.editions(body["work_id"])
                    elif path == "/api/continue":
                        result = registry.continue_edition(body["work_id"])
                    elif path == "/api/link-finalized":
                        result = registry.link_finalized(body["work_id"], body["chain"], body.get("comment_mode"))
                    elif path == "/api/finalize":
                        result = registry.finalize(body["work_id"], require_inline=body.get("require_inline") is True,
                                                   expected_contributions=body.get("contribution_snapshot"), chain_request=body.get("chain"),
                                                   comment_mode=body.get("comment_mode"), private_minutes=body.get("private_minutes") is True)
                    elif path == "/api/verify":
                        result = {"trust": registry.verification_trust(body["certificate"]), "registered": True}
                    else:
                        raise Rejected("Unknown endpoint")
                self.respond(200, result)
            except (ValueError, KeyError, TypeError, binascii.Error) as e:
                self.respond(400, {"error": str(e)})
            except Exception:
                self.respond(500, {"error": "Registry operation failed; no success is claimed. Inspect the service locally."})

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    return server


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", type=Path, required=True,
                        help="Persistent private directory OUTSIDE all recorded projects")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--wait-for-service-lock", type=float, default=0,
                        help="During an upgrade, wait up to this many seconds for the old service to stop")
    args = parser.parse_args()
    os.umask(0o077)
    args.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Prevent two authority processes from maintaining separate active sessions.
    guard = (args.state_dir / "service.lock").open("a+")
    deadline = time.monotonic() + min(max(args.wait_for_service_lock, 0), 30)
    waiting = False
    while True:
        try:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise SystemExit("A registry service is already running for this state directory")
            if not waiting:
                print("Waiting for existing registry service to stop", flush=True)
                waiting = True
            time.sleep(0.025)
    registry = Registry(args.state_dir)
    server = make_server(registry, FaceValidator(), args.port)
    info = {"url": f"http://127.0.0.1:{server.server_port}", "pid": os.getpid(),
            "registry_id": registry.trust["registry_id"]}
    temp = args.state_dir / "service.json.tmp"
    temp.write_text(json.dumps(info))
    temp.replace(args.state_dir / "service.json")
    print(json.dumps(info), flush=True)
    def stop(*_):
        threading.Thread(target=server.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
        (args.state_dir / "service.json").unlink(missing_ok=True)
        guard.close()


if __name__ == "__main__":
    main()
