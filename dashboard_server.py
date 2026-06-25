import argparse
import json
import mimetypes
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import dashboard_backend as backend


def parse_args():
    parser = argparse.ArgumentParser(
        description="Serve the College Network IDS dashboard and its lightweight JSON API."
    )
    parser.add_argument("--host", default="0.0.0.0", help="Address to bind.")
    parser.add_argument("--port", type=int, default=8787, help="Port to listen on.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Repository root that contains logs, telemetry, and dashboard assets.",
    )
    parser.add_argument(
        "--stream-interval",
        type=float,
        default=2.0,
        help="Seconds between SSE checks.",
    )
    return parser.parse_args()


def json_response(handler, payload, status=HTTPStatus.OK):
    try:
        body = json.dumps(payload).encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Cache-Control", "no-store")
        handler.end_headers()
        handler.wfile.write(body)
    except BrokenPipeError:
        pass


def parse_int(query, key, default):
    try:
        return int(query.get(key, [default])[0])
    except (TypeError, ValueError):
        return default


def parse_str(query, key, default=""):
    return query.get(key, [default])[0]


def build_handler(root, stream_interval):
    static_dir = root / "dashboard"

    class DashboardHandler(BaseHTTPRequestHandler):
        server_version = "CollegeIDSDashboard/1.0"

        def log_message(self, format, *args):
            return

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path.startswith("/api/"):
                self.serve_api(parsed)
                return
            self.serve_static(parsed.path)

        def serve_api(self, parsed):
            query = parse_qs(parsed.query)
            path = parsed.path

            if path == "/api/summary":
                json_response(self, backend.build_summary(root))
                return
            if path == "/api/topology":
                json_response(self, backend.build_topology(root))
                return
            if path == "/api/nodes":
                json_response(self, backend.build_nodes(root))
                return
            if path == "/api/events":
                json_response(
                    self,
                    backend.build_events(
                        root,
                        limit=parse_int(query, "limit", 100),
                        node_name=parse_str(query, "node"),
                        department=parse_str(query, "department"),
                    ),
                )
                return
            if path == "/api/alerts":
                json_response(self, backend.build_alerts(root, limit=parse_int(query, "limit", 20)))
                return
            if path == "/api/timeseries":
                json_response(
                    self,
                    backend.build_timeseries(
                        root,
                        window=parse_str(query, "window", "30m"),
                        node_name=parse_str(query, "node"),
                        department=parse_str(query, "department"),
                        max_points=parse_int(query, "points", 120),
                    ),
                )
                return
            if path == "/api/model-metadata":
                json_response(self, backend.build_model_metadata(root))
                return
            if path == "/api/raw/latest":
                json_response(self, backend.build_raw_latest(root))
                return
            if path == "/api/manifests":
                json_response(self, backend.load_run_manifests(root))
                return
            if path == "/api/attack-detection":
                json_response(
                    self,
                    backend.build_attack_detection(
                        root,
                        limit=parse_int(query, "limit", 30),
                    ),
                )
                return
            if path == "/api/snapshot":
                json_response(self, backend.build_snapshot(root))
                return
            if path == "/api/stream":
                self.serve_stream()
                return

            json_response(self, {"error": f"Unknown endpoint: {path}"}, status=HTTPStatus.NOT_FOUND)

        def serve_stream(self):
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            last_token = None
            while True:
                snapshot = backend.build_snapshot(root)
                summary = snapshot["summary"]
                token = json.dumps(
                    {
                        "event_count": summary.get("event_count", 0),
                        "last_update": summary.get("last_update", ""),
                        "highest_risk_band": summary.get("highest_risk_band", "Low"),
                    },
                    sort_keys=True,
                )
                if token != last_token:
                    payload = {
                        "summary": summary,
                        "latest_event": snapshot["events"][-1] if snapshot["events"] else {},
                        "alerts": snapshot["alerts"][-5:],
                    }
                    try:
                        self.wfile.write(f"data: {json.dumps(payload)}\n\n".encode("utf-8"))
                        self.wfile.flush()
                    except BrokenPipeError:
                        return
                    last_token = token
                time.sleep(max(0.5, stream_interval))

        def serve_static(self, raw_path):
            path = raw_path or "/"
            if path == "/":
                path = "/index.html"
            file_path = (static_dir / path.lstrip("/")).resolve()
            if not str(file_path).startswith(str(static_dir.resolve())) or not file_path.exists():
                json_response(
                    self,
                    {"error": f"Static asset not found: {path}"},
                    status=HTTPStatus.NOT_FOUND,
                )
                return

            content = file_path.read_bytes()
            mime_type, _ = mimetypes.guess_type(file_path.name)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mime_type or "application/octet-stream")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)

    return DashboardHandler


def main():
    args = parse_args()
    handler = build_handler(args.root.resolve(), args.stream_interval)
    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(f"Dashboard available at http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
