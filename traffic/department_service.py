import argparse
import json
import threading
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Run a lightweight department HTTP service with health and login "
            "endpoints for benign traffic and brute-force simulations."
        )
    )
    parser.add_argument("--host", default="0.0.0.0", help="Address to bind.")
    parser.add_argument("--port", type=int, default=8080, help="Port to listen on.")
    parser.add_argument("--department", default="computer", help="Department label for responses.")
    parser.add_argument("--service-name", default="department-service", help="Service name.")
    parser.add_argument("--username", default="labuser", help="Accepted username for login tests.")
    parser.add_argument("--password", default="labpass123", help="Accepted password for login tests.")
    parser.add_argument(
        "--log-file",
        type=Path,
        default=Path("traffic_logs") / "department_service.jsonl",
        help="JSONL file that stores request and login events.",
    )
    return parser.parse_args()


class ServiceState:
    def __init__(self, args):
        self.args = args
        self.request_count = 0
        self.login_attempts = 0
        self.successful_logins = 0
        self.failed_logins = 0
        self.lock = threading.Lock()

    def next_request_id(self):
        with self.lock:
            self.request_count += 1
            return self.request_count

    def record_login(self, success):
        with self.lock:
            self.login_attempts += 1
            if success:
                self.successful_logins += 1
            else:
                self.failed_logins += 1

    def metrics(self):
        with self.lock:
            return {
                "request_count": self.request_count,
                "login_attempts": self.login_attempts,
                "successful_logins": self.successful_logins,
                "failed_logins": self.failed_logins,
            }


def write_event(log_file, payload):
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with log_file.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload) + "\n")


def build_handler(state):
    class DepartmentRequestHandler(BaseHTTPRequestHandler):
        server_version = "DepartmentService/1.0"

        def log_message(self, format, *args):
            return

        def _base_payload(self, request_id):
            return {
                "request_id": request_id,
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "department": state.args.department,
                "service_name": state.args.service_name,
                "client_ip": self.client_address[0] if self.client_address else "unknown",
                "path": self.path,
                "method": self.command,
            }

        def _send_json(self, payload, status=HTTPStatus.OK):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            request_id = state.next_request_id()
            parsed = urlparse(self.path)
            payload = self._base_payload(request_id)

            if parsed.path in ("/", "/health"):
                response = {
                    **payload,
                    "status": "ok",
                    "metrics": state.metrics(),
                }
                write_event(state.args.log_file, response)
                self._send_json(response)
                return

            if parsed.path == "/metrics":
                response = {
                    **payload,
                    "status": "ok",
                    "metrics": state.metrics(),
                    "query": parse_qs(parsed.query),
                }
                write_event(state.args.log_file, response)
                self._send_json(response)
                return

            response = {
                **payload,
                "status": "not_found",
            }
            write_event(state.args.log_file, response)
            self._send_json(response, status=HTTPStatus.NOT_FOUND)

        def do_POST(self):
            request_id = state.next_request_id()
            parsed = urlparse(self.path)
            payload = self._base_payload(request_id)

            if parsed.path != "/login":
                response = {
                    **payload,
                    "status": "not_found",
                }
                write_event(state.args.log_file, response)
                self._send_json(response, status=HTTPStatus.NOT_FOUND)
                return

            content_length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(content_length) if content_length > 0 else b""
            parsed_body = {}
            if body:
                content_type = self.headers.get("Content-Type", "")
                if "application/json" in content_type:
                    parsed_body = json.loads(body.decode("utf-8"))
                else:
                    parsed_body = {
                        key: values[-1]
                        for key, values in parse_qs(body.decode("utf-8")).items()
                    }

            username = parsed_body.get("username", "")
            password = parsed_body.get("password", "")
            success = username == state.args.username and password == state.args.password
            state.record_login(success)

            response = {
                **payload,
                "username": username,
                "success": success,
                "status": "ok" if success else "denied",
                "metrics": state.metrics(),
            }
            write_event(state.args.log_file, response)
            self._send_json(
                response,
                status=HTTPStatus.OK if success else HTTPStatus.UNAUTHORIZED,
            )

    return DepartmentRequestHandler


def main():
    args = parse_args()
    state = ServiceState(args)
    handler = build_handler(state)
    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(
        f"Serving {args.service_name} for {args.department} on "
        f"http://{args.host}:{args.port}"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
