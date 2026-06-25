import argparse
import csv
import json
import random
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib import error, request


@dataclass
class Target:
    url: str
    method: str = "GET"
    body: dict | None = None
    headers: dict | None = None


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Generate low-rate benign HTTP traffic between department services "
            "to create a repeatable baseline for the IDS dashboard."
        )
    )
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        help="HTTP URL to call. Can be provided multiple times.",
    )
    parser.add_argument(
        "--targets-file",
        type=Path,
        default=None,
        help="Optional JSON file describing targets and methods.",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=100,
        help="Total number of requests to issue across all workers.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=2,
        help="Number of worker threads issuing requests.",
    )
    parser.add_argument(
        "--min-delay",
        type=float,
        default=0.4,
        help="Minimum delay between requests for each worker.",
    )
    parser.add_argument(
        "--max-delay",
        type=float,
        default=1.2,
        help="Maximum delay between requests for each worker.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=4.0,
        help="HTTP request timeout in seconds.",
    )
    parser.add_argument("--department", default="", help="Optional department tag for request logs.")
    parser.add_argument("--run-id", default="", help="Optional run identifier for logs.")
    parser.add_argument(
        "--log-file",
        type=Path,
        default=Path("traffic_logs") / "benign_http_generator.csv",
        help="CSV file used to record benign request attempts.",
    )
    return parser.parse_args()


def load_targets(args):
    targets = []
    for url in args.target:
        targets.append(Target(url=url))

    if args.targets_file:
        data = json.loads(args.targets_file.read_text(encoding="utf-8"))
        for entry in data:
            targets.append(
                Target(
                    url=entry["url"],
                    method=entry.get("method", "GET").upper(),
                    body=entry.get("body"),
                    headers=entry.get("headers"),
                )
            )

    if not targets:
        raise ValueError("Provide at least one --target or a --targets-file.")

    return targets


class RequestLogger:
    fieldnames = [
        "timestamp",
        "run_id",
        "department",
        "worker_id",
        "url",
        "method",
        "status",
        "latency_ms",
        "error",
    ]

    def __init__(self, path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        file_exists = self.path.exists() and self.path.stat().st_size > 0
        self.handle = self.path.open("a", newline="", encoding="utf-8")
        self.writer = csv.DictWriter(self.handle, fieldnames=self.fieldnames)
        self.lock = threading.Lock()
        if not file_exists:
            self.writer.writeheader()
            self.handle.flush()

    def log(self, row):
        with self.lock:
            self.writer.writerow(row)
            self.handle.flush()

    def close(self):
        self.handle.close()


def build_request(target):
    body = None
    if target.body is not None:
        body = json.dumps(target.body).encode("utf-8")
    headers = {"User-Agent": "CollegeIDS-BenignGenerator/1.0"}
    if target.headers:
        headers.update(target.headers)
    if body is not None and "Content-Type" not in headers:
        headers["Content-Type"] = "application/json"
    return request.Request(
        target.url,
        data=body,
        method=target.method,
        headers=headers,
    )


def worker(worker_id, targets, args, logger, remaining_requests, remaining_lock):
    random.seed(f"benign-worker-{worker_id}")
    while True:
        with remaining_lock:
            if remaining_requests["count"] <= 0:
                return
            remaining_requests["count"] -= 1

        target = random.choice(targets)
        req = build_request(target)
        start = time.perf_counter()
        status = "ok"
        error_message = ""

        try:
            with request.urlopen(req, timeout=args.timeout) as response:
                response.read()
                status = str(response.status)
        except error.HTTPError as exc:
            status = str(exc.code)
            error_message = exc.reason or "http_error"
        except Exception as exc:  # pragma: no cover - network exceptions vary
            status = "error"
            error_message = str(exc)

        logger.log(
            {
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "run_id": args.run_id,
                "department": args.department,
                "worker_id": worker_id,
                "url": target.url,
                "method": target.method,
                "status": status,
                "latency_ms": round((time.perf_counter() - start) * 1000.0, 3),
                "error": error_message,
            }
        )

        delay = random.uniform(args.min_delay, max(args.min_delay, args.max_delay))
        time.sleep(delay)


def main():
    args = parse_args()
    targets = load_targets(args)
    logger = RequestLogger(args.log_file)
    remaining_requests = {"count": args.count}
    remaining_lock = threading.Lock()
    threads = []

    print(
        f"Generating {args.count} benign requests across {args.concurrency} workers."
    )
    try:
        for worker_id in range(args.concurrency):
            thread = threading.Thread(
                target=worker,
                args=(worker_id + 1, targets, args, logger, remaining_requests, remaining_lock),
                daemon=True,
            )
            thread.start()
            threads.append(thread)

        for thread in threads:
            thread.join()
    finally:
        logger.close()


if __name__ == "__main__":
    main()
