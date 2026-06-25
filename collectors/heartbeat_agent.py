import argparse
import json
import os
import shutil
import socket
import sys
import time
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ids_config import MONITOR_NODE_ROLES, normalize_department_name


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Write lightweight heartbeat JSON files for department, router, "
            "or attacker nodes."
        )
    )
    parser.add_argument("--node-name", default=socket.gethostname(), help="Node identifier.")
    parser.add_argument("--department", default="", help="Optional department label.")
    parser.add_argument(
        "--role",
        default="department",
        choices=sorted(MONITOR_NODE_ROLES.keys()),
        help="Role label stored in the heartbeat file.",
    )
    parser.add_argument("--ip", default="", help="Optional explicit IP address.")
    parser.add_argument("--interval", type=float, default=5.0, help="Seconds between heartbeats.")
    parser.add_argument("--once", action="store_true", help="Write one heartbeat and exit.")
    parser.add_argument(
        "--output-file",
        type=Path,
        default=None,
        help="Optional output file. Defaults to telemetry/heartbeats/<node>.json.",
    )
    return parser.parse_args()


def discover_ip_address():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return socket.gethostbyname(socket.gethostname())
    finally:
        sock.close()


def read_memory_percent():
    meminfo = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as handle:
        for line in handle:
            key, value = line.split(":", 1)
            meminfo[key] = int(value.strip().split()[0])
    total = float(meminfo.get("MemTotal", 0))
    available = float(meminfo.get("MemAvailable", 0))
    if total <= 0:
        return 0.0
    used = max(0.0, total - available)
    return round((used / total) * 100.0, 2)


def build_payload(args):
    cpu_count = max(1, os.cpu_count() or 1)
    load_avg_1m = round(os.getloadavg()[0], 3)
    disk = shutil.disk_usage("/")
    return {
        "node_name": args.node_name,
        "department": normalize_department_name(args.department),
        "role": args.role,
        "role_display_name": MONITOR_NODE_ROLES[args.role],
        "status": "online",
        "hostname": socket.gethostname(),
        "ip": args.ip or discover_ip_address(),
        "last_seen": datetime.now().isoformat(timespec="seconds"),
        "load_avg_1m": load_avg_1m,
        "cpu_percent": round(min(100.0, (load_avg_1m / cpu_count) * 100.0), 2),
        "memory_percent": read_memory_percent(),
        "disk_percent": round((disk.used / disk.total) * 100.0, 2),
    }


def output_path(args):
    if args.output_file:
        return args.output_file
    return Path("telemetry") / "heartbeats" / f"{args.node_name}.json"


def write_payload(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def main():
    args = parse_args()
    path = output_path(args)

    while True:
        payload = build_payload(args)
        write_payload(path, payload)
        print(f"Wrote heartbeat to {path}")
        if args.once:
            return
        time.sleep(max(0.5, args.interval))


if __name__ == "__main__":
    main()
