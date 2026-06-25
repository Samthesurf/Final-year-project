import argparse
import json
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ids_config import normalize_department_name


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Write lightweight container telemetry JSON for the dashboard by "
            "querying Docker or Podman."
        )
    )
    parser.add_argument("--node-name", default=socket.gethostname(), help="Node identifier.")
    parser.add_argument("--department", default="", help="Optional department label.")
    parser.add_argument(
        "--runtime",
        choices=["auto", "docker", "podman"],
        default="auto",
        help="Container runtime to query.",
    )
    parser.add_argument(
        "--under-attack-pattern",
        action="append",
        default=[],
        help="Container name fragment that should count as under attack.",
    )
    parser.add_argument("--interval", type=float, default=5.0, help="Seconds between updates.")
    parser.add_argument("--once", action="store_true", help="Write one snapshot and exit.")
    parser.add_argument(
        "--output-file",
        type=Path,
        default=None,
        help="Optional output file. Defaults to telemetry/container_stats/<node>.json.",
    )
    return parser.parse_args()


def choose_runtime(runtime):
    if runtime != "auto":
        return runtime
    if shutil.which("docker"):
        return "docker"
    if shutil.which("podman"):
        return "podman"
    return ""


def run_command(command):
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"Command failed: {' '.join(command)}")
    return [line for line in result.stdout.splitlines() if line.strip()]


def parse_percent(value):
    if not value:
        return 0.0
    cleaned = str(value).replace("%", "").strip()
    try:
        return round(float(cleaned), 3)
    except ValueError:
        return 0.0


def list_containers(runtime):
    ps_lines = run_command([runtime, "ps", "-a", "--format", "{{json .}}"])
    stats_lines = run_command([runtime, "stats", "--no-stream", "--format", "{{json .}}"])
    stats_by_name = {}
    for line in stats_lines:
        payload = json.loads(line)
        stats_by_name[payload.get("Name", "")] = payload

    containers = []
    for line in ps_lines:
        payload = json.loads(line)
        name = payload.get("Names") or payload.get("Name") or ""
        stats = stats_by_name.get(name, {})
        containers.append(
            {
                "name": name,
                "status": payload.get("State") or payload.get("Status") or "unknown",
                "image": payload.get("Image", ""),
                "service": name.split("-")[0] if "-" in name else name,
                "cpu_percent": parse_percent(stats.get("CPUPerc")),
                "memory_percent": parse_percent(stats.get("MemPerc")),
            }
        )
    return containers


def build_payload(args):
    runtime = choose_runtime(args.runtime)
    payload = {
        "node_name": args.node_name,
        "department": normalize_department_name(args.department),
        "runtime": runtime,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "running": 0,
        "stopped": 0,
        "under_attack": 0,
        "containers": [],
        "error": "",
    }

    if not runtime:
        payload["error"] = "No supported container runtime found."
        return payload

    try:
        containers = list_containers(runtime)
    except Exception as exc:  # pragma: no cover - depends on host runtime state
        payload["error"] = str(exc)
        return payload

    attack_patterns = [pattern.lower() for pattern in args.under_attack_pattern]
    for container in containers:
        status = container["status"].lower()
        is_running = "running" in status or status == "up"
        payload["running" if is_running else "stopped"] += 1
        if attack_patterns and any(pattern in container["name"].lower() for pattern in attack_patterns):
            payload["under_attack"] += 1
        payload["containers"].append(container)

    return payload


def output_path(args):
    if args.output_file:
        return args.output_file
    return Path("telemetry") / "container_stats" / f"{args.node_name}.json"


def main():
    args = parse_args()
    path = output_path(args)

    while True:
        payload = build_payload(args)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Wrote container stats to {path}")
        if args.once:
            return
        time.sleep(max(0.5, args.interval))


if __name__ == "__main__":
    main()
