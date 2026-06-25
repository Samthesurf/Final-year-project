import csv
import io
import json
import math
import re
from datetime import datetime, timedelta
from pathlib import Path

from ids_config import (
    ATTACK_PROFILES,
    COLLEGE_DEPARTMENTS,
    DEVICE_PROFILES,
    classify_risk_level,
    get_department_profile,
    normalize_department_name,
)


REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_LOG_PATTERNS = (
    "ids_monitor_log.csv",
    "logs/*.csv",
    "logs/**/*.csv",
)
HEARTBEAT_GLOB = "telemetry/heartbeats/*.json"
CONTAINER_STATS_GLOB = "telemetry/container_stats/*.json"
MONITOR_STATE_GLOB = "telemetry/monitor_states/*.json"
RUN_MANIFEST_GLOB = "telemetry/run_manifests/*.json"
ATTACK_EVENT_LOG_PATTERNS = (
    "traffic_logs/attack_runner.jsonl",
    "traffic_logs/attack_runner*.jsonl",
)
ALERT_RISK_THRESHOLD = 0.5
HEARTBEAT_STALE_SECONDS = 120
CONTAINER_STATS_STALE_SECONDS = 180
EVENT_ACTIVE_SECONDS = 180
RISK_ORDER = {
    "Low": 0,
    "Moderate": 1,
    "High": 2,
    "Critical": 3,
}


def parse_iso_timestamp(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None


def coerce_float(value, default=0.0):
    if value in ("", None):
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def coerce_int(value, default=0):
    if value in ("", None):
        return default
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def safe_read_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except json.JSONDecodeError:
        return default


def mitigation_enabled(root=REPO_ROOT):
    config_path = root / "provisioning" / "mitigation_mode.conf"
    try:
        for raw_line in config_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("MITIGATION_ENABLED="):
                return line.split("=", 1)[1].strip() != "0"
    except FileNotFoundError:
        pass
    return True


def is_timestamp_fresh(value, freshness_seconds, reference_time=None):
    timestamp = parse_iso_timestamp(value)
    if not timestamp:
        return False
    now = reference_time or datetime.now()
    return (now - timestamp).total_seconds() <= freshness_seconds


def is_epoch_fresh(value, freshness_seconds, reference_time=None):
    if value in (None, ""):
        return False
    try:
        timestamp = datetime.fromtimestamp(float(value))
    except (TypeError, ValueError, OSError):
        return False
    now = reference_time or datetime.now()
    return (now - timestamp).total_seconds() <= freshness_seconds


def glob_files(root, patterns):
    seen = set()
    files = []
    for pattern in patterns:
        for path in root.glob(pattern):
            if path.is_file():
                resolved = path.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    files.append(path)
    return sorted(files)


def relative_path(path):
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def infer_department_from_row(row):
    department = normalize_department_name(row.get("department", ""))
    if department:
        return department

    vm_name = row.get("vm_name") or ""
    if vm_name.startswith("dept-") and vm_name.endswith("-vm"):
        slug = vm_name[len("dept-") : -len("-vm")]
        return normalize_department_name(slug)

    node_name = row.get("node_name") or ""
    if node_name.startswith("dept-") and node_name.endswith("-vm"):
        slug = node_name[len("dept-") : -len("-vm")]
        return normalize_department_name(slug)
    return ""


def normalize_event(row, source_file):
    department = infer_department_from_row(row)
    department_profile = get_department_profile(department)
    timestamp = parse_iso_timestamp(row.get("timestamp", ""))
    scenario = row.get("scenario", "")
    scenario_display_name = row.get("scenario_display_name") or ATTACK_PROFILES.get(
        scenario, {}
    ).get("display_name", scenario.replace("_", " ").title())

    device_profile = row.get("device_profile", "")
    device_display_name = row.get("device_display_name") or DEVICE_PROFILES.get(
        device_profile, {}
    ).get("display_name", device_profile.replace("_", " ").title())

    risk_score = coerce_float(row.get("risk_score"))
    risk_level = row.get("risk_level") or classify_risk_level(risk_score)

    vm_name = row.get("vm_name") or (
        department_profile["vm_name"] if department_profile else ""
    )
    node_name = row.get("node_name") or vm_name or "unassigned-node"
    vm_role = row.get("vm_role") or ("department" if department else "sensor")

    event = {
        "timestamp": row.get("timestamp", ""),
        "timestamp_epoch": timestamp.timestamp() if timestamp else 0.0,
        "scenario": scenario,
        "scenario_display_name": scenario_display_name,
        "actual_label": coerce_int(row.get("actual_label")),
        "device_profile": device_profile,
        "device_display_name": device_display_name,
        "rf_probability": coerce_float(row.get("rf_probability")),
        "rf_prediction": coerce_int(row.get("rf_prediction")),
        "mlp_probability": coerce_float(row.get("mlp_probability"), default=None),
        "mlp_prediction": coerce_int(row.get("mlp_prediction"), default=None),
        "impact_factor": coerce_float(row.get("impact_factor")),
        "vulnerability_weight": coerce_float(row.get("vulnerability_weight")),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "latency_ms": coerce_float(row.get("latency_ms")),
        "stream_1_count": coerce_float(row.get("stream_1_count")),
        "stream_5_count": coerce_float(row.get("stream_5_count")),
        "stream_10_count": coerce_float(row.get("stream_10_count")),
        "channel_1_count": coerce_float(row.get("channel_1_count")),
        "avg_inter_arrival": coerce_float(row.get("avg_inter_arrival")),
        "avg_payload": coerce_float(row.get("avg_payload")),
        "avg_tcp_window": coerce_float(row.get("avg_tcp_window")),
        "jitter": coerce_float(row.get("jitter")),
        "stream_jitter_1_var": coerce_float(row.get("stream_jitter_1_var")),
        "var_p": coerce_float(row.get("var_p")),
        "packet_buffer_size": coerce_int(row.get("packet_buffer_size")),
        "node_name": node_name,
        "department": department,
        "department_display_name": row.get("department_display_name")
        or (department_profile["display_name"] if department_profile else ""),
        "vm_name": vm_name,
        "vm_role": vm_role,
        "vm_role_display_name": row.get("vm_role_display_name") or vm_role.replace("_", " ").title(),
        "container_name": row.get("container_name", ""),
        "run_id": row.get("run_id", ""),
        "interface_name": row.get("interface_name", ""),
        "top_talker_pair": row.get("top_talker_pair", ""),
        "arp_1_count": coerce_int(row.get("arp_1_count")),
        "ip_1_count": coerce_int(row.get("ip_1_count")),
        "tcp_1_count": coerce_int(row.get("tcp_1_count")),
        "source_file": relative_path(source_file),
    }
    event["is_alert"] = (
        event["risk_score"] >= ALERT_RISK_THRESHOLD
        or event["mlp_prediction"] == 1
        or event["rf_prediction"] == 1
    )
    return event


def _read_last_lines(path, count):
    """Read approximately the last *count* lines of a file efficiently."""
    try:
        with path.open("rb") as handle:
            handle.seek(0, 2)
            file_size = handle.tell()
            if file_size == 0:
                return []
            # Start with an estimate, then expand backward if rows are wider
            # than expected. IDS CSV rows include many feature columns, so a
            # fixed 8 KiB tail can under-read on large dashboards.
            chunk_size = min(file_size, max(8192, count * 400))
            while True:
                offset = max(0, file_size - chunk_size)
                handle.seek(offset)
                raw = handle.read().decode("utf-8", errors="replace")
                lines = raw.splitlines()
                # Skip partial first line if we didn't start at BOF.
                if offset > 0 and lines:
                    lines = lines[1:]
                if len(lines) >= count or offset == 0:
                    return lines[-count:]
                chunk_size = min(file_size, chunk_size * 2)
    except FileNotFoundError:
        return []


def load_events(root=REPO_ROOT, limit: int | None = 500):
    files = glob_files(root, DEFAULT_LOG_PATTERNS)
    if not files:
        return []
    events = []
    for path in files:
        try:
            with path.open("r", encoding="utf-8", newline="") as handle:
                reader = csv.DictReader(handle)
                fieldnames = reader.fieldnames or []
                if limit is None:
                    for row in reader:
                        if not row:
                            continue
                        events.append(normalize_event(row, path))
                    continue

            if not fieldnames:
                continue

            per_file = max(20, (limit // len(files)) + 50)
            lines = _read_last_lines(path, per_file)
            if not lines:
                continue
            first_fields = next(csv.reader([lines[0]]), []) if lines else []
            if first_fields == fieldnames:
                lines = lines[1:]
            # First line across all tail reads might not be the header,
            # so we use the header from the actual file.
            reader = csv.DictReader(io.StringIO("\n".join(lines)), fieldnames=fieldnames)
            for row in reader:
                if not row:
                    continue
                events.append(normalize_event(row, path))
        except FileNotFoundError:
            continue

    events.sort(key=lambda item: item["timestamp_epoch"])
    if limit:
        return events[-limit:]
    return events


def load_heartbeats(root=REPO_ROOT):
    payload = {}
    for path in root.glob(HEARTBEAT_GLOB):
        data = safe_read_json(path, {})
        if not data:
            continue
        data["_file_mtime_epoch"] = path.stat().st_mtime
        key = data.get("node_name") or path.stem
        payload[key] = data
    return payload


def load_container_stats(root=REPO_ROOT):
    payload = {}
    for path in root.glob(CONTAINER_STATS_GLOB):
        data = safe_read_json(path, {})
        if not data:
            continue
        data["_file_mtime_epoch"] = path.stat().st_mtime
        key = data.get("node_name") or path.stem
        payload[key] = data
    return payload


def load_monitor_states(root=REPO_ROOT):
    payload = {}
    for path in root.glob(MONITOR_STATE_GLOB):
        data = safe_read_json(path, {})
        if not data:
            continue
        data["_file_mtime_epoch"] = path.stat().st_mtime
        key = data.get("node_name") or path.stem
        payload[key] = data
    return payload


def load_run_manifests(root=REPO_ROOT):
    manifests = []
    for path in root.glob(RUN_MANIFEST_GLOB):
        data = safe_read_json(path, {})
        if data:
            data["source_file"] = relative_path(path)
            manifests.append(data)
    manifests.sort(key=lambda item: item.get("started_at", ""))
    return manifests


def load_attack_lifecycle_events(root=REPO_ROOT):
    lifecycle_events = []
    for path in glob_files(root, ATTACK_EVENT_LOG_PATTERNS):
        try:
            with path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        payload = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    event_name = str(payload.get("event", "")).strip().lower()
                    scenario = str(payload.get("scenario", "")).strip()
                    if event_name not in {"started", "finished"} or not scenario:
                        continue
                    lifecycle_events.append(
                        {
                            "timestamp": str(payload.get("timestamp", "")).strip(),
                            "run_id": str(payload.get("run_id", "")).strip(),
                            "scenario": scenario,
                            "event": event_name,
                            "status": str(payload.get("status", "")).strip(),
                            "manifest_file": str(payload.get("manifest_file", "")).strip(),
                            "source_file": relative_path(path),
                        }
                    )
        except FileNotFoundError:
            continue
    lifecycle_events.sort(key=lambda item: parse_iso_timestamp(item["timestamp"]) or datetime.min)
    return lifecycle_events


def _scenario_display_name(scenario):
    if not scenario:
        return ""
    return ATTACK_PROFILES.get(scenario, {}).get(
        "display_name", scenario.replace("_", " ").title()
    )


def _build_run_key(run_id, scenario, fallback):
    if run_id:
        return f"{scenario}:{run_id}"
    return fallback


def load_attack_runs(root=REPO_ROOT):
    lifecycle_events = load_attack_lifecycle_events(root)
    manifests = load_run_manifests(root)
    runs_by_key = {}
    anonymous_index = 0

    for item in lifecycle_events:
        scenario = item["scenario"]
        run_id = item["run_id"]
        timestamp = item["timestamp"]
        key = _build_run_key(run_id, scenario, f"event:{scenario}:{timestamp}:{anonymous_index}")
        if key not in runs_by_key:
            runs_by_key[key] = {
                "run_id": run_id,
                "scenario": scenario,
                "scenario_display_name": _scenario_display_name(scenario),
                "started_at": "",
                "finished_at": "",
                "status": "",
                "target": {},
                "parameters": {},
                "results": {},
                "manifest_file": "",
                "source_files": set(),
            }
        run = runs_by_key[key]
        run["source_files"].add(item["source_file"])
        if item["event"] == "started" and not run["started_at"]:
            run["started_at"] = timestamp
            if not run["status"]:
                run["status"] = "active"
        if item["event"] == "finished":
            if not run["finished_at"]:
                run["finished_at"] = timestamp
            run["status"] = item["status"] or run["status"] or "completed"
            if item["manifest_file"] and not run["manifest_file"]:
                run["manifest_file"] = item["manifest_file"]
        anonymous_index += 1

    for index, manifest in enumerate(manifests):
        scenario = str(manifest.get("scenario", "")).strip()
        run_id = str(manifest.get("run_id", "")).strip()
        started_at = str(manifest.get("started_at", "")).strip()
        key = _build_run_key(run_id, scenario, f"manifest:{scenario}:{started_at}:{index}")
        if key not in runs_by_key:
            runs_by_key[key] = {
                "run_id": run_id,
                "scenario": scenario,
                "scenario_display_name": _scenario_display_name(scenario),
                "started_at": "",
                "finished_at": "",
                "status": "",
                "target": {},
                "parameters": {},
                "results": {},
                "manifest_file": "",
                "source_files": set(),
            }
        run = runs_by_key[key]
        run["scenario"] = scenario or run["scenario"]
        run["scenario_display_name"] = _scenario_display_name(run["scenario"])
        run["run_id"] = run_id or run["run_id"]
        run["started_at"] = started_at or run["started_at"]
        run["finished_at"] = str(manifest.get("finished_at", "")).strip() or run["finished_at"]
        run["status"] = str(manifest.get("status", "")).strip() or run["status"]
        run["target"] = manifest.get("target", run["target"]) or {}
        run["parameters"] = manifest.get("parameters", run["parameters"]) or {}
        run["results"] = manifest.get("results", run["results"]) or {}
        run["manifest_file"] = manifest.get("source_file", run["manifest_file"]) or ""
        if run["manifest_file"]:
            run["source_files"].add(run["manifest_file"])

    runs = []
    for run in runs_by_key.values():
        status = run["status"].lower()
        if not status:
            if run["finished_at"]:
                status = "completed"
            elif run["started_at"]:
                status = "active"
            else:
                status = "unknown"
        run["status"] = status
        run["source_files"] = sorted(run["source_files"])
        run["started_epoch"] = (
            parse_iso_timestamp(run["started_at"]).timestamp()
            if parse_iso_timestamp(run["started_at"])
            else 0.0
        )
        run["finished_epoch"] = (
            parse_iso_timestamp(run["finished_at"]).timestamp()
            if parse_iso_timestamp(run["finished_at"])
            else 0.0
        )
        runs.append(run)

    runs.sort(key=lambda item: (item["started_epoch"], item["finished_epoch"]))
    return runs


def event_matches_attack_run(event, run):
    # Fast-path: the host-side orchestrator tags live IDS rows with the active
    # attack's run_id, so equality is the strongest possible match.
    if run.get("run_id") and event.get("run_id") == run["run_id"]:
        return True

    event_timestamp = parse_iso_timestamp(event.get("timestamp", ""))
    if not event_timestamp:
        return False

    started_at = parse_iso_timestamp(run.get("started_at", ""))
    finished_at = parse_iso_timestamp(run.get("finished_at", ""))
    if not started_at and not finished_at:
        return False

    start_reference = started_at or finished_at
    end_reference = finished_at or datetime.now()
    window_start = start_reference - timedelta(seconds=10)
    window_end = end_reference + timedelta(seconds=EVENT_ACTIVE_SECONDS)
    if not (window_start <= event_timestamp <= window_end):
        return False

    # Live monitors default to scenario="benign" until the orchestrator swaps
    # them; any benign IDS row that falls inside the run's time window is a
    # legitimate backfill correlation. Non-benign rows must still share the
    # run's scenario so overlapping attacks don't cross-contaminate.
    event_scenario = str(event.get("scenario", "") or "").strip()
    run_scenario = str(run.get("scenario", "") or "").strip()
    if (
        event_scenario
        and run_scenario
        and event_scenario != run_scenario
        and event_scenario != "benign"
    ):
        return False

    return True


def build_attack_detection(root=REPO_ROOT, limit=30):
    runs = load_attack_runs(root)
    events = load_events(root)
    rows = []

    for run in runs:
        matched_events = [event for event in events if event_matches_attack_run(event, run)]
        mlp_hits = sum(1 for event in matched_events if event["mlp_prediction"] == 1)
        rf_hits = sum(1 for event in matched_events if event["rf_prediction"] == 1)
        alert_hits = sum(1 for event in matched_events if event["is_alert"])
        detection_events = [
            event
            for event in matched_events
            if event["mlp_prediction"] == 1 or event["rf_prediction"] == 1
        ]
        first_detection = detection_events[0] if detection_events else None

        attack_state = "active" if run["status"] == "active" and not run["finished_at"] else run["status"]
        if attack_state not in {"active", "completed", "failed"}:
            attack_state = "completed" if run["finished_at"] else attack_state

        if detection_events:
            ids_state = "detected"
        elif attack_state == "active":
            ids_state = "pending"
        elif attack_state in {"completed", "failed"}:
            ids_state = "missed"
        else:
            ids_state = "no_data"

        started_at = parse_iso_timestamp(run.get("started_at", ""))
        first_detection_ts = (
            parse_iso_timestamp(first_detection["timestamp"]) if first_detection else None
        )
        detection_latency_seconds = None
        if started_at and first_detection_ts:
            detection_latency_seconds = max(
                0.0, (first_detection_ts - started_at).total_seconds()
            )

        rows.append(
            {
                "run_id": run["run_id"],
                "scenario": run["scenario"],
                "scenario_display_name": run["scenario_display_name"],
                "started_at": run["started_at"],
                "finished_at": run["finished_at"],
                "status": run["status"],
                "attack_state": attack_state,
                "ids_state": ids_state,
                "matched_event_count": len(matched_events),
                "alert_hits": alert_hits,
                "mlp_hits": mlp_hits,
                "rf_hits": rf_hits,
                "first_detection_at": first_detection["timestamp"] if first_detection else "",
                "first_detection_node": first_detection["node_name"] if first_detection else "",
                "detection_latency_seconds": detection_latency_seconds,
                "source_files": run["source_files"],
                "target": run["target"],
                "parameters": run["parameters"],
                "results": run["results"],
                "manifest_file": run["manifest_file"],
                "started_epoch": run["started_epoch"],
            }
        )

    rows.sort(key=lambda item: item["started_epoch"], reverse=True)
    summary = {
        "total_runs": len(rows),
        "active_attacks": sum(1 for row in rows if row["attack_state"] == "active"),
        "completed_attacks": sum(
            1 for row in rows if row["attack_state"] in {"completed", "failed"}
        ),
        "detected_runs": sum(1 for row in rows if row["ids_state"] == "detected"),
        "missed_runs": sum(1 for row in rows if row["ids_state"] == "missed"),
        "pending_runs": sum(1 for row in rows if row["ids_state"] == "pending"),
    }
    if limit:
        rows = rows[:limit]
    return {
        "summary": summary,
        "runs": rows,
    }


def fallback_topology():
    departments = []
    links = []
    vms = [
        {
            "name": "attacker-vm",
            "role": "attacker",
            "display_name": "Attacker VM",
            "layout": {"x": 80, "y": 300},
        },
        {
            "name": "router-vm",
            "role": "router",
            "display_name": "Router VM",
            "layout": {"x": 300, "y": 300},
        },
    ]
    grid = [
        (560, 120),
        (760, 120),
        (960, 120),
        (560, 300),
        (760, 300),
        (960, 300),
        (560, 480),
        (760, 480),
        (960, 480),
    ]
    for index, (slug, profile) in enumerate(COLLEGE_DEPARTMENTS.items()):
        x_coord, y_coord = grid[index]
        vm_name = profile["vm_name"]
        vms.append(
            {
                "name": vm_name,
                "role": "department",
                "department": slug,
                "display_name": profile["display_name"],
                "layout": {"x": x_coord, "y": y_coord},
                "container_count": 6,
            }
        )
        departments.append(
            {
                "slug": slug,
                "display_name": profile["display_name"],
                "vm_name": vm_name,
                "code": profile["short_code"],
            }
        )
        links.append(
            {
                "source": "router-vm",
                "target": vm_name,
                "network": "campus-backbone",
            }
        )
    links.insert(0, {"source": "attacker-vm", "target": "router-vm", "network": "attacker-net"})
    return {
        "lab_name": "college-engineering-ids-lab",
        "vms": vms,
        "departments": departments,
        "links": links,
    }


def load_topology(root=REPO_ROOT):
    topology_path = root / "orchestration" / "college_topology.json"
    if topology_path.exists():
        return safe_read_json(topology_path, fallback_topology())
    return fallback_topology()


def latest_timestamp(events, heartbeats, container_stats):
    candidates = [event["timestamp"] for event in events if event["timestamp"]]
    candidates.extend(
        heartbeat.get("last_seen", "")
        for heartbeat in heartbeats.values()
        if heartbeat.get("last_seen")
    )
    candidates.extend(
        snapshot.get("generated_at", "")
        for snapshot in container_stats.values()
        if snapshot.get("generated_at")
    )
    return max(candidates) if candidates else ""


def build_nodes(root=REPO_ROOT):
    topology = load_topology(root)
    events = load_events(root)
    heartbeats = load_heartbeats(root)
    container_stats = load_container_stats(root)
    mitigation_mode_enabled = mitigation_enabled(root)
    latest_event_by_vm = {}
    now = datetime.now()

    for event in events:
        key = event.get("vm_name") or event.get("node_name")
        latest_event_by_vm[key] = event

    nodes = []
    for vm in topology.get("vms", []):
        if vm.get("role") == "mitigation" and not mitigation_mode_enabled:
            continue
        vm_name = vm["name"]
        latest_event = latest_event_by_vm.get(vm_name)
        heartbeat = heartbeats.get(vm_name) or heartbeats.get(
            latest_event["node_name"] if latest_event else ""
        )
        container_snapshot = container_stats.get(vm_name)

        heartbeat_fresh = bool(
            heartbeat
            and (
                is_epoch_fresh(
                    heartbeat.get("_file_mtime_epoch"), HEARTBEAT_STALE_SECONDS, now
                )
                or is_timestamp_fresh(
                    heartbeat.get("last_seen", ""), HEARTBEAT_STALE_SECONDS, now
                )
            )
        )
        event_fresh = bool(
            latest_event
            and is_timestamp_fresh(
                latest_event.get("timestamp", ""), EVENT_ACTIVE_SECONDS, now
            )
        )
        container_snapshot_fresh = bool(
            container_snapshot
            and (
                is_epoch_fresh(
                    container_snapshot.get("_file_mtime_epoch"),
                    CONTAINER_STATS_STALE_SECONDS,
                    now,
                )
                or is_timestamp_fresh(
                    container_snapshot.get("generated_at", ""),
                    CONTAINER_STATS_STALE_SECONDS,
                    now,
                )
            )
        )

        status = "unknown"
        if heartbeat and heartbeat_fresh:
            status = heartbeat.get("status", "online")
        elif heartbeat and not heartbeat_fresh:
            status = "offline"
        elif latest_event and event_fresh:
            status = "active"
        elif latest_event:
            status = "offline"

        risk_score = latest_event["risk_score"] if latest_event else 0.0
        risk_level = latest_event["risk_level"] if latest_event else "Low"
        container_total = 0
        if container_snapshot and container_snapshot_fresh:
            container_total = len(container_snapshot.get("containers", []))
        elif vm.get("container_count"):
            container_total = vm["container_count"]

        nodes.append(
            {
                "name": vm_name,
                "display_name": vm.get("display_name", vm_name),
                "role": vm.get("role", "department"),
                "department": vm.get("department", ""),
                "department_display_name": (
                    COLLEGE_DEPARTMENTS.get(vm.get("department", ""), {}).get("display_name", "")
                ),
                "layout": vm.get("layout", {}),
                "status": status,
                "ip": heartbeat.get("ip", "") if heartbeat else "",
                "last_seen": heartbeat.get("last_seen", "") if heartbeat else "",
                "cpu_percent": (
                    heartbeat.get("cpu_percent", heartbeat.get("load_avg_1m", 0.0))
                    if heartbeat and heartbeat_fresh
                    else 0.0
                ),
                "memory_percent": (
                    heartbeat.get("memory_percent", 0.0) if heartbeat and heartbeat_fresh else 0.0
                ),
                "risk_score": risk_score,
                "risk_level": risk_level,
                "container_count": container_total,
                "container_running": (
                    container_snapshot.get("running", 0)
                    if container_snapshot and container_snapshot_fresh
                    else 0
                ),
                "container_stopped": (
                    container_snapshot.get("stopped", 0)
                    if container_snapshot and container_snapshot_fresh
                    else 0
                ),
                "container_under_attack": (
                    container_snapshot.get("under_attack", 0)
                    if container_snapshot and container_snapshot_fresh
                    else 0
                ),
                "heartbeat_fresh": heartbeat_fresh,
                "event_fresh": event_fresh,
                "container_stats_fresh": container_snapshot_fresh,
                "latest_event": latest_event,
            }
        )
    return nodes


def build_topology(root=REPO_ROOT):
    topology = load_topology(root)
    nodes = build_nodes(root)
    attack_detection = build_attack_detection(root, limit=50)
    
    active_runs = [run for run in attack_detection.get("runs", []) if run.get("attack_state") == "active"]
    active_targets = set()
    IP_TO_VM = {
        "10.60.0.11": "dept-biomedical-vm", "10.70.0.4": "dept-biomedical-vm",
        "10.60.0.12": "dept-electrical-vm", "10.70.0.5": "dept-electrical-vm", "10.60.12.3": "dept-electrical-vm",
        "10.60.0.13": "dept-computer-vm", "10.70.0.6": "dept-computer-vm", "10.60.13.3": "dept-computer-vm",
        "10.60.0.14": "dept-civil-vm", "10.70.0.7": "dept-civil-vm",
        "10.60.0.15": "dept-chemical-vm", "10.70.0.8": "dept-chemical-vm",
        "10.60.0.16": "dept-petroleum-vm", "10.70.0.9": "dept-petroleum-vm",
        "10.60.0.17": "dept-aeronautical-vm", "10.70.0.10": "dept-aeronautical-vm",
        "10.60.0.18": "dept-mechanical-vm", "10.70.0.11": "dept-mechanical-vm", "10.60.18.3": "dept-mechanical-vm",
        "10.60.0.19": "dept-mechatronics-vm", "10.70.0.12": "dept-mechatronics-vm",
        "10.70.0.13": "mitigation-vm",
    }

    def register_target_hint(value):
        candidate = str(value or "").strip()
        if not candidate:
            return
        active_targets.add(candidate)
        mapped = IP_TO_VM.get(candidate)
        if mapped:
            active_targets.add(mapped)

    for run in active_runs:
        t = run.get("target") or {}
        # Host-side orchestrator puts the VM name directly in the manifest so
        # the topology can light up even before the first IDS row arrives.
        register_target_hint(t.get("vm_name"))
        register_target_hint(t.get("host"))
        register_target_hint(t.get("victim_ip"))
        url = str(t.get("url", "") or "").strip()
        if url:
            import urllib.parse
            parsed = urllib.parse.urlparse(url)
            register_target_hint(parsed.hostname)

    node_map = {node["name"]: node for node in nodes}
    for t_node in active_targets:
        if t_node in node_map:
            node_map[t_node]["risk_level"] = "Critical"

    links = []
    for link in topology.get("links", []):
        source_name = link.get("source", "")
        target_name = link.get("target", "")
        source_node = node_map.get(source_name)
        target_node = node_map.get(target_name)
        if not source_node or not target_node:
            continue
        source_event_fresh = bool(source_node.get("event_fresh"))
        target_event_fresh = bool(target_node.get("event_fresh"))
        source_alert = bool(
            source_event_fresh and (source_node.get("latest_event") or {}).get("is_alert")
        )
        target_alert = bool(
            target_event_fresh and (target_node.get("latest_event") or {}).get("is_alert")
        )
        has_normal_flow = bool(source_event_fresh and target_event_fresh)

        # While a run is active we paint the attack path (attacker -> router ->
        # victim) even if the victim monitor hasn't produced a fresh alert yet,
        # so the dashboard can react the instant the orchestrator drops its
        # initial manifest in place.
        link_endpoints = {source_name, target_name}
        is_attacker_to_router = link_endpoints == {"attacker-vm", "router-vm"}
        is_router_to_target = (
            "router-vm" in link_endpoints
            and (source_name in active_targets or target_name in active_targets)
        )
        is_direct_to_target = (
            source_name in active_targets or target_name in active_targets
        )
        if source_alert or target_alert:
            state = "attack"
        elif active_runs and (
            is_attacker_to_router or is_router_to_target or is_direct_to_target
        ):
            state = "attack"
        elif has_normal_flow:
            state = "flow"
        else:
            state = "idle"
        links.append(
            {
                **link,
                "active": state != "idle",
                "state": state,
            }
        )
    return {
        "lab_name": topology.get("lab_name", "college-engineering-ids-lab"),
        "nodes": nodes,
        "links": links,
    }


def highest_risk(nodes):
    current = ("Low", 0)
    for node in nodes:
        level = node.get("risk_level", "Low")
        order = RISK_ORDER.get(level, 0)
        if order > current[1]:
            current = (level, order)
    return current[0]


def pick_current_scenario(events, attack_runs, now=None):
    """Choose the scenario to show in the header's "Current Scenario" card.

    Priority:
      1. If any attack run is currently active, show its scenario — this is
         what the topology is already lit up for.
      2. Otherwise, if there is a recent non-benign IDS row inside the fresh
         event window, show it. An attack usually outlives the run's
         finished_at by a few seconds on the wire, so this catches the tail.
      3. Fall back to whatever the very last IDS row says (may be "Benign"
         if nothing else is going on).
    """
    now = now or datetime.now()

    active_runs = [
        run
        for run in (attack_runs or [])
        if str(run.get("status", "")).strip() == "active"
        or (run.get("started_at") and not run.get("finished_at"))
    ]
    if active_runs:
        latest_active = max(
            active_runs,
            key=lambda r: parse_iso_timestamp(r.get("started_at", "")) or datetime.min,
        )
        scenario_key = str(latest_active.get("scenario", "") or "").strip()
        if scenario_key:
            profile = ATTACK_PROFILES.get(scenario_key)
            if profile and profile.get("display_name"):
                return profile["display_name"]
            return scenario_key

    for event in reversed(events or []):
        if not is_timestamp_fresh(
            event.get("timestamp", ""), EVENT_ACTIVE_SECONDS, now
        ):
            # events are sorted ascending, so once we hit a stale one we can stop.
            break
        scenario = str(event.get("scenario", "") or "").strip()
        if scenario and scenario != "benign":
            return event.get("scenario_display_name") or scenario

    if events:
        return events[-1].get("scenario_display_name", "")
    return ""


def count_events(root=REPO_ROOT):
    total = 0
    for path in glob_files(root, DEFAULT_LOG_PATTERNS):
        try:
            with path.open("r", encoding="utf-8", newline="") as handle:
                # Subtract 1 for header row
                total += max(0, sum(1 for _ in handle) - 1)
        except FileNotFoundError:
            continue
    return total


def build_summary(root=REPO_ROOT):
    nodes = build_nodes(root)
    events = load_events(root)
    heartbeats = load_heartbeats(root)
    container_stats = load_container_stats(root)
    attack_runs = load_attack_runs(root)
    alerts = [event for event in events if event["is_alert"]]

    return {
        "lab_name": load_topology(root).get("lab_name", "college-engineering-ids-lab"),
        "total_nodes": len(nodes),
        "active_nodes": sum(1 for node in nodes if node["status"] in {"online", "active"}),
        "active_departments": sum(
            1
            for node in nodes
            if node["role"] == "department" and node["status"] in {"online", "active"}
        ),
        "total_containers": sum(node["container_count"] for node in nodes if node["role"] == "department"),
        "highest_risk_band": highest_risk(nodes),
        "latest_scenario": pick_current_scenario(events, attack_runs),
        "last_update": latest_timestamp(events, heartbeats, container_stats),
        "alerts_active": len(alerts[-10:]),
        "event_count": count_events(root),
    }


def parse_window(window_value):
    match = re.fullmatch(r"(\d+)([smhd])?", str(window_value or "30m").strip())
    if not match:
        return timedelta(minutes=30)
    amount = int(match.group(1))
    unit = match.group(2) or "m"
    if unit == "s":
        return timedelta(seconds=amount)
    if unit == "m":
        return timedelta(minutes=amount)
    if unit == "h":
        return timedelta(hours=amount)
    return timedelta(days=amount)


def filter_events(events, window="30m", node_name="", department=""):
    if not events:
        return []

    filtered = events
    if node_name:
        filtered = [
            event
            for event in filtered
            if event["node_name"] == node_name or event["vm_name"] == node_name
        ]
    if department:
        normalized_department = normalize_department_name(department)
        filtered = [
            event for event in filtered if event["department"] == normalized_department
        ]

    reference_timestamp = parse_iso_timestamp(filtered[-1]["timestamp"]) if filtered else None
    reference_timestamp = reference_timestamp or datetime.now()
    cutoff = reference_timestamp - parse_window(window)
    return [
        event
        for event in filtered
        if parse_iso_timestamp(event["timestamp"]) and parse_iso_timestamp(event["timestamp"]) >= cutoff
    ]


def downsample(points, max_points=120):
    if len(points) <= max_points:
        return points
    step = max(1, math.ceil(len(points) / max_points))
    return points[::step]


def build_timeseries(root=REPO_ROOT, window="30m", node_name="", department="", max_points=120):
    events = filter_events(load_events(root), window=window, node_name=node_name, department=department)
    events = downsample(events, max_points=max_points)
    return {
        "window": window,
        "node_name": node_name,
        "department": department,
        "points": [
            {
                "timestamp": event["timestamp"],
                "risk_score": event["risk_score"],
                "rf_probability": event["rf_probability"],
                "mlp_probability": event["mlp_probability"],
                "stream_1_count": event["stream_1_count"],
                "stream_5_count": event["stream_5_count"],
                "stream_10_count": event["stream_10_count"],
                "channel_1_count": event["channel_1_count"],
                "avg_payload": event["avg_payload"],
                "jitter": event["jitter"],
                "latency_ms": event["latency_ms"],
                "packet_buffer_size": event["packet_buffer_size"],
                "arp_1_count": event["arp_1_count"],
                "ip_1_count": event["ip_1_count"],
                "tcp_1_count": event["tcp_1_count"],
                "node_name": event["node_name"],
                "department": event["department"],
                "risk_level": event["risk_level"],
            }
            for event in events
        ],
    }


def build_alerts(root=REPO_ROOT, limit=20):
    alerts = [event for event in load_events(root) if event["is_alert"]]
    return alerts[-limit:]


def build_events(root=REPO_ROOT, limit=100, node_name="", department=""):
    events = load_events(root)
    if node_name or department:
        events = filter_events(events, window="365d", node_name=node_name, department=department)
    return events[-limit:]


def build_raw_latest(root=REPO_ROOT):
    events = load_events(root, limit=1)
    latest_event = dict(events[-1]) if events else {}
    if not latest_event:
        return {}

    monitor_states = load_monitor_states(root)
    monitor_state = monitor_states.get(latest_event.get("node_name")) or monitor_states.get(
        latest_event.get("vm_name", "")
    )
    if monitor_state:
        latest_event["model_health"] = monitor_state.get("model_health", {})
        latest_event["risk_source_model"] = monitor_state.get("risk_source_model", "")
    return latest_event


def extract_training_metrics(path):
    text = path.read_text(encoding="utf-8")
    rf_match = re.search(
        r"## 5\. Random Forest Results.*?Accuracy:\s+`([^`]+)`",
        text,
        flags=re.DOTALL,
    )
    mlp_match = re.search(
        r"## 6\. MLP Results.*?Accuracy:\s+`([^`]+)`",
        text,
        flags=re.DOTALL,
    )
    return {
        "file": relative_path(path),
        "random_forest_accuracy": coerce_float(rf_match.group(1)) if rf_match else 0.0,
        "mlp_accuracy": coerce_float(mlp_match.group(1)) if mlp_match else 0.0,
    }


def build_live_runtime_summary(root=REPO_ROOT):
    states = load_monitor_states(root)
    nodes = []
    provider_counts = {}

    for state in states.values():
        model_health = state.get("model_health", {})
        rf_health = model_health.get("random_forest", {})
        mlp_health = model_health.get("mlp", {})
        mlp_provider = str(mlp_health.get("provider", "none") or "none")
        provider_counts[mlp_provider] = provider_counts.get(mlp_provider, 0) + 1

        nodes.append(
            {
                "node_name": state.get("node_name", ""),
                "department": state.get("department", ""),
                "department_display_name": state.get("department_display_name", ""),
                "last_updated": state.get("last_updated", ""),
                "rf_status": rf_health.get("status", "unknown"),
                "rf_provider": rf_health.get("provider", "unknown"),
                "rf_detail": rf_health.get("detail", ""),
                "mlp_status": mlp_health.get("status", "unknown"),
                "mlp_provider": mlp_provider,
                "mlp_detail": mlp_health.get("detail", ""),
                "risk_source_model": state.get("risk_source_model", ""),
            }
        )

    nodes.sort(
        key=lambda item: parse_iso_timestamp(item["last_updated"]) or datetime.min,
        reverse=True,
    )
    return {
        "nodes_reporting": len(nodes),
        "rf_ready_nodes": sum(1 for node in nodes if node["rf_status"] == "ready"),
        "mlp_ready_nodes": sum(1 for node in nodes if node["mlp_status"] == "ready"),
        "mlp_unavailable_nodes": sum(
            1 for node in nodes if node["mlp_status"] != "ready"
        ),
        "risk_using_mlp_nodes": sum(
            1 for node in nodes if node["risk_source_model"] == "mlp"
        ),
        "risk_using_random_forest_nodes": sum(
            1 for node in nodes if node["risk_source_model"] == "random_forest"
        ),
        "provider_counts": provider_counts,
        "nodes": nodes,
    }


def build_model_metadata(root=REPO_ROOT):
    metadata_path = root / "ids_model_metadata.json"
    training_result_paths = (
        root / "TRAINING_RUN_RESULTS.md",
        root / "TRAINING_RUN_RESULTS_ALL_DATA.md",
    )
    metadata = safe_read_json(metadata_path, {})
    baseline_runs = [
        extract_training_metrics(path)
        for path in training_result_paths
        if path.exists()
    ]
    return {
        "selected_features": metadata.get("selected_features", []),
        "selected_profiles": metadata.get("selected_profiles", []),
        "device_profiles": metadata.get("device_profiles", {}),
        "attack_profiles": metadata.get("attack_profiles", {}),
        "default_device_profile": metadata.get("default_device_profile", ""),
        "baseline_runs": baseline_runs,
        "live_runtime": build_live_runtime_summary(root),
    }


def build_snapshot(root=REPO_ROOT):
    return {
        "summary": build_summary(root),
        "topology": build_topology(root),
        "alerts": build_alerts(root),
        "events": build_events(root),
        "timeseries": build_timeseries(root),
        "model_metadata": build_model_metadata(root),
        "manifests": load_run_manifests(root),
        "attack_detection": build_attack_detection(root),
    }
