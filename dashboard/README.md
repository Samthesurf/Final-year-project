# Dashboard

The dashboard is intentionally file-driven so it can connect to the current IDS monitor immediately.

## What It Reads
- IDS CSV logs:
  - `ids_monitor_log.csv`
  - `logs/*.csv`
  - `logs/**/*.csv`
- optional heartbeats:
  - `telemetry/heartbeats/*.json`
- optional container stats:
  - `telemetry/container_stats/*.json`
- optional run manifests:
  - `telemetry/run_manifests/*.json`
- optional attack lifecycle logs:
  - `traffic_logs/attack_runner.jsonl`
  - `traffic_logs/attack_runner*.jsonl`
- model context:
  - `ids_model_metadata.json`
  - `TRAINING_RUN_RESULTS.md`
  - `TRAINING_RUN_RESULTS_ALL_DATA.md`
- topology source:
  - `orchestration/college_topology.json`

## Run
```bash
python dashboard_server.py
```

Then open:
```text
http://127.0.0.1:8787
```

## Expected Telemetry Schemas

### Heartbeat file
```json
{
  "node_name": "dept-computer-vm",
  "department": "computer",
  "role": "department",
  "status": "online",
  "ip": "10.60.13.20",
  "last_seen": "2026-04-11T14:40:00",
  "load_avg_1m": 0.21,
  "memory_percent": 31.4,
  "disk_percent": 52.0
}
```

### Container stats file
```json
{
  "node_name": "dept-computer-vm",
  "department": "computer",
  "runtime": "docker",
  "generated_at": "2026-04-11T14:40:00",
  "running": 6,
  "stopped": 0,
  "under_attack": 1,
  "containers": [
    {
      "name": "cpe-pc-01",
      "status": "running",
      "image": "python:3.12-alpine",
      "service": "cpe",
      "cpu_percent": 2.1,
      "memory_percent": 5.8
    }
  ]
}
```

### Run manifest
```json
{
  "run_id": "http_demo_01",
  "scenario": "http_flood",
  "started_at": "2026-04-11T14:45:00",
  "finished_at": "2026-04-11T14:45:15",
  "status": "completed",
  "target": {
    "url": "http://10.60.13.20:8080/"
  },
  "parameters": {
    "workers": 10,
    "duration": 15.0
  },
  "results": {
    "attempts": 840,
    "successes": 840,
    "http_errors": 0,
    "errors": 0
  }
}
```

## Notes
- The frontend is plain HTML, CSS, and JavaScript with no build step.
- The backend is Python standard library only.
- The dashboard stays useful even when only `ids_monitor_log.csv` exists.

## Attack vs Detection View

The dashboard includes an **Attack vs Detection** panel that separates:

1. **Attack launched** (ground truth from attacker tooling)
2. **IDS detected** (model output from monitor CSV logs)

To make correlation reliable, use the same `run_id` on both sides:

```bash
# IDS side
python pi_ids_monitor.py --scenario http_flood --run-id http_demo_01 --log-file logs/http_flood_run_01.csv

# Attacker side
python traffic/attack_runner.py http_flood \
  --url http://10.60.13.20:8080/ \
  --run-id http_demo_01
```

## Multi-VM Wiring

If attacker and dashboard run on different VMs, copy attack files to the dashboard host:

- `traffic_logs/attack_runner.jsonl`
- `telemetry/run_manifests/*.json`

The dashboard host also needs IDS logs (`ids_monitor_log.csv` or `logs/*.csv`).

With all three feeds present (attack lifecycle, run manifests, IDS logs), the UI shows:

- active attack runs
- detected / pending / missed status per run
- detection latency for each run
