#!/usr/bin/env bash
# ── collector_daemon.sh ──────────────────────────────────────────────
# Runs on the HOST. Periodically pulls telemetry data from VMs
# to the local filesystem where the dashboard backend reads it.
#
# Usage:
#   bash collector_daemon.sh [--interval 10]
#
# Collects:
#   - Heartbeat JSON from /opt/college-ids/telemetry/heartbeats/
#   - Container stats JSON from /opt/college-ids/telemetry/container_stats/
#   - Monitor state JSON from /opt/college-ids/telemetry/monitor_states/
#   - IDS monitor CSV logs from /opt/college-ids/logs/
#   - Attack run manifests from /opt/college-ids/telemetry/run_manifests/
# ─────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/provisioning/vm_ip_map.sh"

INTERVAL="${1:-10}"
if [[ "$INTERVAL" == "--interval" ]]; then
    INTERVAL="${2:-10}"
fi

SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 -o LogLevel=ERROR"
SSH_USER="root"
SSH_PASS="college-ids-lab"

# Output directories on the host
HEARTBEAT_DIR="$SCRIPT_DIR/telemetry/heartbeats"
CONTAINER_DIR="$SCRIPT_DIR/telemetry/container_stats"
MONITOR_STATE_DIR="$SCRIPT_DIR/telemetry/monitor_states"
MANIFEST_DIR="$SCRIPT_DIR/telemetry/run_manifests"
LOG_DIR="$SCRIPT_DIR/logs"
mkdir -p "$HEARTBEAT_DIR" "$CONTAINER_DIR" "$MONITOR_STATE_DIR" "$MANIFEST_DIR" "$LOG_DIR"

do_ssh() {
    local host="$1"
    shift
    sshpass -p "$SSH_PASS" ssh $SSH_OPTS "$SSH_USER@$host" "$@" 2>/dev/null
}

do_scp_from() {
    local host="$1"
    local remote="$2"
    local local_path="$3"
    sshpass -p "$SSH_PASS" scp $SSH_OPTS "$SSH_USER@$host:$remote" "$local_path" 2>/dev/null || true
}

resolve_reachable_vm_ip() {
    local vm_name="$1"
    local candidate_ips=""
    local ip

    if declare -F vm_ssh_candidate_ips >/dev/null 2>&1; then
        candidate_ips="$(vm_ssh_candidate_ips "$vm_name")"
    fi

    if [ -z "$candidate_ips" ]; then
        candidate_ips="$(vm_ssh_ip "$vm_name")"
    fi

    for ip in $candidate_ips; do
        [ -z "$ip" ] && continue
        if do_ssh "$ip" "echo ok" &>/dev/null; then
            echo "$ip"
            return 0
        fi
    done

    return 1
}

collect_from_vm() {
    local vm_name="$1"
    local ip
    ip=$(resolve_reachable_vm_ip "$vm_name" 2>/dev/null || true)
    if [ -z "$ip" ]; then
        return 1
    fi

    local remote_base="/opt/college-ids"

    # Collect heartbeat
    local hb_remote="$remote_base/telemetry/heartbeats/${vm_name}.json"
    if do_ssh "$ip" "test -f $hb_remote" 2>/dev/null; then
        do_scp_from "$ip" "$hb_remote" "$HEARTBEAT_DIR/${vm_name}.json"
    fi

    # Collect container stats (department VMs only)
    local cs_remote="$remote_base/telemetry/container_stats/${vm_name}.json"
    if do_ssh "$ip" "test -f $cs_remote" 2>/dev/null; then
        do_scp_from "$ip" "$cs_remote" "$CONTAINER_DIR/${vm_name}.json"
    fi

    # Collect explicit monitor health/runtime state for dashboard model status.
    local state_remote="$remote_base/telemetry/monitor_states/${vm_name}.json"
    if do_ssh "$ip" "test -f $state_remote" 2>/dev/null; then
        do_scp_from "$ip" "$state_remote" "$MONITOR_STATE_DIR/${vm_name}.json"
    fi

    # Collect IDS log CSV.
    # Older deployments log under /opt/college-ids/scripts, newer ones under /opt/college-ids/logs.
    local csv_remote_primary="$remote_base/logs/ids_monitor_log.csv"
    local csv_remote_fallback="$remote_base/scripts/ids_monitor_log.csv"
    if do_ssh "$ip" "test -f $csv_remote_primary" 2>/dev/null; then
        do_scp_from "$ip" "$csv_remote_primary" "$LOG_DIR/${vm_name}_ids.csv"
    elif do_ssh "$ip" "test -f $csv_remote_fallback" 2>/dev/null; then
        do_scp_from "$ip" "$csv_remote_fallback" "$LOG_DIR/${vm_name}_ids.csv"
    fi

    # Collect run manifests (usually produced on attacker-vm).
    # Copying from every VM is safe and keeps this resilient to role changes.
    local manifest_remote_glob="$remote_base/telemetry/run_manifests/*.json"
    if do_ssh "$ip" "ls $manifest_remote_glob >/dev/null 2>&1" 2>/dev/null; then
        do_scp_from "$ip" "$manifest_remote_glob" "$MANIFEST_DIR/"
    fi

    return 0
}

echo "=== Telemetry Collector Daemon ==="
echo "    Interval:  ${INTERVAL}s"
echo "    Heartbeat: $HEARTBEAT_DIR/"
echo "    Container: $CONTAINER_DIR/"
echo "    State:     $MONITOR_STATE_DIR/"
echo "    Manifests: $MANIFEST_DIR/"
echo "    Logs:      $LOG_DIR/"
echo "    VMs:       ${ALL_VMS[*]}"
echo ""
echo "Press Ctrl+C to stop."
echo ""

while true; do
    ts=$(date +%H:%M:%S)
    collected=0
    for vm in "${ALL_VMS[@]}"; do
        if collect_from_vm "$vm"; then
            collected=$((collected + 1))
        fi
    done
    echo "[$ts] Collection cycle complete"
    sleep "$INTERVAL"
done
