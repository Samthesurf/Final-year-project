#!/usr/bin/env bash
# ── run_segmented_activity_demo.sh ───────────────────────────────────
# Generate routed multi-VM activity for the segmented daily-build lab.
#
# What this does:
#   1) Verifies SSH reachability for router, attacker, and 3 segmented dept VMs
#   2) Generates benign cross-subnet HTTP traffic from attacker-vm
#   3) Runs three attacker scenarios (http_flood, tcp_flood, dictionary_bruteforce)
#   4) Adds inter-department ICMP fan-out for extra routed movement
#   5) Pulls manifests and logs back to host for dashboard visibility
#
# Usage:
#   bash provisioning/scripts/run_segmented_activity_demo.sh [run_id_prefix]
#
# Optional environment variables:
#   BENIGN_COUNT=300 HTTP_DURATION=20 TCP_DURATION=20 BRUTE_WORKERS=3 PING_COUNT=6
# ─────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROV_DIR="$(dirname "$SCRIPT_DIR")"
REPO_ROOT="$(dirname "$PROV_DIR")"

SSH_USER="root"
SSH_PASS="college-ids-lab"
SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR"

REMOTE_BASE="/opt/college-ids"

ROUTER_IP="10.50.0.2"
ATTACKER_IP="10.50.0.3"
COMPUTER_IP="10.60.13.3"
ELECTRICAL_IP="10.60.12.3"
MECHANICAL_IP="10.60.18.3"

RUN_ID_PREFIX="${1:-segmented_demo_$(date +%Y%m%d_%H%M%S)}"
BENIGN_COUNT="${BENIGN_COUNT:-300}"
HTTP_DURATION="${HTTP_DURATION:-20}"
TCP_DURATION="${TCP_DURATION:-20}"
BRUTE_WORKERS="${BRUTE_WORKERS:-3}"
PING_COUNT="${PING_COUNT:-6}"

MANIFEST_DIR="$REPO_ROOT/telemetry/run_manifests"
LOG_DIR="$REPO_ROOT/logs"
TRAFFIC_LOG_DIR="$REPO_ROOT/traffic_logs"
mkdir -p "$MANIFEST_DIR" "$LOG_DIR" "$TRAFFIC_LOG_DIR"

require_command() {
    local cmd="$1"
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[ERROR] Missing required command: $cmd"
        exit 1
    fi
}

do_ssh() {
    local host="$1"
    shift
    sshpass -p "$SSH_PASS" ssh $SSH_OPTS "$SSH_USER@$host" "$@"
}

do_scp_from() {
    local host="$1"
    local remote_path="$2"
    local local_path="$3"
    sshpass -p "$SSH_PASS" scp $SSH_OPTS "$SSH_USER@$host:$remote_path" "$local_path" 2>/dev/null || true
}

wait_for_ssh() {
    local ip="$1"
    local retries="${2:-40}"
    local i
    for i in $(seq 1 "$retries"); do
        if do_ssh "$ip" "echo ok" >/dev/null 2>&1; then
            echo "[OK] SSH reachable at $ip"
            return 0
        fi
        sleep 2
    done
    echo "[ERROR] SSH not reachable at $ip"
    return 1
}

copy_vm_ids_log() {
    local vm_name="$1"
    local ip="$2"
    local csv_primary="$REMOTE_BASE/logs/ids_monitor_log.csv"
    local csv_fallback="$REMOTE_BASE/scripts/ids_monitor_log.csv"

    if do_ssh "$ip" "test -f $csv_primary" >/dev/null 2>&1; then
        do_scp_from "$ip" "$csv_primary" "$LOG_DIR/${vm_name}_ids.csv"
        return
    fi

    if do_ssh "$ip" "test -f $csv_fallback" >/dev/null 2>&1; then
        do_scp_from "$ip" "$csv_fallback" "$LOG_DIR/${vm_name}_ids.csv"
    fi
}

copy_manifests() {
    local ip="$1"
    local remote_glob="$REMOTE_BASE/telemetry/run_manifests/*.json"
    if do_ssh "$ip" "ls $remote_glob >/dev/null 2>&1" >/dev/null 2>&1; then
        do_scp_from "$ip" "$remote_glob" "$MANIFEST_DIR/"
    fi
}

copy_attacker_traffic_logs() {
    local ip="$1"
    local remote_csv="$REMOTE_BASE/traffic_logs/${RUN_ID_PREFIX}_benign.csv"
    local remote_jsonl="$REMOTE_BASE/traffic_logs/attack_runner.jsonl"

    if do_ssh "$ip" "test -f $remote_csv" >/dev/null 2>&1; then
        do_scp_from "$ip" "$remote_csv" "$TRAFFIC_LOG_DIR/${RUN_ID_PREFIX}_benign.csv"
    fi
    if do_ssh "$ip" "test -f $remote_jsonl" >/dev/null 2>&1; then
        do_scp_from "$ip" "$remote_jsonl" "$TRAFFIC_LOG_DIR/attack_runner.jsonl"
    fi
}

require_command sshpass

echo "=== Segmented Activity Demo ==="
echo "Run ID prefix: $RUN_ID_PREFIX"
echo ""

echo "[1/5] Waiting for VM SSH reachability..."
wait_for_ssh "$ROUTER_IP"
wait_for_ssh "$ATTACKER_IP"
wait_for_ssh "$COMPUTER_IP"
wait_for_ssh "$ELECTRICAL_IP"
wait_for_ssh "$MECHANICAL_IP"

echo ""
echo "[2/5] Generating benign routed traffic from attacker-vm..."
do_ssh "$ATTACKER_IP" "python3 $REMOTE_BASE/scripts/benign_http_generator.py \
  --target http://$COMPUTER_IP:8080/ \
  --target http://$ELECTRICAL_IP:8080/health \
  --target http://$MECHANICAL_IP:8080/metrics \
  --count $BENIGN_COUNT \
  --concurrency 4 \
  --min-delay 0.10 \
  --max-delay 0.40 \
  --run-id ${RUN_ID_PREFIX}_benign \
  --log-file $REMOTE_BASE/traffic_logs/${RUN_ID_PREFIX}_benign.csv"

echo ""
echo "[3/5] Running attacker scenarios from attacker-vm..."
do_ssh "$ATTACKER_IP" "python3 $REMOTE_BASE/scripts/attack_runner.py http_flood \
  --url http://$COMPUTER_IP:8080/ \
  --workers 12 \
  --duration $HTTP_DURATION \
  --run-id ${RUN_ID_PREFIX}_http_flood"

sleep 2

do_ssh "$ATTACKER_IP" "python3 $REMOTE_BASE/scripts/attack_runner.py tcp_flood \
  --host $ELECTRICAL_IP \
  --port 8080 \
  --workers 16 \
  --duration $TCP_DURATION \
  --payload-size 256 \
  --run-id ${RUN_ID_PREFIX}_tcp_flood"

sleep 2

do_ssh "$ATTACKER_IP" "python3 $REMOTE_BASE/scripts/attack_runner.py dictionary_bruteforce \
  --url http://$MECHANICAL_IP:8080/login \
  --username labuser \
  --password wrong1 \
  --password wrong2 \
  --password labpass123 \
  --workers $BRUTE_WORKERS \
  --stop-on-success \
  --run-id ${RUN_ID_PREFIX}_brute"

echo ""
echo "[4/5] Adding inter-department ICMP fan-out..."
do_ssh "$COMPUTER_IP" "ping -c $PING_COUNT $ELECTRICAL_IP >/dev/null && ping -c $PING_COUNT $MECHANICAL_IP >/dev/null"
do_ssh "$ELECTRICAL_IP" "ping -c $PING_COUNT $COMPUTER_IP >/dev/null && ping -c $PING_COUNT $MECHANICAL_IP >/dev/null"
do_ssh "$MECHANICAL_IP" "ping -c $PING_COUNT $COMPUTER_IP >/dev/null && ping -c $PING_COUNT $ELECTRICAL_IP >/dev/null"

echo ""
echo "[5/5] Syncing artifacts back to host..."
copy_manifests "$ATTACKER_IP"
copy_attacker_traffic_logs "$ATTACKER_IP"

copy_vm_ids_log "router-vm" "$ROUTER_IP"
copy_vm_ids_log "dept-computer-vm" "$COMPUTER_IP"
copy_vm_ids_log "dept-electrical-vm" "$ELECTRICAL_IP"
copy_vm_ids_log "dept-mechanical-vm" "$MECHANICAL_IP"

echo ""
echo "Done. Routed benign + attack movement completed."
echo "Artifacts synced:"
echo "  - $MANIFEST_DIR"
echo "  - $TRAFFIC_LOG_DIR"
echo "  - $LOG_DIR"