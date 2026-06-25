#!/usr/bin/env bash
# ── setup_ids_runtime.sh ─────────────────────────────────────────────
# Ensure IDS runtime dependencies and services are healthy on lab VMs.
#
# This script is intended for both legacy and segmented lab states.
# It can re-bootstrap VMs, create/update the shared Python venv, install
# required packages, and restart IDS-related services.
#
# Usage:
#   bash provisioning/scripts/setup_ids_runtime.sh
#   bash provisioning/scripts/setup_ids_runtime.sh --phase daily-build
#   bash provisioning/scripts/setup_ids_runtime.sh --phase demo-full
#   bash provisioning/scripts/setup_ids_runtime.sh --skip-bootstrap
# ─────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROV_DIR="$(dirname "$SCRIPT_DIR")"
source "$PROV_DIR/vm_ip_map.sh"

SSH_USER="root"
SSH_PASS="college-ids-lab"
SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=8 -o LogLevel=ERROR"

PHASE="daily-build"
SKIP_BOOTSTRAP=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --phase)
            PHASE="${2:-daily-build}"
            shift 2
            ;;
        --skip-bootstrap)
            SKIP_BOOTSTRAP=1
            shift
            ;;
        *)
            echo "Usage: bash provisioning/scripts/setup_ids_runtime.sh [--phase daily-build|demo-full] [--skip-bootstrap]"
            exit 1
            ;;
    esac
done

case "$PHASE" in
    daily-build)
        TARGET_VMS=("${DAILY_BUILD_VMS[@]}")
        ;;
    demo-full)
        TARGET_VMS=("${ALL_VMS[@]}")
        ;;
    *)
        echo "[ERROR] Unknown phase: $PHASE"
        echo "        Use --phase daily-build or --phase demo-full"
        exit 1
        ;;
esac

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

resolve_reachable_vm_ip() {
    local vm_name="$1"
    local candidates=""
    local ip

    if declare -F vm_ssh_candidate_ips >/dev/null 2>&1; then
        candidates="$(vm_ssh_candidate_ips "$vm_name")"
    fi

    if [ -z "$candidates" ]; then
        candidates="$(vm_ssh_ip "$vm_name") $(vm_mgmt_ip "$vm_name")"
    fi

    for ip in $candidates; do
        [ -z "$ip" ] && continue
        if do_ssh "$ip" "echo ok" >/dev/null 2>&1; then
            echo "$ip"
            return 0
        fi
    done

    return 1
}

vm_role() {
    case "$1" in
        router-vm) echo "router" ;;
        attacker-vm) echo "attacker" ;;
        mitigation-vm) echo "mitigation" ;;
        dept-*) echo "department" ;;
        *) echo "sensor" ;;
    esac
}

setup_runtime_on_vm() {
    local vm_name="$1"
    local role="$2"
    local ip="$3"

    echo "[RUNTIME] $vm_name ($role) at $ip"

    local monitor_restart_line=""
    if [[ "$role" == "router" || "$role" == "department" ]]; then
        monitor_restart_line='rc-service ids-monitor restart >/dev/null 2>&1 || rc-service ids-monitor start >/dev/null 2>&1 || true'
    fi

    local dept_runtime_lines=""
    if [[ "$role" == "department" ]]; then
        dept_runtime_lines='rc-service docker start >/dev/null 2>&1 || true
rc-service ids-container-stats restart >/dev/null 2>&1 || rc-service ids-container-stats start >/dev/null 2>&1 || true
if [ -f /opt/college-ids/docker-compose.yml ]; then
  cd /opt/college-ids && docker-compose up -d >/dev/null 2>&1 || true
fi'
    fi

    do_ssh "$ip" "sh -s" <<EOF
set -e

apk add --no-cache python3 py3-pip py3-numpy py3-scipy py3-scikit-learn py3-joblib py3-scapy >/dev/null 2>&1 || true

if [ ! -x /opt/college-ids/.venv/bin/python3 ]; then
    python3 -m venv --system-site-packages /opt/college-ids/.venv >/dev/null 2>&1 || true
fi

if [ -x /opt/college-ids/.venv/bin/python3 ]; then
    /opt/college-ids/.venv/bin/python3 -m pip install --no-cache-dir -q scapy >/dev/null 2>&1 || true
fi

rc-service ids-heartbeat restart >/dev/null 2>&1 || rc-service ids-heartbeat start >/dev/null 2>&1 || true
${monitor_restart_line}
${dept_runtime_lines}
EOF

    do_ssh "$ip" "rc-service ids-heartbeat status >/dev/null 2>&1 && echo '  [OK] ids-heartbeat' || echo '  [WARN] ids-heartbeat not running'"

    if [[ "$role" == "router" || "$role" == "department" ]]; then
        do_ssh "$ip" "rc-service ids-monitor status >/dev/null 2>&1 && echo '  [OK] ids-monitor' || echo '  [WARN] ids-monitor not running'"
    fi

    if [[ "$role" == "department" ]]; then
        do_ssh "$ip" "rc-service ids-container-stats status >/dev/null 2>&1 && echo '  [OK] ids-container-stats' || echo '  [WARN] ids-container-stats not running'"
    fi

    do_ssh "$ip" "if [ -x /opt/college-ids/.venv/bin/python3 ]; then /opt/college-ids/.venv/bin/python3 -c 'import joblib, numpy, scapy.all' >/dev/null 2>&1 && echo '  [OK] python deps import check' || echo '  [WARN] python deps import check failed'; else echo '  [WARN] venv not found'; fi"
}

require_command sshpass
require_command bash

echo "=== IDS Runtime Setup ==="
echo "Phase: $PHASE"
echo "Skip bootstrap: $SKIP_BOOTSTRAP"
echo "Targets: ${TARGET_VMS[*]}"
echo ""

for vm in "${TARGET_VMS[@]}"; do
    role="$(vm_role "$vm")"
    dept="$(vm_dept_slug "$vm")"

    echo "----- $vm -----"

    if [[ "$SKIP_BOOTSTRAP" -eq 0 ]]; then
        bash "$SCRIPT_DIR/bootstrap_vm.sh" "$vm" --role "$role"
    fi

    ip="$(resolve_reachable_vm_ip "$vm" || true)"
    if [[ -z "$ip" ]]; then
        echo "[ERROR] Could not reach $vm via SSH after bootstrap/runtime setup."
        continue
    fi

    setup_runtime_on_vm "$vm" "$role" "$ip"
    echo ""
done

echo "Completed IDS runtime setup for phase: $PHASE"
echo "Next: keep collector running so dashboard updates continuously: bash collector_daemon.sh --interval 5"
