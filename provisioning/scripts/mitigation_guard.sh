#!/usr/bin/env bash
# ── mitigation_guard.sh ────────────────────────────────────────────────
# Host-side mitigation watcher:
#   If mitigation-vm is running, stop active attack activity immediately.
#
# What it enforces:
#   1) Stops local host attack scripts if they are running
#   2) Shuts down attacker-vm (force-off fallback) to halt attack traffic
#
# Usage:
#   bash provisioning/scripts/mitigation_guard.sh [--interval 2]
# ────────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROV_DIR="$(dirname "$SCRIPT_DIR")"
source "$PROV_DIR/vm_ip_map.sh"

MITIGATION_VM_NAME="${MITIGATION_VM:-mitigation-vm}"
ATTACKER_VM_NAME="attacker-vm"
INTERVAL=2
ATTACKER_SHUTDOWN_TIMEOUT=12

while [[ $# -gt 0 ]]; do
    case "$1" in
        --interval)
            INTERVAL="${2:-2}"
            shift 2
            ;;
        *)
            echo "Usage: bash provisioning/scripts/mitigation_guard.sh [--interval 2]"
            exit 1
            ;;
    esac
done

vm_state() {
    local vm="$1"
    virsh domstate "$vm" 2>/dev/null || echo "undefined"
}

stop_host_attack_processes() {
    local pids=()
    mapfile -t pids < <(
        ps -eo pid=,args= \
            | awk '
                $0 ~ /traffic\/attack_runner\.py/ && $0 !~ /awk/ {print $1}
                $0 ~ /run_segmented_activity_demo\.sh/ && $0 !~ /awk/ {print $1}
            '
    )

    if [ "${#pids[@]}" -eq 0 ]; then
        return
    fi

    echo "[MITIGATION] Stopping host attack processes: ${pids[*]}"
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
}

stop_attacker_vm() {
    local state
    local i

    state="$(vm_state "$ATTACKER_VM_NAME")"
    if [[ "$state" != "running" ]]; then
        return
    fi

    echo "[MITIGATION] $MITIGATION_VM_NAME is ON -> stopping $ATTACKER_VM_NAME"
    virsh shutdown "$ATTACKER_VM_NAME" >/dev/null 2>&1 || true

    for i in $(seq 1 "$ATTACKER_SHUTDOWN_TIMEOUT"); do
        state="$(vm_state "$ATTACKER_VM_NAME")"
        if [[ "$state" != "running" ]]; then
            echo "[MITIGATION] $ATTACKER_VM_NAME stopped ($state)"
            return
        fi
        sleep 1
    done

    echo "[MITIGATION] Forcing $ATTACKER_VM_NAME off"
    virsh destroy "$ATTACKER_VM_NAME" >/dev/null 2>&1 || true
}

echo "=== Mitigation Guard ==="
echo "Watching VM: $MITIGATION_VM_NAME"
echo "Attack source VM: $ATTACKER_VM_NAME"
echo "Poll interval: ${INTERVAL}s"
echo ""

last_mitigation_state=""
trap 'echo ""; echo "Mitigation guard stopped."; exit 0' INT TERM

while true; do
    mitigation_state="$(vm_state "$MITIGATION_VM_NAME")"

    if [[ "$mitigation_state" == "running" ]]; then
        if [[ "$last_mitigation_state" != "running" ]]; then
            echo "[MITIGATION] $MITIGATION_VM_NAME is running. Emergency stop is active."
        fi
        stop_host_attack_processes
        stop_attacker_vm
    elif [[ "$last_mitigation_state" == "running" ]]; then
        echo "[MITIGATION] $MITIGATION_VM_NAME is off. Emergency stop is inactive."
    fi

    last_mitigation_state="$mitigation_state"
    sleep "$INTERVAL"
done
