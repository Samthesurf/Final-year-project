#!/usr/bin/env bash
# ── lab_control.sh ───────────────────────────────────────────────────
# Quick start, stop, and status for the college IDS lab VMs.
#
# Usage:
#   sudo bash lab_control.sh start [--phase daily-build|demo-full]
#   sudo bash lab_control.sh stop  [--phase daily-build|demo-full]
#   sudo bash lab_control.sh status
#   sudo bash lab_control.sh ssh <vm-name>
#   sudo bash lab_control.sh mitigation-on
#   sudo bash lab_control.sh mitigation-off
#   sudo bash lab_control.sh mitigation-status
# ─────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROV_DIR="$(dirname "$SCRIPT_DIR")"
source "$PROV_DIR/vm_ip_map.sh"
MITIGATION_MODE_FILE="$PROV_DIR/mitigation_mode.conf"
if [ -f "$MITIGATION_MODE_FILE" ]; then
    # shellcheck disable=SC1090
    source "$MITIGATION_MODE_FILE"
fi
MITIGATION_ENABLED="${MITIGATION_ENABLED:-1}"

ACTION="${1:-status}"
PHASE="${2:-daily-build}"
if [[ "${2:-}" == "--phase" ]]; then
    PHASE="${3:-daily-build}"
fi

case "$PHASE" in
    daily-build) VMS=("${DAILY_BUILD_VMS[@]}") ;;
    demo-full)   VMS=("${ALL_VMS[@]}") ;;
    *)           VMS=("${ALL_VMS[@]}") ;;
esac

MITIGATION_VM_NAME="${MITIGATION_VM:-mitigation-vm}"
GUARD_SCRIPT="$SCRIPT_DIR/mitigation_guard.sh"
GUARD_LOG="/tmp/mitigation_guard.log"

mitigation_enabled() {
    [[ "${MITIGATION_ENABLED:-1}" == "1" ]]
}

guard_pids() {
    ps -eo pid=,args= | awk -v script="$GUARD_SCRIPT" 'index($0, script) > 0 && index($0, "awk") == 0 {print $1}'
}

start_mitigation_guard() {
    if [ ! -f "$GUARD_SCRIPT" ]; then
        echo "[WARN] mitigation guard script not found: $GUARD_SCRIPT"
        return
    fi

    local pids=()
    mapfile -t pids < <(guard_pids)
    if [ "${#pids[@]}" -gt 0 ]; then
        echo "[SKIP]  mitigation guard already running (PID(s): ${pids[*]})"
        return
    fi

    nohup bash "$GUARD_SCRIPT" --interval 2 >"$GUARD_LOG" 2>&1 &
    echo "[START] mitigation guard (log: $GUARD_LOG)"
}

stop_mitigation_guard() {
    local pids=()
    mapfile -t pids < <(guard_pids)
    if [ "${#pids[@]}" -eq 0 ]; then
        echo "[SKIP]  mitigation guard already stopped"
        return
    fi

    for pid in "${pids[@]}"; do
        echo "[STOP]  mitigation guard (PID $pid)"
        kill "$pid" 2>/dev/null || true
    done
}

print_mitigation_status() {
    local m_state
    local pids=()
    m_state="$(virsh domstate "$MITIGATION_VM_NAME" 2>/dev/null || true)"
    m_state="${m_state:-not defined}"
    mapfile -t pids < <(guard_pids)

    echo "── Mitigation ──"
    echo "  VM:    $MITIGATION_VM_NAME ($m_state)"
    if [ "${#pids[@]}" -gt 0 ]; then
        echo "  Guard: running (PID(s): ${pids[*]})"
    else
        echo "  Guard: stopped"
    fi
}

case "$ACTION" in
    start)
        echo "=== Starting lab VMs ($PHASE) ==="
        # Start in order: router → attacker → departments
        for vm in router-vm attacker-vm; do
            for v in "${VMS[@]}"; do
                if [[ "$v" == "$vm" ]]; then
                    state=$(virsh domstate "$vm" 2>/dev/null || echo "shut off")
                    if [[ "$state" == "running" ]]; then
                        echo "[SKIP]  $vm already running"
                    else
                        echo "[START] $vm"
                        virsh start "$vm" 2>/dev/null || echo "       (not defined)"
                    fi
                    sleep 2
                fi
            done
        done
        for vm in "${VMS[@]}"; do
            if [[ "$vm" != "router-vm" && "$vm" != "attacker-vm" ]]; then
                state=$(virsh domstate "$vm" 2>/dev/null || echo "shut off")
                if [[ "$state" == "running" ]]; then
                    echo "[SKIP]  $vm already running"
                else
                    echo "[START] $vm"
                    virsh start "$vm" 2>/dev/null || echo "       (not defined)"
                fi
                sleep 1
            fi
        done
        echo ""
        if mitigation_enabled; then
            start_mitigation_guard
        fi
        echo ""
        virsh list --all
        ;;

    stop)
        echo "=== Stopping lab VMs ($PHASE) ==="
        # Stop in reverse order: departments → attacker → router
        for vm in $(printf '%s\n' "${VMS[@]}" | tac); do
            state=$(virsh domstate "$vm" 2>/dev/null || echo "shut off")
            if [[ "$state" == "running" ]]; then
                echo "[STOP]  $vm (graceful shutdown)"
                virsh shutdown "$vm" 2>/dev/null || virsh destroy "$vm" 2>/dev/null || true
            else
                echo "[SKIP]  $vm already stopped"
            fi
        done
        echo ""
        echo "Waiting for VMs to shut down..."
        sleep 5
        stop_mitigation_guard
        echo ""
        virsh list --all
        ;;

    status)
        echo "=== Lab Status ==="
        echo ""
        echo "── VMs ──"
        virsh list --all 2>/dev/null || echo "No VMs defined."
        echo ""
        echo "── Networks ──"
        virsh net-list --all 2>/dev/null || echo "No networks defined."
        echo ""
        echo "── IP Assignments ──"
        printf "  %-24s  %-15s  %-15s\n" "VM" "Campus IP" "Mgmt IP"
        printf "  %-24s  %-15s  %-15s\n" "──────────────────────" "─────────────" "─────────────"
        for vm in "${ALL_VMS[@]}"; do
            printf "  %-24s  %-15s  %-15s\n" \
                "$vm" \
                "$(vm_campus_ip "$vm")" \
                "$(vm_mgmt_ip "$vm")"
        done
        echo ""
        if mitigation_enabled; then
            print_mitigation_status
        fi
        ;;

    ssh)
        TARGET_VM="${2:?Usage: lab_control.sh ssh <vm-name>}"
        IP=$(vm_mgmt_ip "$TARGET_VM")
        if [ -z "$IP" ]; then
            echo "[ERROR] No mgmt IP found for $TARGET_VM"
            exit 1
        fi
        echo "Connecting to $TARGET_VM at $IP..."
        sshpass -p "college-ids-lab" ssh \
            -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null \
            "root@$IP"
        ;;

    mitigation-on)
        if ! mitigation_enabled; then
            echo "[DISABLED] Mitigation mode is disabled."
            echo "           Enable it with: bash provisioning/scripts/mitigation_mode.sh enable"
            exit 0
        fi
        echo "=== Enabling mitigation mode ==="
        state="$(virsh domstate "$MITIGATION_VM_NAME" 2>/dev/null || true)"
        state="${state:-not defined}"
        if [[ "$state" == "running" ]]; then
            echo "[SKIP]  $MITIGATION_VM_NAME already running"
        else
            echo "[START] $MITIGATION_VM_NAME"
            virsh start "$MITIGATION_VM_NAME" 2>/dev/null || echo "       (not defined)"
        fi
        start_mitigation_guard
        echo ""
        print_mitigation_status
        ;;

    mitigation-off)
        if ! mitigation_enabled; then
            echo "[DISABLED] Mitigation mode is disabled."
            exit 0
        fi
        echo "=== Disabling mitigation mode ==="
        state="$(virsh domstate "$MITIGATION_VM_NAME" 2>/dev/null || true)"
        state="${state:-not defined}"
        if [[ "$state" == "running" ]]; then
            echo "[STOP]  $MITIGATION_VM_NAME (graceful shutdown)"
            virsh shutdown "$MITIGATION_VM_NAME" 2>/dev/null || virsh destroy "$MITIGATION_VM_NAME" 2>/dev/null || true
        else
            echo "[SKIP]  $MITIGATION_VM_NAME already stopped"
        fi
        echo ""
        print_mitigation_status
        ;;

    mitigation-status)
        if ! mitigation_enabled; then
            echo "=== Mitigation Status ==="
            echo "Mitigation mode: disabled"
            exit 0
        fi
        echo "=== Mitigation Status ==="
        print_mitigation_status
        ;;

    *)
        echo "Usage: lab_control.sh {start|stop|status|ssh|mitigation-on|mitigation-off|mitigation-status} [--phase daily-build|demo-full]"
        exit 1
        ;;
esac
