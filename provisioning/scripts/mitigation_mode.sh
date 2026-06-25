#!/usr/bin/env bash
# ── mitigation_mode.sh ────────────────────────────────────────────────
# Fast toggle/purge helper for mitigation VM.
#
# Usage:
#   bash provisioning/scripts/mitigation_mode.sh status
#   bash provisioning/scripts/mitigation_mode.sh enable
#   bash provisioning/scripts/mitigation_mode.sh disable
#   bash provisioning/scripts/mitigation_mode.sh purge
#
# Actions:
#   enable  - enable mitigation feature for orchestration/dashboard
#   disable - disable feature and stop mitigation runtime (VM + guard)
#   purge   - disable + undefine mitigation VM + delete overlay + remove DHCP host
# ───────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROV_DIR="$(dirname "$SCRIPT_DIR")"
REPO_ROOT="$(dirname "$PROV_DIR")"

MODE_FILE="$PROV_DIR/mitigation_mode.conf"
MITIGATION_VM_NAME="mitigation-vm"
MITIGATION_MAC="52:54:00:D0:00:13"
MITIGATION_IP="10.70.0.13"
OVERLAY_FILE="$PROV_DIR/overlays/${MITIGATION_VM_NAME}.qcow2"
GUARD_SCRIPT="$SCRIPT_DIR/mitigation_guard.sh"
DHCP_HOST_XML="<host mac='${MITIGATION_MAC}' name='${MITIGATION_VM_NAME}' ip='${MITIGATION_IP}'/>"

ACTION="${1:-status}"

load_mode() {
    if [ -f "$MODE_FILE" ]; then
        # shellcheck disable=SC1090
        source "$MODE_FILE"
    fi
    MITIGATION_ENABLED="${MITIGATION_ENABLED:-1}"
}

write_mode() {
    local enabled="$1"
    cat >"$MODE_FILE" <<EOF
# Mitigation feature switch:
#   1 = enabled (default, mitigation VM + guard behavior active)
#   0 = disabled (mitigation hidden/removed from active workflows)
MITIGATION_ENABLED=${enabled}
EOF
    echo "[OK] Updated mitigation mode: MITIGATION_ENABLED=${enabled}"
}

guard_pids() {
    ps -eo pid=,args= | awk -v script="$GUARD_SCRIPT" 'index($0, script) > 0 && index($0, "awk") == 0 {print $1}'
}

stop_guard() {
    local pids=()
    mapfile -t pids < <(guard_pids)
    if [ "${#pids[@]}" -eq 0 ]; then
        echo "[SKIP] mitigation guard already stopped"
        return
    fi
    for pid in "${pids[@]}"; do
        echo "[STOP] mitigation guard PID $pid"
        kill "$pid" 2>/dev/null || true
    done
}

stop_mitigation_vm() {
    local state
    state="$(virsh domstate "$MITIGATION_VM_NAME" 2>/dev/null || true)"
    state="${state:-not defined}"
    if [[ "$state" != "running" ]]; then
        echo "[SKIP] $MITIGATION_VM_NAME is $state"
        return
    fi

    echo "[STOP] $MITIGATION_VM_NAME (graceful)"
    virsh shutdown "$MITIGATION_VM_NAME" >/dev/null 2>&1 || true
    sleep 2

    state="$(virsh domstate "$MITIGATION_VM_NAME" 2>/dev/null || true)"
    if [[ "$state" == "running" ]]; then
        echo "[FORCE] $MITIGATION_VM_NAME"
        virsh destroy "$MITIGATION_VM_NAME" >/dev/null 2>&1 || true
    fi
}

purge_vm_definition() {
    if virsh dominfo "$MITIGATION_VM_NAME" >/dev/null 2>&1; then
        echo "[UNDEFINE] $MITIGATION_VM_NAME"
        virsh undefine "$MITIGATION_VM_NAME" >/dev/null 2>&1 || {
            echo "[WARN] Could not undefine $MITIGATION_VM_NAME"
        }
    else
        echo "[SKIP] $MITIGATION_VM_NAME not defined in libvirt"
    fi

    if [ -f "$OVERLAY_FILE" ]; then
        rm -f "$OVERLAY_FILE"
        echo "[DELETE] $OVERLAY_FILE"
    else
        echo "[SKIP] No mitigation overlay file to remove"
    fi
}

remove_dhcp_host() {
    if ! virsh net-info mgmt-net >/dev/null 2>&1; then
        echo "[SKIP] mgmt-net not defined"
        return
    fi

    if ! virsh net-dumpxml mgmt-net 2>/dev/null | grep -q "name=['\"]${MITIGATION_VM_NAME}['\"]"; then
        echo "[SKIP] mitigation DHCP reservation already absent"
        return
    fi

    echo "[UPDATE] Removing mitigation DHCP reservation from mgmt-net"
    if ! virsh net-update mgmt-net delete ip-dhcp-host "$DHCP_HOST_XML" --live --config >/dev/null 2>&1; then
        echo "[WARN] Could not remove mitigation DHCP reservation (insufficient privilege or incompatible XML)"
    fi
}

cleanup_telemetry_files() {
    rm -f \
        "$REPO_ROOT/telemetry/heartbeats/${MITIGATION_VM_NAME}.json" \
        "$REPO_ROOT/telemetry/container_stats/${MITIGATION_VM_NAME}.json" \
        "$REPO_ROOT/telemetry/monitor_states/${MITIGATION_VM_NAME}.json" \
        "$REPO_ROOT/logs/${MITIGATION_VM_NAME}_ids.csv"
}

print_status() {
    local state
    local pids=()
    load_mode
    state="$(virsh domstate "$MITIGATION_VM_NAME" 2>/dev/null || true)"
    state="${state:-not defined}"
    mapfile -t pids < <(guard_pids)

    echo "Mitigation mode: $([ "$MITIGATION_ENABLED" = "1" ] && echo "enabled" || echo "disabled")"
    echo "Mitigation VM:   $state"
    if [ "${#pids[@]}" -gt 0 ]; then
        echo "Guard process:   running (PID(s): ${pids[*]})"
    else
        echo "Guard process:   stopped"
    fi
}

case "$ACTION" in
    status)
        print_status
        ;;
    enable)
        write_mode 1
        print_status
        ;;
    disable)
        write_mode 0
        stop_guard
        stop_mitigation_vm
        cleanup_telemetry_files
        print_status
        ;;
    purge)
        write_mode 0
        stop_guard
        stop_mitigation_vm
        purge_vm_definition
        remove_dhcp_host
        cleanup_telemetry_files
        print_status
        ;;
    *)
        echo "Usage: bash provisioning/scripts/mitigation_mode.sh {status|enable|disable|purge}"
        exit 1
        ;;
esac
