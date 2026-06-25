#!/usr/bin/env bash
# ── segment_daily_build.sh ───────────────────────────────────────────
# Pilot subnet segmentation for daily-build VMs.
#
# Performs Step 3 + Step 4:
#   1) Defines/starts three department subnet networks
#   2) Rewires router + three department VMs from campus-backbone
#      to per-department networks using persistent (--config) changes
#
# Networks created:
#   - dept-computer-net   (10.60.13.0/29)
#   - dept-electrical-net (10.60.12.0/29)
#   - dept-mechanical-net (10.60.18.0/29)
#
# IMPORTANT:
#   - Run as root or with sudo.
#   - Target VMs must be shut off before running.
#
# Usage:
#   sudo bash provisioning/scripts/segment_daily_build.sh
# ─────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROV_DIR="$(dirname "$SCRIPT_DIR")"
NETWORK_DIR="$PROV_DIR/networks"

TARGET_VMS=(
    router-vm
    dept-computer-vm
    dept-electrical-vm
    dept-mechanical-vm
)

PILOT_NETWORKS=(
    dept-computer-net
    dept-electrical-net
    dept-mechanical-net
)

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERROR] Run as root (sudo bash provisioning/scripts/segment_daily_build.sh)."
    exit 1
fi

require_vm_off() {
    local vm="$1"
    local state
    state="$(virsh domstate "$vm" 2>/dev/null || true)"
    if [[ "$state" == "running" ]]; then
        echo "[ERROR] $vm is running. Shut it off before segmentation."
        echo "        sudo virsh shutdown $vm"
        exit 1
    fi
}

detach_network_if_present() {
    local vm="$1"
    local net="$2"
    local macs=()

    mapfile -t macs < <(virsh domiflist "$vm" | awk -v n="$net" '$3==n{print $5}')

    if [ "${#macs[@]}" -eq 0 ]; then
        echo "[SKIP]  $vm has no interface on $net"
        return
    fi

    for mac in "${macs[@]}"; do
        echo "[DETACH] $vm $net ($mac)"
        virsh detach-interface --domain "$vm" --type network --mac "$mac" --config
    done
}

attach_network_if_missing() {
    local vm="$1"
    local net="$2"
    local mac="$3"

    if virsh domiflist "$vm" | awk -v n="$net" '$3==n{found=1} END{exit !found}'; then
        echo "[SKIP]  $vm already attached to $net"
        return
    fi

    echo "[ATTACH] $vm -> $net ($mac)"
    virsh attach-interface \
        --domain "$vm" \
        --type network \
        --source "$net" \
        --model virtio \
        --mac "$mac" \
        --config
}

echo "=== Pilot Subnet Segmentation (Step 3 + Step 4) ==="

echo "[1/5] Verifying target VMs are shut off..."
for vm in "${TARGET_VMS[@]}"; do
    require_vm_off "$vm"
done

echo "[2/5] Defining and starting pilot segmented networks..."
for net in "${PILOT_NETWORKS[@]}"; do
    xml_file="$NETWORK_DIR/${net}.xml"
    if [ ! -f "$xml_file" ]; then
        echo "[ERROR] Missing XML: $xml_file"
        exit 1
    fi

    if virsh net-info "$net" >/dev/null 2>&1; then
        echo "[SKIP]  network $net already defined"
    else
        echo "[CREATE] network $net"
        virsh net-define "$xml_file"
    fi

    virsh net-start "$net" >/dev/null 2>&1 || true
    virsh net-autostart "$net" >/dev/null 2>&1 || true
done

echo "[3/5] Detaching campus-backbone from pilot VMs..."
for vm in "${TARGET_VMS[@]}"; do
    detach_network_if_present "$vm" "campus-backbone"
done

echo "[4/5] Attaching per-department segmented NICs..."
# Router gets one NIC per pilot department subnet
attach_network_if_missing "router-vm" "dept-computer-net" "52:54:00:E0:13:01"
attach_network_if_missing "router-vm" "dept-electrical-net" "52:54:00:E0:12:01"
attach_network_if_missing "router-vm" "dept-mechanical-net" "52:54:00:E0:18:01"

# Department VMs get one NIC on their own subnet
attach_network_if_missing "dept-computer-vm" "dept-computer-net" "52:54:00:E0:13:02"
attach_network_if_missing "dept-electrical-vm" "dept-electrical-net" "52:54:00:E0:12:02"
attach_network_if_missing "dept-mechanical-vm" "dept-mechanical-net" "52:54:00:E0:18:02"

echo "[5/5] Resulting network + interface state"
virsh net-list --all
echo
for vm in "${TARGET_VMS[@]}"; do
    echo "===== $vm ====="
    virsh domiflist "$vm"
    echo
done

echo "Done. Step 3 and Step 4 are complete (persistent config changes applied)."
echo "Next: boot VMs and set router forwarding/default routes for routed transit."