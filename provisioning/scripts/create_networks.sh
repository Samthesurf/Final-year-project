#!/usr/bin/env bash
# ── create_networks.sh ───────────────────────────────────────────────
# Define, start, and autostart the three libvirt networks for the
# college IDS lab. Run as root or with sudo.
# ─────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
NETWORK_DIR="$SCRIPT_DIR/../networks"
PROV_DIR="$(dirname "$SCRIPT_DIR")"
MITIGATION_MODE_FILE="$PROV_DIR/mitigation_mode.conf"
if [ -f "$MITIGATION_MODE_FILE" ]; then
    # shellcheck disable=SC1090
    source "$MITIGATION_MODE_FILE"
fi
MITIGATION_ENABLED="${MITIGATION_ENABLED:-1}"

NETWORKS=(
    attacker-net
    campus-backbone
    mgmt-net
)

ensure_mgmt_mitigation_dhcp_host() {
    local host_xml="<host mac='52:54:00:D0:00:13' name='mitigation-vm' ip='10.70.0.13'/>"
    if ! virsh net-info mgmt-net >/dev/null 2>&1; then
        return
    fi

    if [[ "$MITIGATION_ENABLED" != "1" ]]; then
        if virsh net-dumpxml mgmt-net 2>/dev/null | grep -q "name=['\"]mitigation-vm['\"]"; then
            echo "[UPDATE] Removing mitigation-vm DHCP reservation from mgmt-net (mitigation disabled)"
            virsh net-update mgmt-net delete ip-dhcp-host "$host_xml" --live --config >/dev/null 2>&1 || {
                echo "[WARN] Could not remove mitigation-vm DHCP reservation from mgmt-net"
            }
        fi
        return
    fi

    if virsh net-dumpxml mgmt-net 2>/dev/null | grep -q "name=['\"]mitigation-vm['\"]"; then
        return
    fi

    echo "[UPDATE] Adding mitigation-vm DHCP reservation to mgmt-net"
    virsh net-update mgmt-net add ip-dhcp-host "$host_xml" --live --config >/dev/null
}

echo "=== Creating libvirt networks ==="

for net in "${NETWORKS[@]}"; do
    xml_file="$NETWORK_DIR/${net}.xml"

    if [ ! -f "$xml_file" ]; then
        echo "[ERROR] Missing network XML: $xml_file"
        exit 1
    fi

    # Check if network already exists
    if virsh net-info "$net" &>/dev/null; then
        echo "[SKIP]  Network '$net' already exists."
        # Ensure it's started
        if ! virsh net-info "$net" 2>/dev/null | grep -q "Active:.*yes"; then
            echo "        Starting '$net'..."
            virsh net-start "$net" 2>/dev/null || true
        fi
    else
        echo "[CREATE] Defining network '$net' from $xml_file"
        virsh net-define "$xml_file"
        virsh net-start "$net"
        virsh net-autostart "$net"
        echo "         ✓ Network '$net' defined, started, and set to autostart."
    fi
done

ensure_mgmt_mitigation_dhcp_host

echo ""
echo "=== Network status ==="
virsh net-list --all
echo ""
echo "Done. All three lab networks are ready."
