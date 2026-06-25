#!/usr/bin/env bash
# ── create_vm_domains.sh ─────────────────────────────────────────────
# Generate libvirt domain XML for each VM and define them via virsh.
#
# Usage:
#   sudo bash create_vm_domains.sh [--phase daily-build|demo-full]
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

OVERLAY_DIR="$PROV_DIR/overlays"
DOMAIN_DIR="$PROV_DIR/domains"
mkdir -p "$DOMAIN_DIR"

PHASE="${1:-demo-full}"
if [[ "$PHASE" == "--phase" ]]; then
    PHASE="${2:-demo-full}"
fi

case "$PHASE" in
    daily-build) VMS=("${DAILY_BUILD_VMS[@]}") ;;
    *)           VMS=("${ALL_VMS[@]}") ;;
esac

# Define mitigation-vm only when mitigation mode is enabled.
if [[ "$MITIGATION_ENABLED" == "1" ]] && [[ ! " ${VMS[*]} " =~ " ${MITIGATION_VM} " ]]; then
    VMS+=("${MITIGATION_VM}")
fi

# ── Per-VM specs ──
vm_vcpus() {
    case "$1" in
        attacker-vm) echo "2" ;;
        mitigation-vm) echo "1" ;;
        *)           echo "1" ;;
    esac
}

vm_memory_kib() {
    case "$1" in
        router-vm)             echo "524288" ;;   # 512 MiB
        attacker-vm)           echo "1048576" ;;   # 1 GiB
        mitigation-vm)         echo "262144" ;;    # 256 MiB
        dept-computer-vm)      echo "1048576" ;;   # 1 GiB
        dept-mechanical-vm)    echo "1048576" ;;   # 1 GiB
        dept-mechatronics-vm)  echo "1048576" ;;   # 1 GiB
        *)                     echo "786432" ;;    # 768 MiB
    esac
}

# ── MAC address assignment ──
# Format: 52:54:00:XX:YY:ZZ
# We keep these consistent with the network DHCP reservations.
vm_mac_campus() {
    case "$1" in
        router-vm)             echo "52:54:00:C0:00:01" ;;
        dept-biomedical-vm)    echo "52:54:00:C0:00:11" ;;
        dept-electrical-vm)    echo "52:54:00:C0:00:12" ;;
        dept-computer-vm)      echo "52:54:00:C0:00:13" ;;
        dept-civil-vm)         echo "52:54:00:C0:00:14" ;;
        dept-chemical-vm)      echo "52:54:00:C0:00:15" ;;
        dept-petroleum-vm)     echo "52:54:00:C0:00:16" ;;
        dept-aeronautical-vm)  echo "52:54:00:C0:00:17" ;;
        dept-mechanical-vm)    echo "52:54:00:C0:00:18" ;;
        dept-mechatronics-vm)  echo "52:54:00:C0:00:19" ;;
        *) echo "" ;;
    esac
}

vm_mac_attacker() {
    case "$1" in
        router-vm)    echo "52:54:00:A0:00:01" ;;
        attacker-vm)  echo "52:54:00:A0:00:02" ;;
        *) echo "" ;;
    esac
}

vm_mac_mgmt() {
    case "$1" in
        router-vm)             echo "52:54:00:D0:00:01" ;;
        attacker-vm)           echo "52:54:00:D0:00:02" ;;
        dept-biomedical-vm)    echo "52:54:00:D0:00:03" ;;
        dept-electrical-vm)    echo "52:54:00:D0:00:04" ;;
        dept-computer-vm)      echo "52:54:00:D0:00:05" ;;
        dept-civil-vm)         echo "52:54:00:D0:00:06" ;;
        dept-chemical-vm)      echo "52:54:00:D0:00:07" ;;
        dept-petroleum-vm)     echo "52:54:00:D0:00:08" ;;
        dept-aeronautical-vm)  echo "52:54:00:D0:00:09" ;;
        dept-mechanical-vm)    echo "52:54:00:D0:00:10" ;;
        dept-mechatronics-vm)  echo "52:54:00:D0:00:11" ;;
        mitigation-vm)         echo "52:54:00:D0:00:13" ;;
        *) echo "" ;;
    esac
}

# ── Generate network interface XML block ──
gen_nic_xml() {
    local network="$1"
    local mac="$2"
    if [ -z "$mac" ]; then
        return
    fi
    cat << EOF
    <interface type='network'>
      <mac address='${mac}'/>
      <source network='${network}'/>
      <model type='virtio'/>
    </interface>
EOF
}

# ── Generate full domain XML ──
generate_domain_xml() {
    local vm_name="$1"
    local overlay="$OVERLAY_DIR/${vm_name}.qcow2"
    local vcpus
    vcpus=$(vm_vcpus "$vm_name")
    local memory_kib
    memory_kib=$(vm_memory_kib "$vm_name")

    # Build NIC blocks based on VM role
    local nics=""

    # router-vm connects to all 3 networks
    # attacker-vm connects to attacker-net + mgmt-net
    # department VMs connect to campus-backbone + mgmt-net
    # mitigation-vm connects to mgmt-net only
    local mac_attack mac_campus mac_mgmt
    mac_attack=$(vm_mac_attacker "$vm_name")
    mac_campus=$(vm_mac_campus "$vm_name")
    mac_mgmt=$(vm_mac_mgmt "$vm_name")

    if [ -n "$mac_attack" ]; then
        nics+=$(gen_nic_xml "attacker-net" "$mac_attack")
        nics+=$'\n'
    fi
    if [ -n "$mac_campus" ]; then
        nics+=$(gen_nic_xml "campus-backbone" "$mac_campus")
        nics+=$'\n'
    fi
    if [ -n "$mac_mgmt" ]; then
        nics+=$(gen_nic_xml "mgmt-net" "$mac_mgmt")
        nics+=$'\n'
    fi

    cat << EOF
<domain type='kvm'>
  <name>${vm_name}</name>
  <memory unit='KiB'>${memory_kib}</memory>
  <vcpu placement='static'>${vcpus}</vcpu>
  <os>
    <type arch='x86_64' machine='pc-q35-9.2'>hvm</type>
    <boot dev='hd'/>
  </os>
  <features>
    <acpi/>
    <apic/>
  </features>
  <cpu mode='host-passthrough' check='none'/>
  <clock offset='utc'>
    <timer name='rtc' tickpolicy='catchup'/>
    <timer name='pit' tickpolicy='delay'/>
    <timer name='hpet' present='no'/>
  </clock>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>restart</on_reboot>
  <on_crash>destroy</on_crash>
  <devices>
    <emulator>/usr/bin/qemu-system-x86_64</emulator>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' discard='unmap'/>
      <source file='${overlay}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
${nics}
    <serial type='pty'>
      <target port='0'/>
    </serial>
    <console type='pty'>
      <target type='serial' port='0'/>
    </console>
    <channel type='unix'>
      <target type='virtio' name='org.qemu.guest_agent.0'/>
    </channel>
    <rng model='virtio'>
      <backend model='random'>/dev/urandom</backend>
    </rng>
    <memballoon model='virtio'/>
  </devices>
</domain>
EOF
}

echo "=== Generating VM domain XML definitions ==="
echo "    Phase: $PHASE"
echo ""

for vm in "${VMS[@]}"; do
    xml_file="$DOMAIN_DIR/${vm}.xml"
    overlay="$OVERLAY_DIR/${vm}.qcow2"

    if [ ! -f "$overlay" ]; then
        echo "[WARN]  Overlay not found for $vm — skipping (run create_overlays.sh first)"
        continue
    fi

    echo "[GEN]   $vm → $xml_file"
    generate_domain_xml "$vm" > "$xml_file"

    # Define in libvirt (idempotent)
    if virsh dominfo "$vm" &>/dev/null; then
        echo "        Already defined in libvirt."
    else
        echo "        Defining in libvirt..."
        virsh define "$xml_file"
        echo "        ✓ Defined."
    fi
done

echo ""
echo "=== VM domains defined ==="
virsh list --all
echo ""
echo "To start a VM:  virsh start <vm-name>"
echo "To start all:   for vm in ${VMS[*]}; do virsh start \$vm; done"
