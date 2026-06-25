#!/usr/bin/env bash
# Start pilot VMs and force routing through router-vm for segmented daily build.
#
# Performs:
# 1) Start order: router-vm, attacker-vm, then three department VMs
# 2) Router config: IP forwarding + FORWARD rules + static interface IPs
# 3) Department config: static subnet IP + default route via router subnet IP
# 4) Attacker config: route 10.60.0.0/16 via 10.50.0.2
# 5) Basic connectivity checks
#
# Usage:
#   sudo bash provisioning/scripts/start_and_force_router_routing.sh

set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERROR] Run with sudo."
    exit 1
fi

SSH_USER="root"
SSH_PASS="college-ids-lab"
SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR"

ROUTER_VM="router-vm"
ATTACKER_VM="attacker-vm"
DEPT_VMS=("dept-computer-vm" "dept-electrical-vm" "dept-mechanical-vm")

ROUTER_IP="10.50.0.2"
ATTACKER_IP="10.50.0.3"
COMPUTER_IP="10.60.13.3"
ELECTRICAL_IP="10.60.12.3"
MECHANICAL_IP="10.60.18.3"

start_vm_if_needed() {
    local vm="$1"
    local state
    state="$(virsh domstate "$vm" 2>/dev/null || true)"
    if [ "$state" = "running" ]; then
        echo "[SKIP] $vm already running"
    else
        echo "[START] $vm"
        virsh start "$vm" >/dev/null
    fi
}

wait_for_ssh() {
    local ip="$1"
    local retries="${2:-40}"
    local i
    for i in $(seq 1 "$retries"); do
        if sshpass -p "$SSH_PASS" ssh $SSH_OPTS "$SSH_USER@$ip" "echo ok" >/dev/null 2>&1; then
            echo "[OK] SSH reachable at $ip"
            return 0
        fi
        sleep 2
    done
    echo "[ERROR] SSH not reachable at $ip"
    return 1
}

run_ssh_script() {
    local ip="$1"
    local script_text="$2"
    sshpass -p "$SSH_PASS" ssh $SSH_OPTS "$SSH_USER@$ip" "sh -s" <<EOF
$script_text
EOF
}

echo "=== Step 5: Start order ==="
start_vm_if_needed "$ROUTER_VM"
sleep 2
start_vm_if_needed "$ATTACKER_VM"
sleep 2
for vm in "${DEPT_VMS[@]}"; do
    start_vm_if_needed "$vm"
    sleep 2
done

echo
echo "=== Waiting for SSH ==="
wait_for_ssh "$ROUTER_IP"
wait_for_ssh "$ATTACKER_IP"
wait_for_ssh "$COMPUTER_IP"
wait_for_ssh "$ELECTRICAL_IP"
wait_for_ssh "$MECHANICAL_IP"

echo
echo "=== Router: enable forwarding and FORWARD rules ==="
run_ssh_script "$ROUTER_IP" '
set -e

find_iface_by_mac() {
    local wanted="$1"
    local dev
    for dev in /sys/class/net/*; do
        [ -e "$dev/address" ] || continue
        mac="$(cat "$dev/address")"
        if [ "$mac" = "$wanted" ]; then
            basename "$dev"
            return 0
        fi
    done
    return 1
}

ATT_IF="$(find_iface_by_mac 52:54:00:a0:00:01)"
CPE_IF="$(find_iface_by_mac 52:54:00:e0:13:01)"
EEE_IF="$(find_iface_by_mac 52:54:00:e0:12:01)"
MEC_IF="$(find_iface_by_mac 52:54:00:e0:18:01)"

ip link set "$ATT_IF" up
ip link set "$CPE_IF" up
ip link set "$EEE_IF" up
ip link set "$MEC_IF" up

ip addr flush dev "$CPE_IF" || true
ip addr flush dev "$EEE_IF" || true
ip addr flush dev "$MEC_IF" || true

ip addr add 10.60.13.2/29 dev "$CPE_IF"
ip addr add 10.60.12.2/29 dev "$EEE_IF"
ip addr add 10.60.18.2/29 dev "$MEC_IF"

sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null

iptables -C FORWARD -s 10.50.0.0/29 -d 10.60.0.0/16 -j ACCEPT 2>/dev/null || iptables -A FORWARD -s 10.50.0.0/29 -d 10.60.0.0/16 -j ACCEPT
iptables -C FORWARD -s 10.60.0.0/16 -d 10.50.0.0/29 -j ACCEPT 2>/dev/null || iptables -A FORWARD -s 10.60.0.0/16 -d 10.50.0.0/29 -j ACCEPT
iptables -C FORWARD -s 10.60.0.0/16 -d 10.60.0.0/16 -j ACCEPT 2>/dev/null || iptables -A FORWARD -s 10.60.0.0/16 -d 10.60.0.0/16 -j ACCEPT

echo "Router interfaces:"
ip -o -4 addr show | awk "{print \$2, \$4}"
echo "Router FORWARD rules:"
iptables -S FORWARD
'

echo
echo "=== Department VMs: default route via router ==="
run_ssh_script "$COMPUTER_IP" '
set -e
find_iface_by_mac() {
    local wanted="$1"
    for dev in /sys/class/net/*; do
        [ -e "$dev/address" ] || continue
        if [ "$(cat "$dev/address")" = "$wanted" ]; then basename "$dev"; return 0; fi
    done
    return 1
}
IFACE="$(find_iface_by_mac 52:54:00:e0:13:02)"
ip link set "$IFACE" up
ip addr flush dev "$IFACE" || true
ip addr add 10.60.13.3/29 dev "$IFACE"
ip route replace default via 10.60.13.2 dev "$IFACE"
ip route show
'

run_ssh_script "$ELECTRICAL_IP" '
set -e
find_iface_by_mac() {
    local wanted="$1"
    for dev in /sys/class/net/*; do
        [ -e "$dev/address" ] || continue
        if [ "$(cat "$dev/address")" = "$wanted" ]; then basename "$dev"; return 0; fi
    done
    return 1
}
IFACE="$(find_iface_by_mac 52:54:00:e0:12:02)"
ip link set "$IFACE" up
ip addr flush dev "$IFACE" || true
ip addr add 10.60.12.3/29 dev "$IFACE"
ip route replace default via 10.60.12.2 dev "$IFACE"
ip route show
'

run_ssh_script "$MECHANICAL_IP" '
set -e
find_iface_by_mac() {
    local wanted="$1"
    for dev in /sys/class/net/*; do
        [ -e "$dev/address" ] || continue
        if [ "$(cat "$dev/address")" = "$wanted" ]; then basename "$dev"; return 0; fi
    done
    return 1
}
IFACE="$(find_iface_by_mac 52:54:00:e0:18:02)"
ip link set "$IFACE" up
ip addr flush dev "$IFACE" || true
ip addr add 10.60.18.3/29 dev "$IFACE"
ip route replace default via 10.60.18.2 dev "$IFACE"
ip route show
'

echo
echo "=== Attacker VM: route 10.60.0.0/16 via router ==="
run_ssh_script "$ATTACKER_IP" '
set -e
find_iface_by_mac() {
    local wanted="$1"
    for dev in /sys/class/net/*; do
        [ -e "$dev/address" ] || continue
        if [ "$(cat "$dev/address")" = "$wanted" ]; then basename "$dev"; return 0; fi
    done
    return 1
}
ATT_IF="$(find_iface_by_mac 52:54:00:a0:00:02)"
ip link set "$ATT_IF" up
ip route replace 10.60.0.0/16 via 10.50.0.2 dev "$ATT_IF"
ip route show
'

echo
echo "=== Step 6: Basic verification ==="
run_ssh_script "$COMPUTER_IP" '
set -e
echo "Computer route to electrical:"
ip route get 10.60.12.3
echo "Computer ping electrical:"
ping -c 2 10.60.12.3
'

run_ssh_script "$ATTACKER_IP" '
set -e
echo "Attacker route to computer:"
ip route get 10.60.13.3
echo "Attacker ping router:"
ping -c 2 10.50.0.2
echo "Attacker ping computer:"
ping -c 2 10.60.13.3
'

echo
echo "Done. Start order, router-forced routing, and basic verification completed."
