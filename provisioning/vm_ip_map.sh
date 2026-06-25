#!/usr/bin/env bash
# ── VM static IP assignment map ──────────────────────────────────────
# Source this file from other provisioning scripts:
#   source "$(dirname "$0")/../vm_ip_map.sh"
#
# Each VM gets a fixed IP on every network it connects to.
# ─────────────────────────────────────────────────────────────────────

# ── attacker-net (10.50.0.0/29) ──
# Host gateway is 10.50.0.1 (on virbr-attack bridge)
ATTACKER_NET_ROUTER="10.50.0.2"          # router-vm
ATTACKER_NET_ATTACKER="10.50.0.3"        # attacker-vm

# ── campus-backbone (10.60.0.0/24) ──
# Host gateway is 10.60.0.1 (on virbr-campus bridge)
CAMPUS_ROUTER="10.60.0.2"               # router-vm
CAMPUS_BIOMEDICAL="10.60.0.11"
CAMPUS_ELECTRICAL="10.60.0.12"
CAMPUS_COMPUTER="10.60.0.13"
CAMPUS_CIVIL="10.60.0.14"
CAMPUS_CHEMICAL="10.60.0.15"
CAMPUS_PETROLEUM="10.60.0.16"
CAMPUS_AERONAUTICAL="10.60.0.17"
CAMPUS_MECHANICAL="10.60.0.18"
CAMPUS_MECHATRONICS="10.60.0.19"

# ── segmented pilot subnets (daily-build pilot) ──
# These are used when department VMs are moved off campus-backbone.
SEGMENTED_COMPUTER="10.60.13.3"
SEGMENTED_ELECTRICAL="10.60.12.3"
SEGMENTED_MECHANICAL="10.60.18.3"

# ── mgmt-net (10.70.0.0/28) ──
# Host gateway is 10.70.0.1 (on virbr-mgmt bridge)
MGMT_ROUTER="10.70.0.2"                 # router-vm
MGMT_ATTACKER="10.70.0.3"               # attacker-vm
# department VMs get .4 through .12 on mgmt-net
MGMT_BIOMEDICAL="10.70.0.4"
MGMT_ELECTRICAL="10.70.0.5"
MGMT_COMPUTER="10.70.0.6"
MGMT_CIVIL="10.70.0.7"
MGMT_CHEMICAL="10.70.0.8"
MGMT_PETROLEUM="10.70.0.9"
MGMT_AERONAUTICAL="10.70.0.10"
MGMT_MECHANICAL="10.70.0.11"
MGMT_MECHATRONICS="10.70.0.12"
MGMT_MITIGATION="10.70.0.13"            # mitigation-vm

# ── Lookup helpers ──
# Usage: vm_campus_ip "dept-computer-vm"
vm_campus_ip() {
    case "$1" in
        router-vm)             echo "$CAMPUS_ROUTER" ;;
        dept-biomedical-vm)    echo "$CAMPUS_BIOMEDICAL" ;;
        dept-electrical-vm)    echo "$CAMPUS_ELECTRICAL" ;;
        dept-computer-vm)      echo "$CAMPUS_COMPUTER" ;;
        dept-civil-vm)         echo "$CAMPUS_CIVIL" ;;
        dept-chemical-vm)      echo "$CAMPUS_CHEMICAL" ;;
        dept-petroleum-vm)     echo "$CAMPUS_PETROLEUM" ;;
        dept-aeronautical-vm)  echo "$CAMPUS_AERONAUTICAL" ;;
        dept-mechanical-vm)    echo "$CAMPUS_MECHANICAL" ;;
        dept-mechatronics-vm)  echo "$CAMPUS_MECHATRONICS" ;;
        *) echo "" ;;
    esac
}

vm_mgmt_ip() {
    case "$1" in
        router-vm)             echo "$MGMT_ROUTER" ;;
        attacker-vm)           echo "$MGMT_ATTACKER" ;;
        dept-biomedical-vm)    echo "$MGMT_BIOMEDICAL" ;;
        dept-electrical-vm)    echo "$MGMT_ELECTRICAL" ;;
        dept-computer-vm)      echo "$MGMT_COMPUTER" ;;
        dept-civil-vm)         echo "$MGMT_CIVIL" ;;
        dept-chemical-vm)      echo "$MGMT_CHEMICAL" ;;
        dept-petroleum-vm)     echo "$MGMT_PETROLEUM" ;;
        dept-aeronautical-vm)  echo "$MGMT_AERONAUTICAL" ;;
        dept-mechanical-vm)    echo "$MGMT_MECHANICAL" ;;
        dept-mechatronics-vm)  echo "$MGMT_MECHATRONICS" ;;
        mitigation-vm)         echo "$MGMT_MITIGATION" ;;
        *) echo "" ;;
    esac
}

# SSH-reachable IP — this returns the IP on the VM's eth0 interface,
# which is the only one Alpine auto-configured with DHCP.
# NIC order in domain XML: attacker-net first, then campus, then mgmt.
#   router-vm eth0    → attacker-net (10.50.0.2)
#   attacker-vm eth0  → attacker-net (10.50.0.3)
#   dept-* eth0       → campus-backbone (10.60.0.x)
#   mitigation-vm eth0 → mgmt-net (10.70.0.13)
vm_ssh_ip() {
    case "$1" in
        router-vm)             echo "$ATTACKER_NET_ROUTER" ;;   # eth0 = attacker-net
        attacker-vm)           echo "$ATTACKER_NET_ATTACKER" ;; # eth0 = attacker-net
        dept-biomedical-vm)    echo "$CAMPUS_BIOMEDICAL" ;;     # eth0 = campus-backbone
        dept-electrical-vm)    echo "$CAMPUS_ELECTRICAL" ;;
        dept-computer-vm)      echo "$CAMPUS_COMPUTER" ;;
        dept-civil-vm)         echo "$CAMPUS_CIVIL" ;;
        dept-chemical-vm)      echo "$CAMPUS_CHEMICAL" ;;
        dept-petroleum-vm)     echo "$CAMPUS_PETROLEUM" ;;
        dept-aeronautical-vm)  echo "$CAMPUS_AERONAUTICAL" ;;
        dept-mechanical-vm)    echo "$CAMPUS_MECHANICAL" ;;
        dept-mechatronics-vm)  echo "$CAMPUS_MECHATRONICS" ;;
        mitigation-vm)         echo "$MGMT_MITIGATION" ;;       # eth0 = mgmt-net
        *) echo "" ;;
    esac
}

# Candidate SSH IPs per VM.
# The collector can probe these in order so it works in both:
#   1) legacy shared campus-backbone mode (10.60.0.x)
#   2) segmented pilot mode (10.60.12/13/18.x)
vm_ssh_candidate_ips() {
    case "$1" in
        router-vm)
            echo "$ATTACKER_NET_ROUTER $CAMPUS_ROUTER $MGMT_ROUTER"
            ;;
        attacker-vm)
            echo "$ATTACKER_NET_ATTACKER $MGMT_ATTACKER"
            ;;
        dept-computer-vm)
            echo "$SEGMENTED_COMPUTER $CAMPUS_COMPUTER $MGMT_COMPUTER"
            ;;
        dept-electrical-vm)
            echo "$SEGMENTED_ELECTRICAL $CAMPUS_ELECTRICAL $MGMT_ELECTRICAL"
            ;;
        dept-mechanical-vm)
            echo "$SEGMENTED_MECHANICAL $CAMPUS_MECHANICAL $MGMT_MECHANICAL"
            ;;
        dept-biomedical-vm)
            echo "$CAMPUS_BIOMEDICAL $MGMT_BIOMEDICAL"
            ;;
        dept-civil-vm)
            echo "$CAMPUS_CIVIL $MGMT_CIVIL"
            ;;
        dept-chemical-vm)
            echo "$CAMPUS_CHEMICAL $MGMT_CHEMICAL"
            ;;
        dept-petroleum-vm)
            echo "$CAMPUS_PETROLEUM $MGMT_PETROLEUM"
            ;;
        dept-aeronautical-vm)
            echo "$CAMPUS_AERONAUTICAL $MGMT_AERONAUTICAL"
            ;;
        dept-mechatronics-vm)
            echo "$CAMPUS_MECHATRONICS $MGMT_MECHATRONICS"
            ;;
        mitigation-vm)
            echo "$MGMT_MITIGATION"
            ;;
        *)
            echo ""
            ;;
    esac
}

# Department slug from VM name
vm_dept_slug() {
    case "$1" in
        dept-biomedical-vm)    echo "biomedical" ;;
        dept-electrical-vm)    echo "electrical" ;;
        dept-computer-vm)      echo "computer" ;;
        dept-civil-vm)         echo "civil" ;;
        dept-chemical-vm)      echo "chemical" ;;
        dept-petroleum-vm)     echo "petroleum" ;;
        dept-aeronautical-vm)  echo "aeronautical" ;;
        dept-mechanical-vm)    echo "mechanical" ;;
        dept-mechatronics-vm)  echo "mechatronics" ;;
        *) echo "" ;;
    esac
}

# Container prefix from VM name
vm_container_prefix() {
    case "$1" in
        dept-biomedical-vm)    echo "bio-pc" ;;
        dept-electrical-vm)    echo "eee-pc" ;;
        dept-computer-vm)      echo "cpe-pc" ;;
        dept-civil-vm)         echo "civ-pc" ;;
        dept-chemical-vm)      echo "che-pc" ;;
        dept-petroleum-vm)     echo "pet-pc" ;;
        dept-aeronautical-vm)  echo "aer-pc" ;;
        dept-mechanical-vm)    echo "mec-pc" ;;
        dept-mechatronics-vm)  echo "mtr-pc" ;;
        *) echo "" ;;
    esac
}

MITIGATION_VM="mitigation-vm"

# All VM names
ALL_VMS=(
    router-vm
    attacker-vm
    dept-biomedical-vm
    dept-electrical-vm
    dept-computer-vm
    dept-civil-vm
    dept-chemical-vm
    dept-petroleum-vm
    dept-aeronautical-vm
    dept-mechanical-vm
    dept-mechatronics-vm
)

DAILY_BUILD_VMS=(
    router-vm
    attacker-vm
    dept-computer-vm
    dept-electrical-vm
    dept-mechanical-vm
)

DEPARTMENT_VMS=(
    dept-biomedical-vm
    dept-electrical-vm
    dept-computer-vm
    dept-civil-vm
    dept-chemical-vm
    dept-petroleum-vm
    dept-aeronautical-vm
    dept-mechanical-vm
    dept-mechatronics-vm
)
