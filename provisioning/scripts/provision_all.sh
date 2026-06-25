#!/usr/bin/env bash
# ── provision_all.sh ─────────────────────────────────────────────────
# Master end-to-end orchestrator for the college IDS lab.
#
# This script:
#   1. Creates libvirt networks
#   2. Verifies the golden image exists
#   3. Creates overlay disks
#   4. Generates Docker Compose files
#   5. Generates and defines VM domains
#   6. Starts VMs
#   7. Bootstraps each VM (copies files, installs services)
#
# Usage:
#   sudo bash provision_all.sh [--phase daily-build|demo-full] [--no-start] [--no-bootstrap]
#
# Flags:
#   --phase         Which VMs to provision (default: daily-build)
#   --no-start      Create VMs but don't start them
#   --no-bootstrap  Start VMs but skip file copy / service install
# ─────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROV_DIR="$(dirname "$SCRIPT_DIR")"
REPO_ROOT="$(dirname "$PROV_DIR")"
source "$PROV_DIR/vm_ip_map.sh"
MITIGATION_MODE_FILE="$PROV_DIR/mitigation_mode.conf"
if [ -f "$MITIGATION_MODE_FILE" ]; then
    # shellcheck disable=SC1090
    source "$MITIGATION_MODE_FILE"
fi
MITIGATION_ENABLED="${MITIGATION_ENABLED:-1}"

# Default options
PHASE="daily-build"
DO_START=true
DO_BOOTSTRAP=true

# Parse flags
while [[ $# -gt 0 ]]; do
    case "$1" in
        --phase)       PHASE="$2"; shift 2 ;;
        --no-start)    DO_START=false; shift ;;
        --no-bootstrap) DO_BOOTSTRAP=false; shift ;;
        *)             echo "Unknown flag: $1"; exit 1 ;;
    esac
done

case "$PHASE" in
    daily-build) VMS=("${DAILY_BUILD_VMS[@]}") ;;
    demo-full)   VMS=("${ALL_VMS[@]}") ;;
    *)
        echo "[ERROR] Unknown phase: $PHASE (use daily-build or demo-full)"
        exit 1
        ;;
esac

GOLDEN_DISK="$PROV_DIR/golden-image/alpine-golden.qcow2"
MITIGATION_GUARD_SCRIPT="$SCRIPT_DIR/mitigation_guard.sh"
MITIGATION_GUARD_LOG="/tmp/mitigation_guard.log"

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║      College Engineering IDS Lab — VM Provisioner           ║"
echo "╠══════════════════════════════════════════════════════════════╣"
echo "║  Phase:      $PHASE"
echo "║  VMs:        ${#VMS[@]}"
echo "║  Start:      $DO_START"
echo "║  Bootstrap:  $DO_BOOTSTRAP"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""

# ── Step 1: Check prerequisites ──
echo "━━━ Step 1/7: Prerequisites check ━━━"

# Check we're running as root
if [ "$(id -u)" -ne 0 ]; then
    echo "[ERROR] This script must be run as root (or with sudo)."
    exit 1
fi

# Check KVM
if [ ! -e /dev/kvm ]; then
    echo "[ERROR] /dev/kvm not found. Enable hardware virtualization in BIOS."
    exit 1
fi
echo "  ✓ KVM available"

# Check tools
for tool in virsh qemu-img qemu-system-x86_64; do
    if ! command -v "$tool" &>/dev/null; then
        echo "[ERROR] $tool not found. Install qemu and libvirt."
        exit 1
    fi
done
echo "  ✓ virsh, qemu-img, qemu-system-x86_64 found"

# Check golden image
if [ ! -f "$GOLDEN_DISK" ]; then
    echo ""
    echo "[ERROR] Golden image not found at: $GOLDEN_DISK"
    echo ""
    echo "  Build it first with:"
    echo "    sudo bash $PROV_DIR/golden-image/build_golden_image.sh"
    echo ""
    exit 1
fi
echo "  ✓ Golden image found ($(du -h "$GOLDEN_DISK" | cut -f1))"

# Check Alpine ISO
if [ ! -f "$REPO_ROOT/alpine-virt-3.23.3-x86_64.iso" ]; then
    echo "  ⚠ Alpine ISO not found (only needed for golden image rebuild)"
fi

# Check sshpass (needed for bootstrap)
if $DO_BOOTSTRAP && ! command -v sshpass &>/dev/null; then
    echo "  ⚠ sshpass not found — installing..."
    if command -v pacman &>/dev/null; then
        pacman -S --noconfirm sshpass 2>/dev/null || true
    elif command -v apt-get &>/dev/null; then
        apt-get install -y sshpass 2>/dev/null || true
    fi
fi

# Check disk space
FREE_GB=$(df --output=avail -BG "$PROV_DIR" | tail -1 | tr -d ' G')
NEEDED_GB=$((${#VMS[@]} * 1))  # ~1 GiB per overlay (thin provisioned)
if [ "$FREE_GB" -lt "$NEEDED_GB" ]; then
    echo "[WARN] Only ${FREE_GB} GiB free, need ~${NEEDED_GB} GiB for overlays"
fi
echo "  ✓ Disk space: ${FREE_GB} GiB free"

echo ""

# ── Step 2: Create networks ──
echo "━━━ Step 2/7: Creating libvirt networks ━━━"
bash "$SCRIPT_DIR/create_networks.sh"
echo ""

# ── Step 3: Create overlay disks ──
echo "━━━ Step 3/7: Creating overlay disks ━━━"
bash "$SCRIPT_DIR/create_overlays.sh" --phase "$PHASE"
echo ""

# ── Step 4: Generate compose files ──
echo "━━━ Step 4/7: Generating Docker Compose files ━━━"
bash "$SCRIPT_DIR/generate_compose.sh" --all
echo ""

# ── Step 5: Define VM domains ──
echo "━━━ Step 5/7: Defining VM domains ━━━"
bash "$SCRIPT_DIR/create_vm_domains.sh" --phase "$PHASE"
echo ""

# ── Step 6: Start VMs ──
if $DO_START; then
    echo "━━━ Step 6/7: Starting VMs ━━━"

    # Start in the correct order: router → attacker → departments
    START_ORDER=()
    for vm in "${VMS[@]}"; do
        if [[ "$vm" == "router-vm" ]]; then
            START_ORDER=("$vm" "${START_ORDER[@]}")
        elif [[ "$vm" == "attacker-vm" ]]; then
            # Insert after router
            if [[ "${START_ORDER[0]:-}" == "router-vm" ]]; then
                START_ORDER=("${START_ORDER[0]}" "$vm" "${START_ORDER[@]:1}")
            else
                START_ORDER=("$vm" "${START_ORDER[@]}")
            fi
        else
            START_ORDER+=("$vm")
        fi
    done

    for vm in "${START_ORDER[@]}"; do
        state=$(virsh domstate "$vm" 2>/dev/null || echo "undefined")
        if [[ "$state" == "running" ]]; then
            echo "[SKIP]  $vm is already running"
        else
            echo "[START] $vm"
            virsh start "$vm"
            sleep 2  # Brief pause between VMs to avoid thundering herd
        fi
    done

    echo ""
    echo "Waiting 15 seconds for VMs to boot..."
    sleep 15

    if [[ "$MITIGATION_ENABLED" == "1" ]] && [ -f "$MITIGATION_GUARD_SCRIPT" ]; then
        mapfile -t guard_pids < <(ps -eo pid=,args= | awk -v script="$MITIGATION_GUARD_SCRIPT" 'index($0, script) > 0 && index($0, "awk") == 0 {print $1}')
        if [ "${#guard_pids[@]}" -eq 0 ]; then
            nohup bash "$MITIGATION_GUARD_SCRIPT" --interval 2 >"$MITIGATION_GUARD_LOG" 2>&1 &
            echo "[START] mitigation guard (log: $MITIGATION_GUARD_LOG)"
        else
            echo "[SKIP]  mitigation guard already running (PID(s): ${guard_pids[*]})"
        fi
    elif [[ "$MITIGATION_ENABLED" == "1" ]]; then
        echo "[WARN] mitigation guard script not found: $MITIGATION_GUARD_SCRIPT"
    else
        echo "[SKIP]  mitigation mode disabled (guard not started)"
    fi
else
    echo "━━━ Step 6/7: Skipping VM startup (--no-start) ━━━"
fi
echo ""

# ── Step 7: Bootstrap VMs ──
if $DO_START && $DO_BOOTSTRAP; then
    echo "━━━ Step 7/7: Bootstrapping VMs ━━━"

    for vm in "${START_ORDER[@]}"; do
        echo ""
        echo "── Bootstrapping $vm ──"
        bash "$SCRIPT_DIR/bootstrap_vm.sh" "$vm" || {
            echo "[WARN] Bootstrap failed for $vm — you can re-run manually:"
            echo "       bash $SCRIPT_DIR/bootstrap_vm.sh $vm"
        }
    done
else
    echo "━━━ Step 7/7: Skipping bootstrap ━━━"
fi

echo ""
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║                   Provisioning Complete                     ║"
echo "╠══════════════════════════════════════════════════════════════╣"
echo "║  VMs created:  ${#VMS[@]}                                   "
echo "║  Phase:        $PHASE                                       "
echo "║                                                             "
echo "║  Next steps:                                                "
echo "║   1. Verify VMs:  virsh list --all                          "
echo "║   2. SSH into VM:  sshpass -p college-ids-lab \\             "
echo "║                    ssh root@<mgmt-ip>                       "
echo "║   3. Start dashboard on host:                               "
echo "║      python dashboard_server.py                             "
echo "║   4. Start benign traffic:                                  "
echo "║      ssh root@<attacker-ip> python3 \\                      "
echo "║        /opt/college-ids/scripts/benign_http_generator.py    "
echo "║   5. Launch attack scenario:                                "
echo "║      ssh root@<attacker-ip> python3 \\                      "
echo "║        /opt/college-ids/scripts/attack_runner.py \\          "
echo "║        --attack tcp_flood --target <dept-ip>                "
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""

# Show VM status
echo "=== Current VM Status ==="
virsh list --all 2>/dev/null || true

echo ""
echo "=== Network Status ==="
virsh net-list --all 2>/dev/null || true
