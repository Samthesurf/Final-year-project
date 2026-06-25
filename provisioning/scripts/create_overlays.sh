#!/usr/bin/env bash
# ── create_overlays.sh ───────────────────────────────────────────────
# Create thin-provisioned qcow2 overlay disks for the college IDS lab.
# Each VM gets its own overlay backed by the golden image.
#
# Usage:
#   bash create_overlays.sh [--phase daily-build|demo-full]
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

GOLDEN_DISK="$PROV_DIR/golden-image/alpine-golden.qcow2"
OVERLAY_DIR="$PROV_DIR/overlays"

PHASE="${1:-demo-full}"
if [[ "$PHASE" == "--phase" ]]; then
    PHASE="${2:-demo-full}"
fi

if [ ! -f "$GOLDEN_DISK" ]; then
    echo "[ERROR] Golden image not found at: $GOLDEN_DISK"
    echo "        Run build_golden_image.sh first."
    exit 1
fi

mkdir -p "$OVERLAY_DIR"

# Select VMs based on phase
case "$PHASE" in
    daily-build)
        VMS=("${DAILY_BUILD_VMS[@]}")
        ;;
    demo-full|*)
        VMS=("${ALL_VMS[@]}")
        ;;
esac

# Create mitigation overlay only when mitigation mode is enabled.
if [[ "$MITIGATION_ENABLED" == "1" ]] && [[ ! " ${VMS[*]} " =~ " ${MITIGATION_VM} " ]]; then
    VMS+=("${MITIGATION_VM}")
fi

echo "=== Creating qcow2 overlay disks ==="
echo "    Phase:  $PHASE"
echo "    Golden: $GOLDEN_DISK"
echo "    Output: $OVERLAY_DIR/"
echo ""

for vm in "${VMS[@]}"; do
    overlay="$OVERLAY_DIR/${vm}.qcow2"

    if [ -f "$overlay" ]; then
        echo "[SKIP]   $vm — overlay already exists"
        continue
    fi

    echo "[CREATE] $vm overlay (inherits golden image size)"
    qemu-img create -f qcow2 \
        -b "$GOLDEN_DISK" \
        -F qcow2 \
        "$overlay"
done

echo ""
echo "=== Overlay disks created ==="
ls -lh "$OVERLAY_DIR/"*.qcow2 2>/dev/null || echo "(none found)"
echo ""
echo "Done. Each overlay is thin-provisioned and shares the golden base."
