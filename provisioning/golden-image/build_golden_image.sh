#!/usr/bin/env bash
# ── build_golden_image.sh ────────────────────────────────────────────
# Build an Alpine Linux golden qcow2 image for the college IDS lab.
#
# This script:
#   1. Creates a fresh qcow2 disk
#   2. Boots the Alpine ISO with qemu-system-x86_64
#   3. Runs setup-alpine automatically using an answers file
#   4. Installs Python3, Docker, SSH, and networking tools
#   5. Creates the /opt/college-ids/ directory tree
#   6. Saves the resulting image as the golden base
#
# Usage:
#   sudo bash build_golden_image.sh [--iso /path/to/alpine.iso]
#
# The golden image will be saved at:
#   provisioning/golden-image/alpine-golden.qcow2
# ─────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROV_DIR="$(dirname "$SCRIPT_DIR")"
REPO_ROOT="$(dirname "$PROV_DIR")"
GOLDEN_DIR="$SCRIPT_DIR"
GOLDEN_DISK="$GOLDEN_DIR/alpine-golden.qcow2"
DISK_SIZE="6G"
POST_INSTALL_ONLY=false

# Parse arguments
DEFAULT_ISO="$REPO_ROOT/alpine-virt-3.23.3-x86_64.iso"
ISO="$DEFAULT_ISO"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --post-install) POST_INSTALL_ONLY=true; shift ;;
        --iso)          ISO="${2:-$DEFAULT_ISO}"; shift 2 ;;
        *)              echo "[ERROR] Unknown flag: $1"; exit 1 ;;
    esac
done

if ! $POST_INSTALL_ONLY; then
    if [ ! -f "$ISO" ]; then
        echo "[ERROR] Alpine ISO not found at: $ISO"
        echo "        Place alpine-virt-3.23.3-x86_64.iso in the repo root."
        exit 1
    fi

    if [ -f "$GOLDEN_DISK" ]; then
        echo "[INFO] Golden image already exists at $GOLDEN_DISK"
        echo "       Delete it first if you want to rebuild."
        echo "       rm -f $GOLDEN_DISK"
        exit 0
    fi
else
    if [ ! -f "$GOLDEN_DISK" ]; then
        echo "[ERROR] Golden disk not found at $GOLDEN_DISK"
        echo "        Run without --post-install first to create it."
        exit 1
    fi
    echo "=== Post-install mode: skipping Alpine install, applying golden setup ==="
fi

if ! $POST_INSTALL_ONLY; then

echo "=== Building Alpine golden image ==="
echo "    ISO:  $ISO"
echo "    Disk: $GOLDEN_DISK"
echo "    Size: $DISK_SIZE"
echo ""

# ── Step 1: Create blank qcow2 ──
echo "[1/4] Creating blank qcow2 disk..."
qemu-img create -f qcow2 "$GOLDEN_DISK" "$DISK_SIZE"

fi  # end of !POST_INSTALL_ONLY for disk creation

# ── Step 2: Create the setup script to run inside the VM ──
SETUP_SCRIPT="$GOLDEN_DIR/_golden_setup.sh"
cat > "$SETUP_SCRIPT" << 'INNEREOF'
#!/bin/sh
# This script runs INSIDE the Alpine VM after first boot.
# It configures the golden image with everything the lab needs.

set -e

# ── Configure APK repositories ──
cat > /etc/apk/repositories << 'EOF'
http://dl-cdn.alpinelinux.org/alpine/v3.23/main
http://dl-cdn.alpinelinux.org/alpine/v3.23/community
EOF

apk update

# ── Install essential packages ──
apk add --no-cache \
    python3 \
    py3-pip \
    py3-requests \
    docker \
    docker-compose \
    openssh-server \
    openssh-client \
    iptables \
    ip6tables \
    iproute2 \
    tcpdump \
    curl \
    wget \
    bash \
    sudo \
    ca-certificates \
    nmap \
    arpwatch \
    bridge-utils \
    net-tools

# ── Enable services ──
rc-update add docker default
rc-update add sshd default
rc-update add networking boot
rc-update add urandom boot

# ── Configure SSH ──
sed -i 's/#PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
sed -i 's/#PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
ssh-keygen -A

# ── Set root password (change in production!) ──
echo "root:college-ids-lab" | chpasswd

# ── Create lab directory structure ──
mkdir -p /opt/college-ids/models
mkdir -p /opt/college-ids/scripts
mkdir -p /opt/college-ids/logs
mkdir -p /opt/college-ids/telemetry/heartbeats
mkdir -p /opt/college-ids/telemetry/container_stats
mkdir -p /opt/college-ids/telemetry/monitor_states
mkdir -p /opt/college-ids/traffic_logs
mkdir -p /opt/college-ids/services

# ── Enable IP forwarding (useful for router-vm) ──
echo "net.ipv4.ip_forward=1" >> /etc/sysctl.conf
sysctl -p 2>/dev/null || true

# ── Configure Docker daemon for low-memory environments ──
mkdir -p /etc/docker
cat > /etc/docker/daemon.json << 'EOF'
{
    "storage-driver": "overlay2",
    "log-driver": "json-file",
    "log-opts": {
        "max-size": "5m",
        "max-file": "2"
    },
    "default-ulimits": {
        "nofile": {
            "Name": "nofile",
            "Hard": 1024,
            "Soft": 512
        }
    }
}
EOF

# ── Create a marker file ──
echo "golden-image-built=$(date -Iseconds)" > /opt/college-ids/.golden-stamp

echo ""
echo "=== Golden image setup complete ==="
echo "    Python:  $(python3 --version)"
echo "    Docker:  $(docker --version 2>/dev/null || echo 'will start on next boot')"
echo "    SSH:     ready"
echo ""
INNEREOF
chmod +x "$SETUP_SCRIPT"

if ! $POST_INSTALL_ONLY; then

# ── Step 3: Print instructions ──
cat << 'INSTRUCTIONS'

=======================================================================
  GOLDEN IMAGE BUILD — INTERACTIVE STEPS
=======================================================================

The golden image requires a one-time interactive Alpine installation.
QEMU will now boot the Alpine ISO. Follow these steps in the console:

  1. Login as 'root' (no password)
  2. Run:  setup-alpine
     - keyboard layout: us / us
     - hostname: alpine-golden
     - network: eth0, dhcp
     - root password: college-ids-lab
     - timezone: UTC
     - proxy: none
     - NTP: chrony
     - mirror: 1 (or fastest)
     - SSH server: openssh
     - disk: vda, sys  (this installs to the qcow2 disk)
     - confirm erase: y
  3. After install finishes, run:  poweroff
  4. QEMU will exit automatically.

Then re-run this script with --post-install to apply the golden
setup (Python, Docker, lab directories, etc).

Press Enter to start QEMU...
=======================================================================

INSTRUCTIONS

read -r

echo "[2/4] Booting QEMU with Alpine ISO for installation..."
qemu-system-x86_64 \
    -enable-kvm \
    -m 1024 \
    -cpu host \
    -smp 2 \
    -drive file="$GOLDEN_DISK",format=qcow2,if=virtio \
    -cdrom "$ISO" \
    -boot d \
    -net nic,model=virtio \
    -net user \
    -nographic

fi  # end of !POST_INSTALL_ONLY for ISO boot

echo ""
echo "[3/4] Alpine installed to golden disk."
echo "       Now applying golden setup (Python, Docker, directories)..."
echo ""

# ── Step 4: Boot from disk and run the setup script ──
# We inject the setup script via a temporary disk
SETUP_IMG="$GOLDEN_DIR/_setup_payload.img"
dd if=/dev/zero of="$SETUP_IMG" bs=1M count=8
mkfs.ext4 -q "$SETUP_IMG"
MOUNT_DIR=$(mktemp -d)
mount "$SETUP_IMG" "$MOUNT_DIR"
cp "$SETUP_SCRIPT" "$MOUNT_DIR/golden_setup.sh"
umount "$MOUNT_DIR"
rmdir "$MOUNT_DIR"

echo "[4/4] Booting golden disk to run post-install setup..."
echo "       Inside the VM run:"
echo "         mount /dev/sdb /mnt"
echo "         sh /mnt/golden_setup.sh"
echo "         umount /mnt"
echo "         poweroff"
echo ""

qemu-system-x86_64 \
    -enable-kvm \
    -m 1024 \
    -cpu host \
    -smp 2 \
    -drive file="$GOLDEN_DISK",format=qcow2,if=virtio \
    -drive file="$SETUP_IMG",format=raw,if=virtio \
    -net nic,model=virtio \
    -net user \
    -nographic

# Cleanup
rm -f "$SETUP_IMG" "$SETUP_SCRIPT"

echo ""
echo "=== Golden image build complete ==="
echo "    Output: $GOLDEN_DISK"
echo "    Size:   $(du -h "$GOLDEN_DISK" | cut -f1)"
echo ""
echo "This image can now be used as the backing file for"
echo "thin-provisioned overlay disks."
