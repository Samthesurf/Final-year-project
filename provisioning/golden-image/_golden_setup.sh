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
    hping3 \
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
