#!/usr/bin/env bash
# ── bootstrap_vm.sh ──────────────────────────────────────────────────
# Copy models, scripts, configs, and service definitions into a
# running VM over SSH.
#
# Usage:
#   bash bootstrap_vm.sh <vm-name> [--role router|attacker|mitigation|department]
#
# Prerequisites:
#   - The VM must be running and reachable via SSH on a known lab IP
#   - The golden image must have SSH enabled
# ─────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROV_DIR="$(dirname "$SCRIPT_DIR")"
REPO_ROOT="$(dirname "$PROV_DIR")"
source "$PROV_DIR/vm_ip_map.sh"

VM_NAME="${1:?Usage: bootstrap_vm.sh <vm-name> [--role router|attacker|mitigation|department]}"
ROLE="${2:-auto}"
if [[ "$ROLE" == "--role" ]]; then
    ROLE="${3:-auto}"
fi

# Auto-detect role from VM name
if [[ "$ROLE" == "auto" ]]; then
    case "$VM_NAME" in
        router-vm)   ROLE="router" ;;
        attacker-vm) ROLE="attacker" ;;
        mitigation-vm) ROLE="mitigation" ;;
        dept-*)      ROLE="department" ;;
        *)
            echo "[ERROR] Cannot auto-detect role for $VM_NAME"
            exit 1
            ;;
    esac
fi

SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10"
SSH_USER="root"
SSH_PASS="college-ids-lab"

resolve_reachable_vm_ip() {
    local candidate_ips=""
    local ip

    if declare -F vm_ssh_candidate_ips >/dev/null 2>&1; then
        candidate_ips="$(vm_ssh_candidate_ips "$VM_NAME")"
    fi

    if [ -z "$candidate_ips" ]; then
        candidate_ips="$(vm_ssh_ip "$VM_NAME") $(vm_mgmt_ip "$VM_NAME")"
    fi

    for ip in $candidate_ips; do
        [ -z "$ip" ] && continue
        if sshpass -p "$SSH_PASS" ssh $SSH_OPTS "$SSH_USER@$ip" "echo ok" >/dev/null 2>&1; then
            echo "$ip"
            return 0
        fi
    done

    return 1
}

VM_IP="$(resolve_reachable_vm_ip || true)"
if [ -z "$VM_IP" ]; then
    echo "[ERROR] Could not reach $VM_NAME over SSH using known candidate IPs."
    exit 1
fi

# sshpass helper
do_ssh() {
    sshpass -p "$SSH_PASS" ssh $SSH_OPTS "$SSH_USER@$VM_IP" "$@"
}

do_scp() {
    sshpass -p "$SSH_PASS" scp $SSH_OPTS "$@"
}

echo "=== Bootstrapping $VM_NAME ($ROLE) at $VM_IP ==="

# ── Wait for SSH ──
echo "[1/6] Waiting for SSH on $VM_IP..."
MAX_RETRIES=30
for i in $(seq 1 $MAX_RETRIES); do
    if do_ssh "echo ok" &>/dev/null; then
        echo "       SSH is up after $i attempts."
        break
    fi
    if [ "$i" -eq "$MAX_RETRIES" ]; then
        echo "[ERROR] SSH not reachable after $MAX_RETRIES attempts."
        exit 1
    fi
    sleep 2
done

# ── Set hostname ──
echo "[2/6] Setting hostname to $VM_NAME..."
do_ssh "hostname $VM_NAME && echo $VM_NAME > /etc/hostname"

# ── Copy shared files ──
echo "[3/6] Copying shared Python scripts and configs..."
REMOTE_BASE="/opt/college-ids"

# Create directory structure (in case golden setup wasn't applied)
do_ssh "mkdir -p $REMOTE_BASE/scripts $REMOTE_BASE/models $REMOTE_BASE/logs \
    $REMOTE_BASE/telemetry/heartbeats $REMOTE_BASE/telemetry/container_stats \
    $REMOTE_BASE/telemetry/monitor_states $REMOTE_BASE/telemetry/monitor_overrides \
    $REMOTE_BASE/telemetry/run_manifests $REMOTE_BASE/traffic_logs \
    $REMOTE_BASE/services /etc/conf.d"

# Copy IDS config
do_scp "$REPO_ROOT/ids_config.py" "$SSH_USER@$VM_IP:$REMOTE_BASE/scripts/"

# Copy collectors
do_scp "$REPO_ROOT/collectors/heartbeat_agent.py" "$SSH_USER@$VM_IP:$REMOTE_BASE/scripts/"
do_scp "$REPO_ROOT/collectors/container_stats_agent.py" "$SSH_USER@$VM_IP:$REMOTE_BASE/scripts/"

# Copy IDS monitor
do_scp "$REPO_ROOT/pi_ids_monitor.py" "$SSH_USER@$VM_IP:$REMOTE_BASE/scripts/"

# Copy ML models
MLP_TFLITE="$REPO_ROOT/mlp_model.tflite"
MLP_NUMPY_WEIGHTS="$REPO_ROOT/mlp_model_weights.npz"
MLP_EXPORTER="$REPO_ROOT/analysis/export_mlp_weights_from_tflite.py"
if [ -f "$MLP_TFLITE" ] && [ ! -f "$MLP_NUMPY_WEIGHTS" ] && [ -f "$MLP_EXPORTER" ]; then
    if python3 "$MLP_EXPORTER" --input-model "$MLP_TFLITE" --output "$MLP_NUMPY_WEIGHTS" >/dev/null 2>&1; then
        echo "       Generated mlp_model_weights.npz from mlp_model.tflite."
    else
        echo "       [WARN] Could not generate mlp_model_weights.npz from mlp_model.tflite."
    fi
fi

for model_file in "$REPO_ROOT"/mlp_model.tflite "$REPO_ROOT"/mlp_model_weights.npz "$REPO_ROOT"/random_forest_model.pkl "$REPO_ROOT"/scaler.pkl; do
    if [ -f "$model_file" ]; then
        do_scp "$model_file" "$SSH_USER@$VM_IP:$REMOTE_BASE/models/"
    fi
done

# ── Role-specific files ──
echo "[4/6] Copying role-specific files for $ROLE..."

case "$ROLE" in
    router)
        # Router gets iptables rules for forwarding between networks
        do_ssh << 'ROUTEREOF'
# Enable IP forwarding
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/01-router.conf
sysctl -p /etc/sysctl.d/01-router.conf 2>/dev/null || true

# Basic iptables forwarding rules
iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
iptables -A FORWARD -i eth1 -o eth0 -j ACCEPT
iptables -A FORWARD -i eth0 -o eth1 -m state --state RELATED,ESTABLISHED -j ACCEPT

# Save rules
mkdir -p /etc/iptables
iptables-save > /etc/iptables/rules-save
ROUTEREOF
        ;;

    attacker)
        # Attacker gets traffic tools
        do_scp "$REPO_ROOT/traffic/attack_runner.py" "$SSH_USER@$VM_IP:$REMOTE_BASE/scripts/"
        do_scp "$REPO_ROOT/traffic/benign_http_generator.py" "$SSH_USER@$VM_IP:$REMOTE_BASE/scripts/"
        if [ -f "$REPO_ROOT/mirai_credentials.txt" ]; then
            do_scp "$REPO_ROOT/mirai_credentials.txt" "$SSH_USER@$VM_IP:$REMOTE_BASE/scripts/"
        fi
        ;;

    mitigation)
        # Mitigation VM is intentionally minimal. No extra runtime payload needed.
        ;;

    department)
        # Department gets the department service and compose files
        DEPT_SLUG=$(vm_dept_slug "$VM_NAME")
        CONTAINER_PREFIX=$(vm_container_prefix "$VM_NAME")

        if [ -n "$DEPT_SLUG" ]; then
            do_scp "$REPO_ROOT/traffic/department_service.py" "$SSH_USER@$VM_IP:$REMOTE_BASE/scripts/"

            # Generate and copy compose file
            COMPOSE_SRC="$PROV_DIR/compose/docker-compose-${DEPT_SLUG}.yml"
            if [ -f "$COMPOSE_SRC" ]; then
                do_scp "$COMPOSE_SRC" "$SSH_USER@$VM_IP:$REMOTE_BASE/docker-compose.yml"
            fi

            # Copy Dockerfile for department containers
            if [ -f "$PROV_DIR/compose/Dockerfile.alpine-pc" ]; then
                do_scp "$PROV_DIR/compose/Dockerfile.alpine-pc" "$SSH_USER@$VM_IP:$REMOTE_BASE/Dockerfile.alpine-pc"
            fi
        fi
        ;;
esac

# ── Install OpenRC services ──
echo "[5/6] Installing OpenRC service definitions..."
SERVICE_DIR="$PROV_DIR/services"

# Heartbeat agent service
if [ -f "$SERVICE_DIR/ids-heartbeat" ]; then
    do_scp "$SERVICE_DIR/ids-heartbeat" "$SSH_USER@$VM_IP:/etc/init.d/ids-heartbeat"
    do_ssh "chmod +x /etc/init.d/ids-heartbeat"

    # Create config for this VM
    do_ssh "cat > /etc/conf.d/ids-heartbeat << EOF
NODE_NAME=\"$VM_NAME\"
ROLE=\"$ROLE\"
DEPARTMENT=\"$(vm_dept_slug "$VM_NAME")\"
EOF"
    do_ssh "rc-update add ids-heartbeat default 2>/dev/null || true"
fi

# IDS monitor service (department and router VMs)
if [ -f "$SERVICE_DIR/ids-monitor" ] && [[ "$ROLE" == "router" || "$ROLE" == "department" ]]; then
    do_scp "$SERVICE_DIR/ids-monitor" "$SSH_USER@$VM_IP:/etc/init.d/ids-monitor"
    do_ssh "chmod +x /etc/init.d/ids-monitor"

    do_ssh "cat > /etc/conf.d/ids-monitor << EOF
NODE_NAME=\"$VM_NAME\"
DEPARTMENT=\"$(vm_dept_slug "$VM_NAME")\"
VM_ROLE=\"$ROLE\"
EOF"
    do_ssh "rc-update add ids-monitor default 2>/dev/null || true"
fi

# Container stats agent service (department VMs only)
if [ -f "$SERVICE_DIR/ids-container-stats" ] && [[ "$ROLE" == "department" ]]; then
    do_scp "$SERVICE_DIR/ids-container-stats" "$SSH_USER@$VM_IP:/etc/init.d/ids-container-stats"
    do_ssh "chmod +x /etc/init.d/ids-container-stats"

    do_ssh "cat > /etc/conf.d/ids-container-stats << EOF
NODE_NAME=\"$VM_NAME\"
DEPARTMENT=\"$(vm_dept_slug "$VM_NAME")\"
EOF"
    do_ssh "rc-update add ids-container-stats default 2>/dev/null || true"
fi

# ── Start services ──
echo "[6/6] Starting services..."
do_ssh "rc-service ids-heartbeat start 2>/dev/null || true"
if [[ "$ROLE" == "router" || "$ROLE" == "department" ]]; then
    do_ssh "rc-service ids-monitor start 2>/dev/null || true"
fi
if [[ "$ROLE" == "department" ]]; then
    do_ssh "rc-service docker start 2>/dev/null || true"
    do_ssh "rc-service ids-container-stats start 2>/dev/null || true"
    # Start department containers
    do_ssh "cd $REMOTE_BASE && docker-compose up -d 2>/dev/null || true"
fi

echo ""
echo "=== Bootstrap complete for $VM_NAME ($ROLE) ==="
echo "    IP:       $VM_IP"
echo "    Services: heartbeat$([ "$ROLE" == "router" ] || [ "$ROLE" == "department" ] && echo ", ids-monitor")$([ "$ROLE" == "department" ] && echo ", container-stats, docker-compose")"
