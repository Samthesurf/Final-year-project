#!/usr/bin/env bash
# ── run_live_attack.sh ───────────────────────────────────────────────
# Host-side wrapper that runs a scripted attack via attack_runner.py on
# attacker-vm while the target IDS monitor(s) are retagged in real time.
#
# What it does:
#   1. Pre-writes an "active" manifest on attacker-vm so the dashboard can
#      see a live run as soon as the collector_daemon picks it up.
#   2. Drops an override JSON on the target VM (and router-vm) so
#      pi_ids_monitor.py immediately logs rows with the attack scenario,
#      run_id, and a realistic device_profile. That makes risk_score
#      non-zero and lets event_matches_attack_run correlate detections by
#      run_id.
#   3. Invokes attack_runner.py on attacker-vm with the supplied args.
#   4. Clears the override file(s) and pulls the final manifest + JSONL
#      back to the host so the dashboard converges to "completed" cleanly.
#
# Usage:
#   bash provisioning/scripts/run_live_attack.sh <scenario> <target_vm> [attack-runner args...]
#
# Examples:
#   bash provisioning/scripts/run_live_attack.sh http_flood dept-computer-vm \
#       --url http://10.60.13.3:8080/ --workers 12 --duration 120 --method GET
#
#   bash provisioning/scripts/run_live_attack.sh tcp_flood dept-electrical-vm \
#       --host 10.60.12.3 --port 8080 --workers 16 --duration 60 --payload-size 256
#
# Notes:
#   - If --run-id is not supplied, one is synthesized from the target VM
#     short name and scenario.
#   - The wrapper always redirects --event-log and --manifest-file to the
#     canonical /opt/college-ids paths, overriding whatever the caller
#     passes so the dashboard pipeline stays in one place.
# ─────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROV_DIR="$(dirname "$SCRIPT_DIR")"
REPO_ROOT="$(dirname "$PROV_DIR")"
source "$PROV_DIR/vm_ip_map.sh"

SSH_USER="root"
SSH_PASS="college-ids-lab"
SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR"
REMOTE_BASE="/opt/college-ids"

usage() {
    cat <<'EOF'
Usage:
  bash provisioning/scripts/run_live_attack.sh <scenario> <target_vm> [-- attack-runner-args...]

Scenarios: http_flood | tcp_flood | arp_spoofing | dictionary_bruteforce
Target VM: dept-*-vm (use "none" or "-" if the scenario has no single target, e.g. LAN-wide ARP spoof)

Environment overrides:
  DEVICE_PROFILE   device_profile name (default: department_service)
  ROUTER_VM        router VM name (default: router-vm)
  EXTRA_MONITOR_VMS space-separated list of extra VMs that should also pick up the override
EOF
}

if [ $# -lt 2 ]; then
    usage >&2
    exit 2
fi

SCENARIO="$1"; shift
TARGET_VM="$1"; shift
if [ "$TARGET_VM" = "-" ] || [ "$TARGET_VM" = "none" ]; then
    TARGET_VM=""
fi

case "$SCENARIO" in
    http_flood|tcp_flood|arp_spoofing|dictionary_bruteforce) ;;
    *)
        echo "[ERROR] Unknown scenario: $SCENARIO" >&2
        usage >&2
        exit 2
        ;;
esac

DEVICE_PROFILE="${DEVICE_PROFILE:-department_service}"
ROUTER_VM="${ROUTER_VM:-router-vm}"
EXTRA_MONITOR_VMS="${EXTRA_MONITOR_VMS:-}"

require_command() {
    local cmd="$1"
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[ERROR] Missing required command: $cmd" >&2
        exit 1
    fi
}
require_command sshpass
require_command ssh
require_command scp

do_ssh() {
    local host="$1"; shift
    sshpass -p "$SSH_PASS" ssh $SSH_OPTS "$SSH_USER@$host" "$@"
}

do_scp_from() {
    local host="$1"; local remote="$2"; local local_path="$3"
    sshpass -p "$SSH_PASS" scp $SSH_OPTS "$SSH_USER@$host:$remote" "$local_path" 2>/dev/null || true
}

resolve_reachable_vm_ip() {
    local vm_name="$1"
    local candidate_ips
    candidate_ips="$(vm_ssh_candidate_ips "$vm_name")"
    if [ -z "$candidate_ips" ]; then
        candidate_ips="$(vm_ssh_ip "$vm_name")"
    fi
    local ip
    for ip in $candidate_ips; do
        [ -z "$ip" ] && continue
        if do_ssh "$ip" "echo ok" >/dev/null 2>&1; then
            echo "$ip"
            return 0
        fi
    done
    return 1
}

json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    printf '%s' "$s"
}

# ── 1. Parse forwarded attack args to extract / inject --run-id. ────
FORWARD_ARGS=()
RUN_ID=""
prev=""
for arg in "$@"; do
    case "$arg" in
        --run-id=*) RUN_ID="${arg#--run-id=}" ;;
    esac
    if [ "$prev" = "--run-id" ]; then
        RUN_ID="$arg"
    fi
    FORWARD_ARGS+=("$arg")
    prev="$arg"
done

if [ -z "$RUN_ID" ]; then
    SHORT="${TARGET_VM#dept-}"
    SHORT="${SHORT%-vm}"
    [ -z "$SHORT" ] && SHORT="lab"
    RUN_ID="${SHORT}_${SCENARIO}_$(date +%Y%m%d_%H%M%S)"
    FORWARD_ARGS+=(--run-id "$RUN_ID")
fi

MANIFEST_BASENAME="${SCENARIO}_${RUN_ID}.json"
REMOTE_MANIFEST="$REMOTE_BASE/telemetry/run_manifests/$MANIFEST_BASENAME"
REMOTE_EVENT_LOG="$REMOTE_BASE/traffic_logs/attack_runner.jsonl"
LOCAL_MANIFEST_DIR="$REPO_ROOT/telemetry/run_manifests"
LOCAL_TRAFFIC_DIR="$REPO_ROOT/traffic_logs"
mkdir -p "$LOCAL_MANIFEST_DIR" "$LOCAL_TRAFFIC_DIR"

# ── 2. Resolve reachable VM IPs. ──
ATTACKER_IP="$(resolve_reachable_vm_ip attacker-vm)" || {
    echo "[ERROR] Could not reach attacker-vm via SSH" >&2
    exit 1
}
ROUTER_IP="$(resolve_reachable_vm_ip "$ROUTER_VM" 2>/dev/null || true)"

TARGET_IP=""
if [ -n "$TARGET_VM" ]; then
    TARGET_IP="$(resolve_reachable_vm_ip "$TARGET_VM" 2>/dev/null || true)"
    if [ -z "$TARGET_IP" ]; then
        echo "[WARN] Could not reach $TARGET_VM; proceeding without an override on it."
    fi
fi

EXTRA_IPS=()
for vm in $EXTRA_MONITOR_VMS; do
    ip="$(resolve_reachable_vm_ip "$vm" 2>/dev/null || true)"
    if [ -n "$ip" ]; then
        EXTRA_IPS+=("$vm:$ip")
    else
        echo "[WARN] Extra monitor VM $vm not reachable; skipping."
    fi
done

# ── 3. Build the override JSON. expires_at is computed on each VM so
#      the monitor's local clock owns the comparison.
write_override() {
    local vm_name="$1"; local ip="$2"
    local remote_dir="$REMOTE_BASE/telemetry/monitor_overrides"
    local remote_path="$remote_dir/${vm_name}.json"
    local expires_at
    expires_at="$(do_ssh "$ip" "python3 -c 'import datetime; print((datetime.datetime.now() + datetime.timedelta(minutes=15)).isoformat(timespec=\"seconds\"))' 2>/dev/null" || true)"
    if [ -z "$expires_at" ]; then
        expires_at="$(date -d '+15 minutes' +%Y-%m-%dT%H:%M:%S 2>/dev/null || echo "")"
    fi
    local payload
    payload=$(printf '{"scenario":"%s","run_id":"%s","device_profile":"%s","expires_at":"%s","set_by":"run_live_attack.sh","set_at":"%s"}' \
        "$(json_escape "$SCENARIO")" \
        "$(json_escape "$RUN_ID")" \
        "$(json_escape "$DEVICE_PROFILE")" \
        "$(json_escape "$expires_at")" \
        "$(date +%Y-%m-%dT%H:%M:%S)")
    do_ssh "$ip" "mkdir -p $remote_dir && cat > $remote_path.tmp && mv $remote_path.tmp $remote_path" <<EOF
$payload
EOF
    echo "[OK] Override active on $vm_name ($ip) scenario=$SCENARIO run_id=$RUN_ID"
}

clear_override() {
    local vm_name="$1"; local ip="$2"
    do_ssh "$ip" "rm -f $REMOTE_BASE/telemetry/monitor_overrides/${vm_name}.json" >/dev/null 2>&1 || true
    echo "[OK] Override cleared on $vm_name"
}

# ── 4. Pre-write an "active" manifest on the attacker-vm. ────────────
STARTED_AT="$(do_ssh "$ATTACKER_IP" "python3 -c 'import datetime; print(datetime.datetime.now().isoformat(timespec=\"seconds\"))'" 2>/dev/null || date +%Y-%m-%dT%H:%M:%S)"
TARGET_VM_ESCAPED="$(json_escape "$TARGET_VM")"
INITIAL_MANIFEST=$(cat <<EOF
{
  "run_id": "$(json_escape "$RUN_ID")",
  "scenario": "$(json_escape "$SCENARIO")",
  "started_at": "$(json_escape "$STARTED_AT")",
  "finished_at": "",
  "status": "active",
  "target": {"vm_name": "$TARGET_VM_ESCAPED"},
  "parameters": {},
  "results": {},
  "orchestrator": "run_live_attack.sh"
}
EOF
)

do_ssh "$ATTACKER_IP" "mkdir -p $REMOTE_BASE/telemetry/run_manifests $REMOTE_BASE/traffic_logs && cat > $REMOTE_MANIFEST.tmp && mv $REMOTE_MANIFEST.tmp $REMOTE_MANIFEST" <<EOF
$INITIAL_MANIFEST
EOF
echo "[OK] Active manifest written on attacker-vm: $MANIFEST_BASENAME"

# Immediately copy the active manifest down so the dashboard can light up
# before the collector's next cycle.
cp /dev/null "$LOCAL_MANIFEST_DIR/$MANIFEST_BASENAME.lock" 2>/dev/null || true
do_scp_from "$ATTACKER_IP" "$REMOTE_MANIFEST" "$LOCAL_MANIFEST_DIR/$MANIFEST_BASENAME"

# ── 5. Write overrides on target + router + any extras. ─────────────
TEARDOWN_TARGETS=()
if [ -n "$TARGET_VM" ] && [ -n "$TARGET_IP" ]; then
    write_override "$TARGET_VM" "$TARGET_IP"
    TEARDOWN_TARGETS+=("$TARGET_VM:$TARGET_IP")
fi
if [ -n "$ROUTER_IP" ]; then
    write_override "$ROUTER_VM" "$ROUTER_IP"
    TEARDOWN_TARGETS+=("$ROUTER_VM:$ROUTER_IP")
fi
for entry in "${EXTRA_IPS[@]:-}"; do
    [ -z "$entry" ] && continue
    vm="${entry%%:*}"
    ip="${entry##*:}"
    write_override "$vm" "$ip"
    TEARDOWN_TARGETS+=("$vm:$ip")
done

teardown() {
    local entry vm ip
    for entry in "${TEARDOWN_TARGETS[@]:-}"; do
        [ -z "$entry" ] && continue
        vm="${entry%%:*}"
        ip="${entry##*:}"
        clear_override "$vm" "$ip" || true
    done
}
trap teardown EXIT INT TERM

# ── 6. Run the attack. attack_runner.py will rewrite the manifest with
#      started_at + finished_at + status=completed at the end.
ESCAPED_ARGS=""
for a in "${FORWARD_ARGS[@]:-}"; do
    ESCAPED_ARGS+=" $(printf '%q' "$a")"
done

REMOTE_CMD="python3 $REMOTE_BASE/scripts/attack_runner.py $SCENARIO$ESCAPED_ARGS --event-log $REMOTE_EVENT_LOG --manifest-file $REMOTE_MANIFEST"
echo "[RUN] $REMOTE_CMD"
do_ssh "$ATTACKER_IP" "$REMOTE_CMD"
ATTACK_RC=$?

# ── 7. Pull back final manifest + event log so the local dashboard sees
#      the completed run.
do_scp_from "$ATTACKER_IP" "$REMOTE_MANIFEST" "$LOCAL_MANIFEST_DIR/$MANIFEST_BASENAME"
do_scp_from "$ATTACKER_IP" "$REMOTE_EVENT_LOG" "$LOCAL_TRAFFIC_DIR/attack_runner.jsonl"

if [ $ATTACK_RC -ne 0 ]; then
    echo "[WARN] attack_runner.py exited with code $ATTACK_RC"
    exit "$ATTACK_RC"
fi

echo "[DONE] Live attack complete: run_id=$RUN_ID scenario=$SCENARIO target=$TARGET_VM"
