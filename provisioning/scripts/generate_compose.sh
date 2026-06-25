#!/usr/bin/env bash
# ── generate_compose.sh ──────────────────────────────────────────────
# Generate Docker Compose files for each department VM.
#
# Usage:
#   bash generate_compose.sh [--department <slug>|--all]
# ─────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROV_DIR="$(dirname "$SCRIPT_DIR")"
source "$PROV_DIR/vm_ip_map.sh"

COMPOSE_DIR="$PROV_DIR/compose"
mkdir -p "$COMPOSE_DIR"

# Department definitions: slug, code, display_name
DEPARTMENTS=(
    "biomedical:bio:Biomedical Engineering"
    "electrical:eee:Electrical Engineering"
    "computer:cpe:Computer Engineering"
    "civil:civ:Civil Engineering"
    "chemical:che:Chemical Engineering"
    "petroleum:pet:Petroleum Engineering"
    "aeronautical:aer:Aeronautical Engineering"
    "mechanical:mec:Mechanical Engineering"
    "mechatronics:mtr:Mechatronics Engineering"
)

generate_compose() {
    local slug="$1"
    local code="$2"
    local display_name="$3"
    local output_file="$COMPOSE_DIR/docker-compose-${slug}.yml"

    cat > "$output_file" << EOF
# Docker Compose for ${display_name} department containers
# VM: dept-${slug}-vm
# Container prefix: ${code}-pc
#
# Container roles:
#   ${code}-pc-01: Main HTTP/login service      (128 MiB, 0.25 CPU)
#   ${code}-pc-02: Secondary HTTP service        (96 MiB,  0.20 CPU)
#   ${code}-pc-03: Benign client                 (64 MiB,  0.15 CPU)
#   ${code}-pc-04: Benign client                 (64 MiB,  0.15 CPU)
#   ${code}-pc-05: Passive workstation           (48 MiB,  0.10 CPU)
#   ${code}-pc-06: Spare target/utility          (48 MiB,  0.10 CPU)

services:
  ${code}-pc-01:
    container_name: ${code}-pc-01
    build:
      context: .
      dockerfile: Dockerfile.alpine-pc
    hostname: ${code}-pc-01
    mem_limit: 128m
    cpus: 0.25
    restart: unless-stopped
    environment:
      - ROLE=http_service
      - DEPARTMENT=${slug}
      - CONTAINER_NAME=${code}-pc-01
    # Main HTTP/login service — can run department_service.py
    command: >
      sh -c "
        if [ -f /opt/college-ids/scripts/department_service.py ]; then
          python3 /opt/college-ids/scripts/department_service.py
            --host 0.0.0.0 --port 8080
            --department ${slug}
            --node-name ${code}-pc-01;
        else
          echo '${code}-pc-01 HTTP service ready';
          while true; do sleep 3600; done;
        fi
      "
    ports:
      - "8080:8080"
    volumes:
      - /opt/college-ids/scripts:/opt/college-ids/scripts:ro
      - /opt/college-ids/logs:/opt/college-ids/logs

  ${code}-pc-02:
    container_name: ${code}-pc-02
    build:
      context: .
      dockerfile: Dockerfile.alpine-pc
    hostname: ${code}-pc-02
    mem_limit: 96m
    cpus: 0.20
    restart: unless-stopped
    environment:
      - ROLE=http_service_secondary
      - DEPARTMENT=${slug}
      - CONTAINER_NAME=${code}-pc-02
    command: >
      sh -c "
        echo '${code}-pc-02 secondary service ready';
        python3 -m http.server 8081 --directory /data 2>/dev/null ||
        while true; do sleep 3600; done
      "
    ports:
      - "8081:8081"
    volumes:
      - /opt/college-ids/scripts:/opt/college-ids/scripts:ro

  ${code}-pc-03:
    container_name: ${code}-pc-03
    build:
      context: .
      dockerfile: Dockerfile.alpine-pc
    hostname: ${code}-pc-03
    mem_limit: 64m
    cpus: 0.15
    restart: unless-stopped
    environment:
      - ROLE=benign_client
      - DEPARTMENT=${slug}
      - CONTAINER_NAME=${code}-pc-03
    command: >
      sh -c "echo '${code}-pc-03 benign client ready'; while true; do sleep 3600; done"

  ${code}-pc-04:
    container_name: ${code}-pc-04
    build:
      context: .
      dockerfile: Dockerfile.alpine-pc
    hostname: ${code}-pc-04
    mem_limit: 64m
    cpus: 0.15
    restart: unless-stopped
    environment:
      - ROLE=benign_client
      - DEPARTMENT=${slug}
      - CONTAINER_NAME=${code}-pc-04
    command: >
      sh -c "echo '${code}-pc-04 benign client ready'; while true; do sleep 3600; done"

  ${code}-pc-05:
    container_name: ${code}-pc-05
    build:
      context: .
      dockerfile: Dockerfile.alpine-pc
    hostname: ${code}-pc-05
    mem_limit: 48m
    cpus: 0.10
    restart: unless-stopped
    environment:
      - ROLE=passive_workstation
      - DEPARTMENT=${slug}
      - CONTAINER_NAME=${code}-pc-05
    command: >
      sh -c "echo '${code}-pc-05 passive workstation ready'; while true; do sleep 3600; done"

  ${code}-pc-06:
    container_name: ${code}-pc-06
    build:
      context: .
      dockerfile: Dockerfile.alpine-pc
    hostname: ${code}-pc-06
    mem_limit: 48m
    cpus: 0.10
    restart: unless-stopped
    environment:
      - ROLE=spare_target
      - DEPARTMENT=${slug}
      - CONTAINER_NAME=${code}-pc-06
    command: >
      sh -c "echo '${code}-pc-06 spare target ready'; while true; do sleep 3600; done"
EOF

    echo "  ✓ Generated $output_file"
}

# Parse arguments
TARGET="${1:---all}"
if [[ "$TARGET" == "--department" ]]; then
    TARGET_SLUG="${2:?Usage: generate_compose.sh --department <slug>}"
fi

echo "=== Generating Docker Compose files ==="
echo ""

for dept_entry in "${DEPARTMENTS[@]}"; do
    IFS=':' read -r slug code display_name <<< "$dept_entry"

    if [[ "$TARGET" == "--all" ]] || [[ "${TARGET_SLUG:-}" == "$slug" ]]; then
        generate_compose "$slug" "$code" "$display_name"
    fi
done

echo ""
echo "Done. Compose files are in $COMPOSE_DIR/"
