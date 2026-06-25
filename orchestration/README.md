# College Network Lab Blueprint

This folder is the implementation-facing blueprint for the phased college IDS lab.

## Source Of Truth
- `college_topology.json` defines the VM names, department inventory, network names, resource caps, and topology layout used by the dashboard and telemetry tooling.

## Host Strategy
- Hypervisor: `QEMU-KVM` via `libvirt`
- Base guest image: `alpine-virt-3.23.3-x86_64.iso`
- Clone strategy: build one Alpine golden image, then create thin-provisioned `qcow2` overlays for every VM
- Runtime model: keep the lab headless and manage it over SSH

## VM Roles
- `router-vm`: the routed choke point between the attacker segment and the shared campus backbone
- `attacker-vm`: launches scripted attack traffic and can also host benign traffic tools during validation
- `dept-*-vm`: nine department VMs, each carrying roughly six lightweight containers that behave like departmental computers or services

## Recommended Resource Caps
- `router-vm`: `1` vCPU, `512 MiB` RAM, `4 GiB` thin-provisioned disk
- `attacker-vm`: `2` vCPU, `1 GiB` RAM, `6 GiB` thin-provisioned disk
- Department VMs: `1` vCPU, `768 MiB` to `1 GiB` RAM, `4 GiB` thin-provisioned disk

These caps are intentionally conservative so the host can run a subset daily and still support a short full-topology demo.

## Networks
- `attacker-net`: isolated attacker segment routed into the lab
- `campus-backbone`: shared department backbone for phase 1
- `mgmt-net`: optional management access for SSH, file sync, and dashboard reachability

Phase 1 keeps the departments on the shared backbone to reduce complexity. Once the base lab is stable, each department can be moved to its own routed or VLAN-backed segment using the `department_segments` block in `college_topology.json`.

## Daily Build Mode
Bring up only:
- `router-vm`
- `attacker-vm`
- `dept-computer-vm`
- `dept-electrical-vm`
- `dept-mechanical-vm`

This gives you one attacker, one router, and three representative departments for dashboard work, IDS validation, and traffic generation without exhausting host memory.

## Demo Mode
Bring up all `11` VMs only for short runs, ideally after:
- trimming old logs
- stopping unnecessary host applications
- keeping all VMs headless
- avoiding container images larger than necessary

## Suggested Provisioning Flow
1. Install Alpine once into a golden `qcow2` image.
2. Add SSH, Python, and the chosen container runtime to the golden image.
3. Create per-VM overlay disks from that base image.
4. Define `libvirt` networks that match the names in `college_topology.json`.
5. Create `router-vm` and `attacker-vm` first.
6. Create one department VM and validate IDS logging, heartbeats, container stats, and benign traffic.
7. Clone the remaining department VMs after the first department pattern is stable.

## Container Pattern Per Department
Each department VM should expose a similar small set of services:
- one lightweight HTTP service for benign traffic
- one login-like POST endpoint for brute-force simulation
- several supporting "PC" containers that can make scheduled requests to other departments

Use the prefixes in `college_topology.json` so telemetry and screenshots stay consistent across the whole project.

## Startup Order
1. `router-vm`
2. `attacker-vm`
3. target department VMs
4. department service containers
5. heartbeat and container-stats agents
6. IDS monitors
7. host dashboard
8. benign traffic generator
9. attack runner for the selected scenario

## Logging And Evidence
Treat every run as a small experiment:
- archive IDS CSV logs per scenario
- keep heartbeat and container snapshots
- record start and stop times for attacks
- export dashboard screenshots after each phase

The evaluation helpers under `analysis/` assume this workflow.
