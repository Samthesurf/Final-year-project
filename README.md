# Denial of Service Based Intrusion Detection Pipeline with Virtual segmented LANs

This is the clean public version of my final year project. It shows the complete pipeline I built for a machine learning based intrusion detection system that watches a segmented LAN, detects denial of service style attacks, logs the evidence, and displays the state of the lab on a browser dashboard.

The full private working folder contains raw datasets, VM disks, report drafts, backups, and other development files. Those are intentionally not included here. This repository keeps the parts someone needs to understand and reproduce the project without downloading many gigabytes of data first.

## What the project does

1. Trains IDS models from public IoT network traffic CSV files.
2. Exports a Random Forest model, an MLP model, a scaler, and metadata.
3. Runs a small virtual LAN with an attacker VM, a router VM, and department VMs.
4. Generates benign traffic and attack traffic inside the lab.
5. Runs live IDS monitoring on the VM traffic.
6. Collects logs, run manifests, health snapshots, and dashboard evidence.
7. Serves a local dashboard that shows topology, risk level, model probabilities, and attack detection evidence.

## Repository layout

```text
.
|-- dashboard/                  Browser dashboard files
|-- dashboard_backend.py         Dashboard data loading and aggregation
|-- dashboard_server.py          Local HTTP server for the dashboard
|-- train_models.py              Offline model training script
|-- pi_ids_monitor.py            Live IDS monitor used inside lab nodes
|-- ids_config.py                Shared features, labels, risk bands, and VM metadata
|-- traffic/                     Benign and attack traffic generators
|-- collectors/                  Heartbeat and container stats collectors
|-- provisioning/                Libvirt, KVM, and VM setup scripts and XML definitions
|-- analysis/                    Evaluation and plotting helpers
|-- tests/                       Unit tests for dashboard and evaluation code
|-- logs/                        Included IDS CSV logs from the experiment
|-- telemetry/run_manifests/     Attack run manifests
|-- results_archive/             Campaign logs, summaries, health snapshots, and result notes
|-- figures/                     Report and dashboard figures
`-- docs/                        Training result notes and architecture notes
```

## What is not included

The following files are not included because they are too large, generated locally, or not suitable for a clean public repository:

- Raw CIC IoT-DIAD 2024 dataset CSV folders.
- VM disk images, including `.qcow2`, `.img`, and ISO files.
- Python virtual environments.
- Office report drafts, backup `.docx` files, and temporary Word/WPS files.
- Full dashboard screenshot dumps and archive zip files.
- Local AI assistant prompts and handoff files.

The logs needed to inspect the experiment are included under `logs/`, `results_archive/logs/`, and `telemetry/run_manifests/`.

## Quick start: view the included dashboard logs

The dashboard backend uses only the Python standard library, so you can inspect the included logs without installing the ML training dependencies.

```bash
git clone https://github.com/Samthesurf/Final-year-project.git
cd "Final-year-project"
python3 dashboard_server.py --port 8787
```

Then open:

```text
http://127.0.0.1:8787
```

If port 8787 is busy, use another port:

```bash
python3 dashboard_server.py --port 8888
```

## Full Python setup

Use this if you want to retrain models, run the monitor, run tests, or regenerate analysis.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Run the tests:

```bash
python -m unittest discover -s tests
```

## Dataset download and placement

This project used the CIC IoT-DIAD 2024 dataset from the Canadian Institute for Cybersecurity at the University of New Brunswick.

Official dataset page:

```text
https://www.unb.ca/cic/datasets/iot-diad-2024.html
```

The official page describes the dataset as a dual function IoT device identification and anomaly detection dataset with 33 attacks across 105 IoT devices. This project uses the packet based CSV features because the selected features include fields such as `inter_arrival_time`, `payload_length`, `tcp_window_size`, `stream_1_count`, `stream_5_count`, `stream_10_count`, `jitter`, `stream_jitter_1_var`, `channel_1_count`, and `var_p`.

After downloading and extracting the dataset, arrange the selected CSV files like this inside a local dataset folder:

```text
local_dataset/
|-- benign dataset/
|   `-- BenignTraffic*.csv
|-- DOS/
|   `-- DoS-TCP_Flood*.csv
|-- ARP Spoofing/
|   `-- MITM-ArpSpoofing*.csv
|-- Brute force/
|   `-- DictionaryBruteForce*.csv
|-- Mirai dataset/
|   `-- Mirai-greeth_flood*.csv                 optional
|-- DDoS-HTTP_Flood-(1).csv
|-- DDoS-TCP_Flood1.csv
|-- DDoS-TCP_Flood2.csv
|-- DDoS-TCP_Flood3.csv
|-- DDoS-TCP_Flood4.csv
|-- DDoS-TCP_Flood5.csv
`-- DDoS-TCP_Flood6.csv
```

The exact file matching rules are in `ids_config.py` under `DATASET_GROUPS`. If your extracted dataset has slightly different names, either rename the folders/files to match the layout above or update the patterns in `ids_config.py`.

## Training the models

Train with all rows:

```bash
python train_models.py --dataset-root /path/to/local_dataset
```

For a faster test run, cap each profile to a smaller number of rows:

```bash
python train_models.py --dataset-root /path/to/local_dataset --rows-per-profile 50000
```

The training script writes these artifacts:

```text
random_forest_model.pkl
scaler.pkl
mlp_model.keras
mlp_model.tflite
mlp_model_weights.npz
ids_model_metadata.json
```

This public repository already includes the lightweight inference artifacts and the Random Forest pickle used for the final pipeline. Only load pickle files from a repository you trust. To avoid pickle trust issues, retrain locally and regenerate `random_forest_model.pkl` yourself.

## Running the virtual LAN lab

The VM disks are not included. To recreate the lab, use the scripts and XML definitions in `provisioning/`.

Host requirements:

- Linux host with KVM support.
- `libvirt`, `virsh`, `qemu-img`, and `qemu-system-x86_64`.
- Docker or Podman for department service containers.
- Alpine Linux virtual ISO downloaded separately from Alpine Linux.
- Enough RAM for the VM set you choose.

High level build flow:

```bash
# 1. Build the Alpine golden image. This is interactive the first time.
cd provisioning/golden-image
sudo bash build_golden_image.sh

# 2. Return to the repo root and provision the smaller daily build.
cd ../..
sudo bash provisioning/scripts/provision_all.sh --phase daily-build
```

The daily build uses five VMs:

```text
router-vm
attacker-vm
dept-electrical-vm
dept-computer-vm
dept-mechanical-vm
```

The VM XML files are included, but the generated overlay disks are not. They are created locally by the provisioning scripts.

## Starting collection and dashboard services

From the repo root:

```bash
bash collector_daemon.sh --interval 5
python dashboard_server.py --port 8787
```

Inside a department VM, the monitor uses the model artifacts and writes IDS rows to CSV:

```bash
python pi_ids_monitor.py \
  --model-dir /opt/college-ids/models \
  --department computer \
  --device-profile department_service \
  --log-file /opt/college-ids/logs/ids_monitor_log.csv
```

## Generating traffic

Start a simple department service:

```bash
python traffic/department_service.py --department computer --port 8080
```

Generate benign HTTP traffic:

```bash
python traffic/benign_http_generator.py \
  --target http://10.60.13.3:8080/ \
  --count 300 \
  --concurrency 3 \
  --run-id benign_baseline_01
```

Run controlled attacks only in your own lab environment:

```bash
python traffic/attack_runner.py http_flood \
  --url http://10.60.13.3:8080/ \
  --workers 12 \
  --duration 120 \
  --run-id http_demo_01

python traffic/attack_runner.py tcp_flood \
  --host 10.60.13.3 \
  --port 8080 \
  --workers 16 \
  --duration 120 \
  --payload-size 256 \
  --run-id tcp_demo_01

python traffic/attack_runner.py dictionary_bruteforce \
  --url http://10.60.13.3:8080/login \
  --username labuser \
  --password wrong1 \
  --password wrong2 \
  --password labpass123 \
  --run-id brute_demo_01
```

## Evaluating the included logs

The included campaign evidence can be summarized with:

```bash
python analysis/evaluate_live_runs.py --root .
```

Important included evidence:

```text
logs/*.csv                         IDS event logs
telemetry/run_manifests/*.json     Attack run metadata
results_archive/logs/*.log         Per-run attack logs
results_archive/run_log.csv        Campaign-level run table
results_archive/CAMPAIGN_270_RESULTS.md
```

## Final campaign summary

The final long run executed 270 attacks over 93.1 hours:

- 270 of 270 runs completed.
- Three attack types were used: HTTP Flood, TCP Flood, and Dictionary Brute Force.
- Three targets were used: Electrical, Computer, and Mechanical department VMs.
- The IDS wrote 442,314 total events during the campaign period.
- 31,017 IDS lines were attack-related.
- The dashboard server memory behavior was the main operational issue, which led to the optimized tail-reading logic in `dashboard_backend.py`.

The detailed result note is in:

```text
results_archive/CAMPAIGN_270_RESULTS.md
```

## Safety note

The attack tools in this repository are for an isolated lab only. Do not run them against public systems, school networks, workplace networks, or any device you do not own or have explicit permission to test.

## Author

UKPAI Samuel Chimnabiaozo  
Electrical/Electronics Engineering  
Afe Babalola University
