# Traffic Generators

This folder provides lightweight traffic tools that map cleanly to the current IDS labels.

## Files
- `department_service.py`: small HTTP service with `/`, `/health`, `/metrics`, and `/login`
- `benign_http_generator.py`: low-rate inter-department HTTP traffic generator
- `attack_runner.py`: controlled attack launcher for `tcp_flood`, `http_flood`, `arp_spoofing`, and `dictionary_bruteforce`

## Suggested Usage

### 1. Start a department service
```bash
python traffic/department_service.py --department computer --port 8080
```

### 2. Run benign baseline traffic
```bash
python traffic/benign_http_generator.py \
  --target http://10.60.13.20:8080/ \
  --target http://10.60.12.20:8080/health \
  --count 300 \
  --concurrency 3 \
  --run-id benign_baseline_01
```

### 3. Launch mapped attacks
```bash
python traffic/attack_runner.py tcp_flood --host 10.60.13.20 --port 8080 --run-id tcp_demo_01
python traffic/attack_runner.py http_flood --url http://10.60.13.20:8080/ --run-id http_demo_01
python traffic/attack_runner.py arp_spoofing --interface eth0 --victim-ip 10.60.13.20 --spoof-ip 10.60.0.1 --run-id arp_demo_01
python traffic/attack_runner.py dictionary_bruteforce --url http://10.60.13.20:8080/login --username labuser --password wrong1 --password wrong2 --password labpass123 --run-id brute_demo_01
```

## Scenario Mapping
- `tcp_flood`: repeated TCP connections and payload bursts to a target port
- `http_flood`: repeated HTTP requests against the department web service
- `arp_spoofing`: forged ARP replies on the lab LAN
- `dictionary_bruteforce`: repeated login attempts against the `/login` endpoint

## Logging
- benign traffic writes CSV logs under `traffic_logs/`
- attack runs write:
  - JSONL lifecycle events under `traffic_logs/attack_runner.jsonl`
  - one manifest JSON per run under `telemetry/run_manifests/`

Those manifests are used later by the live evaluation helpers in `analysis/`.
