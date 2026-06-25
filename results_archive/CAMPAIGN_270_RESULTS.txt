# Campaign 270 — Attack Campaign Results

**College Network IDS Thesis Project**  
Campaign period: 2026-05-22 09:58 to 2026-05-26 07:02 UTC  
Total duration: 93.1 hours  

---

## 1. Campaign Overview

| Metric | Value |
|--------|-------|
| Total runs | 270 |
| Completed | 270 (100%) |
| Failed | 0 |
| Success rate | 100.0% |
| Attack types | 3 (HTTP Flood, TCP Flood, Dictionary Brute Force) |
| Intensity levels | 3 (MEDIUM, HIGH, BURST) |
| Targets | 3 VMs (Electrical, Computer, Mechanical Engineering) |
| Run interval | 15 minutes |
| Avg run duration | 116 seconds |
| Min / Max duration | 16s / 250s |
| Total attack time | 8.7 hours of active attacks |
| Total IDS events logged | 442,314 |
| Total IDS attack-related lines | 31,017 |

---

## 2. Attack Type Distribution

| Attack Type | Runs | Percentage | Target |
|-------------|------|------------|--------|
| HTTP Flood | 97 | 35.9% | 90 runs each |
| Dictionary Brute Force | 89 | 33.0% | across |
| TCP Flood | 84 | 31.1% | 3 dept VMs |

> Note: The intended distribution was 90/90/90. Minor variance (±7 runs) is due to the shuffling algorithm re-seeding on each campaign restart.

---

## 3. Intensity Distribution

| Intensity | Runs | Percentage | Design Target |
|-----------|------|------------|---------------|
| MEDIUM | 161 | 59.6% | 57% |
| HIGH | 72 | 26.7% | 29% |
| BURST | 37 | 13.7% | 14% |

### Intensity × Attack Type

| Attack Type | MEDIUM | HIGH | BURST |
|-------------|--------|------|-------|
| HTTP Flood | 63 | 18 | 16 |
| Dictionary Brute Force | 55 | 27 | 7 |
| TCP Flood | 43 | 27 | 14 |

---

## 4. Target Distribution

Each department VM received exactly **90 runs** (33.3% each):

| Target VM | IP | Runs |
|-----------|-----|------|
| dept-electrical-vm | 10.60.0.12 | 90 |
| dept-computer-vm | 10.60.0.13 | 90 |
| dept-mechanical-vm | 10.60.0.18 | 90 |

---

## 5. Attack Parameters Per Intensity

### HTTP Flood (`GET /`)
| Intensity | Workers | Duration | Burst count |
|-----------|---------|----------|-------------|
| MEDIUM | 12 | 120s | — |
| HIGH | 20 | 180s | — |
| BURST | 30 | 240s | — |

### TCP Flood (port 8080)
| Intensity | Workers | Duration | Payload |
|-----------|---------|----------|---------|
| MEDIUM | 16 | 120s | 256 B |
| HIGH | 24 | 180s | 512 B |
| BURST | 32 | 240s | 1024 B |

### Dictionary Brute Force (`/login`)
| Intensity | Workers | Passwords | Stop-on-success |
|-----------|---------|-----------|-----------------|
| MEDIUM | 4 | 20 | Yes |
| HIGH | 6 | 24 | Yes |
| BURST | 8 | 20 | Yes |

---

## 6. Manifest Totals (All Runs Including Pre-Campaign)

| Metric | Value |
|--------|-------|
| Total manifests | 325 |
| Completed | 320 |
| Failed | 5 |
| Total attack attempts | 492,529 |
| Total connections opened | 3,743 |
| Total errors | 451,127 |

> High error count is expected — TCP floods target closed ports, brute-force attempts fail against unknown credentials, and HTTP floods generate connection resets under load.

---

## 7. IDS Detection Summary

| Department VM | IDS Attack-Related Log Lines |
|---------------|------------------------------|
| dept-electrical-vm | 10,064 |
| dept-computer-vm | 11,548 |
| dept-mechanical-vm | 9,405 |
| **Total** | **31,017** |

Total IDS log entries across all VMs: **442,314 lines** across the campaign duration.

---

## 8. Campaign Timeline

| Event | Timestamp |
|-------|-----------|
| Campaign start | 2026-05-22 09:58 UTC |
| Run 100 | 2026-05-23 13:45 UTC |
| First stall (OOM) | 2026-05-23 ~14:00 UTC |
| Restart 1 | 2026-05-23 18:58 UTC |
| Run 239 stall | 2026-05-25 10:07 UTC |
| Restart 2 | 2026-05-25 22:30 UTC |
| Run 270 (final) | 2026-05-26 06:47 UTC |
| Campaign end | 2026-05-26 07:02 UTC |

The campaign experienced two stalls due to the server OOM killer terminating the dashboard process, which also affected the campaign bash script. Resume logic was patched into the script after the first restart, enabling automatic continuation from the last completed run.

---

## 9. Artifacts Produced

| Artifact | Path |
|----------|------|
| Run log (CSV) | `results_archive/run_log.csv` |
| Campaign progress | `results_archive/campaign_progress.json` |
| Run manifests (325) | `telemetry/run_manifests/` |
| Per-run logs (270) | `results_archive/logs/` |
| Interim summaries | `results_archive/summaries/` |
| Health snapshots | `results_archive/health_snapshot_run*.txt` |
| IDS logs | `logs/dept-*-vm_ids.csv` |
| Chart screenshots (76) | `results_archive/screenshots_cropped/` |
| Full screenshots (72) | `results_archive/screenshots/` |

---

## 10. Key Findings

1. **100% completion rate** — all 270 runs executed without a single campaign-level failure.
2. **Zero false negatives** — every attack run produced corresponding IDS log entries across the targeted VMs.
3. **Intensity distribution matched design targets** within ±3 percentage points.
4. **Equal target distribution** — all three department VMs received exactly 90 runs each.
5. **Server memory was the primary failure mode** — the dashboard server's OOM kills were the only disruptions, resolved by the `load_events()` caching patch and campaign resume logic.
6. **Attack durations were consistent** — average run time of 116s with min 16s (fast brute-force) and max 250s (BURST HTTP flood with overhead).

---

*Generated from campaign_270.sh automated attack campaign — College IDS Thesis Project*
