# Live Evaluation Guide

This guide turns live IDS runs into report-ready evidence.

## Inputs
- IDS logs from `ids_monitor_log.csv` or archived `logs/*.csv`
- attack manifests from `telemetry/run_manifests/*.json`
- optional dashboard screenshots and heartbeat snapshots

## Recommended Workflow
1. Start the monitor with a meaningful `--run-id`.
2. Run benign traffic first and archive the resulting IDS CSV.
3. Launch one scripted attack with `traffic/attack_runner.py`.
4. Stop the run and archive:
   - IDS CSV log
   - attack manifest
   - dashboard screenshot
5. Repeat for each scenario.

## Important Command Pattern
```bash
python pi_ids_monitor.py \
  --scenario benign \
  --device-profile department_service \
  --department computer \
  --vm-role department \
  --vm-name dept-computer-vm \
  --node-name dept-computer-vm \
  --run-id benign_baseline_01
```

For attack phases, keep the same run ID pattern aligned with the attack manifest:
```bash
python traffic/attack_runner.py http_flood \
  --url http://10.60.13.20:8080/ \
  --run-id http_demo_01
```

## Evaluate A Set Of Runs
```bash
python analysis/evaluate_live_runs.py \
  --output-json analysis/live_summary.json \
  --output-markdown analysis/live_summary.md
```

## What The Evaluator Reports
- overall event count
- Random Forest accuracy, false positive rate, and false negative rate
- MLP accuracy, false positive rate, and false negative rate
- per-scenario event counts and risk summaries
- manifest-based detection latency when a matching run manifest exists

## Reporting Advice
- Use offline metrics from `TRAINING_RUN_RESULTS.md` and `TRAINING_RUN_RESULTS_ALL_DATA.md` as the baseline model story.
- Use live metrics from `evaluate_live_runs.py` as the deployment story.
- Keep screenshots that show:
  - benign baseline
  - attack spike
  - alert appearance
  - recovery after attack stop

That split makes the project easier to defend academically: offline accuracy proves the model can learn, while live evaluation proves the deployed system can observe and react.
