import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import dashboard_backend as backend


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate archived IDS CSV logs and optional run manifests to "
            "produce live experiment metrics."
        )
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root containing IDS logs and telemetry.",
    )
    parser.add_argument(
        "--risk-threshold",
        type=float,
        default=0.5,
        help="Risk score threshold used when computing detection latency.",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Optional path for a JSON summary.",
    )
    parser.add_argument(
        "--output-markdown",
        type=Path,
        default=None,
        help="Optional path for a Markdown summary.",
    )
    return parser.parse_args()


def safe_divide(numerator, denominator):
    if denominator <= 0:
        return 0.0
    return numerator / denominator


def confusion_metrics(events, prediction_key):
    tp = tn = fp = fn = 0
    for event in events:
        actual = int(event.get("actual_label", 0))
        predicted = int(event.get(prediction_key, 0))
        if actual == 1 and predicted == 1:
            tp += 1
        elif actual == 0 and predicted == 0:
            tn += 1
        elif actual == 0 and predicted == 1:
            fp += 1
        else:
            fn += 1

    total = tp + tn + fp + fn
    return {
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": round(safe_divide(tp + tn, total), 6),
        "precision": round(safe_divide(tp, tp + fp), 6),
        "recall": round(safe_divide(tp, tp + fn), 6),
        "false_positive_rate": round(safe_divide(fp, fp + tn), 6),
        "false_negative_rate": round(safe_divide(fn, fn + tp), 6),
    }


def summarize_events(events):
    if not events:
        return {
            "event_count": 0,
            "avg_risk_score": 0.0,
            "peak_risk_score": 0.0,
            "avg_latency_ms": 0.0,
            "alert_windows": 0,
        }

    total_risk = sum(event["risk_score"] for event in events)
    total_latency = sum(event["latency_ms"] for event in events)
    return {
        "event_count": len(events),
        "avg_risk_score": round(total_risk / len(events), 6),
        "peak_risk_score": round(max(event["risk_score"] for event in events), 6),
        "avg_latency_ms": round(total_latency / len(events), 6),
        "alert_windows": sum(1 for event in events if event["is_alert"]),
    }


def group_by_scenario(events):
    grouped = defaultdict(list)
    for event in events:
        grouped[event["scenario"]].append(event)
    return grouped


def manifest_window_events(events, manifest):
    run_id = manifest.get("run_id", "")
    if run_id:
        matching_run = [event for event in events if event.get("run_id") == run_id]
        if matching_run:
            return matching_run

    started_at = backend.parse_iso_timestamp(manifest.get("started_at", ""))
    finished_at = backend.parse_iso_timestamp(manifest.get("finished_at", ""))
    if not started_at:
        return []
    finished_at = finished_at or (started_at + timedelta(minutes=2))
    return [
        event
        for event in events
        if backend.parse_iso_timestamp(event["timestamp"])
        and started_at <= backend.parse_iso_timestamp(event["timestamp"]) <= finished_at
    ]


def detection_latency(events, started_at, prediction_key, risk_threshold):
    started_timestamp = backend.parse_iso_timestamp(started_at)
    if not started_timestamp:
        return None

    for event in events:
        event_timestamp = backend.parse_iso_timestamp(event["timestamp"])
        if not event_timestamp:
            continue
        if int(event.get(prediction_key, 0)) == 1 or float(event.get("risk_score", 0)) >= risk_threshold:
            return round((event_timestamp - started_timestamp).total_seconds(), 6)
    return None


def summarize_manifests(events, manifests, risk_threshold):
    summaries = []
    for manifest in manifests:
        matching_events = manifest_window_events(events, manifest)
        summaries.append(
            {
                "run_id": manifest.get("run_id", ""),
                "scenario": manifest.get("scenario", ""),
                "status": manifest.get("status", "unknown"),
                "started_at": manifest.get("started_at", ""),
                "finished_at": manifest.get("finished_at", ""),
                "event_count": len(matching_events),
                "mlp_detection_latency_s": detection_latency(
                    matching_events,
                    manifest.get("started_at", ""),
                    "mlp_prediction",
                    risk_threshold,
                ),
                "rf_detection_latency_s": detection_latency(
                    matching_events,
                    manifest.get("started_at", ""),
                    "rf_prediction",
                    risk_threshold,
                ),
                "peak_risk_score": round(
                    max((event["risk_score"] for event in matching_events), default=0.0),
                    6,
                ),
            }
        )
    return summaries


def render_markdown(summary):
    lines = [
        "# Live IDS Evaluation Summary",
        "",
        "## Overall",
        f"- Events: `{summary['overall']['event_count']}`",
        f"- Average risk score: `{summary['overall']['avg_risk_score']}`",
        f"- Peak risk score: `{summary['overall']['peak_risk_score']}`",
        f"- Average latency (ms): `{summary['overall']['avg_latency_ms']}`",
        "",
        "## Model Metrics",
        f"- Random Forest accuracy: `{summary['random_forest']['accuracy']}`",
        f"- Random Forest false positive rate: `{summary['random_forest']['false_positive_rate']}`",
        f"- Random Forest false negative rate: `{summary['random_forest']['false_negative_rate']}`",
        f"- MLP accuracy: `{summary['mlp']['accuracy']}`",
        f"- MLP false positive rate: `{summary['mlp']['false_positive_rate']}`",
        f"- MLP false negative rate: `{summary['mlp']['false_negative_rate']}`",
        "",
        "## Per Scenario",
    ]

    for scenario, payload in summary["per_scenario"].items():
        lines.extend(
            [
                f"### `{scenario}`",
                f"- Events: `{payload['event_count']}`",
                f"- Average risk score: `{payload['avg_risk_score']}`",
                f"- Peak risk score: `{payload['peak_risk_score']}`",
                f"- Alert windows: `{payload['alert_windows']}`",
            ]
        )

    if summary["manifests"]:
        lines.extend(["", "## Manifest Latency"])
        for manifest in summary["manifests"]:
            lines.extend(
                [
                    f"### `{manifest['scenario']}` / `{manifest['run_id'] or 'run'}`",
                    f"- Event count: `{manifest['event_count']}`",
                    f"- MLP detection latency (s): `{manifest['mlp_detection_latency_s']}`",
                    f"- RF detection latency (s): `{manifest['rf_detection_latency_s']}`",
                    f"- Peak risk score: `{manifest['peak_risk_score']}`",
                ]
            )

    return "\n".join(lines) + "\n"


def main():
    args = parse_args()
    root = args.root.resolve()
    # Offline evaluation must use the full evidence set. The dashboard default
    # intentionally tails recent rows for responsiveness.
    events = backend.load_events(root, limit=None)
    manifests = backend.load_run_manifests(root)

    summary = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "overall": summarize_events(events),
        "random_forest": confusion_metrics(events, "rf_prediction"),
        "mlp": confusion_metrics(events, "mlp_prediction"),
        "per_scenario": {
            scenario: summarize_events(group)
            for scenario, group in group_by_scenario(events).items()
        },
        "manifests": summarize_manifests(events, manifests, args.risk_threshold),
    }
    summary["overall"]["event_count"] = len(events)

    output_json = json.dumps(summary, indent=2)
    print(output_json)

    if args.output_json:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(output_json + "\n", encoding="utf-8")

    if args.output_markdown:
        args.output_markdown.parent.mkdir(parents=True, exist_ok=True)
        args.output_markdown.write_text(render_markdown(summary), encoding="utf-8")


if __name__ == "__main__":
    main()
