import argparse
import math
import re
import sys
import textwrap
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")

import matplotlib.dates as mdates
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.ticker import PercentFormatter
from sklearn.metrics import (
    auc,
    average_precision_score,
    confusion_matrix,
    precision_recall_curve,
    roc_curve,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ids_config import SELECTED_FEATURES, iter_selected_dataset_groups


RANDOM_STATE = 42
SUMMARY_FILENAME = "SUPERVISOR_TRAINING_RESULTS_SUMMARY.md"

PRIMARY_COLORS = {
    "rf": "#2563eb",
    "mlp": "#059669",
    "benign": "#2563eb",
    "attack": "#dc2626",
    "capped": "#7c3aed",
    "full": "#d97706",
    "accent": "#0f172a",
    "muted": "#64748b",
}


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Generate report-ready IDS training and live evaluation figures "
            "as PNG images."
        )
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root containing training summaries, models, and logs.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Optional output directory for PNG figures.",
    )
    parser.add_argument(
        "--rows-per-profile-sample",
        type=int,
        default=3000,
        help="Sample size per profile for EDA-style feature figures.",
    )
    parser.add_argument(
        "--timeline-points",
        type=int,
        default=600,
        help="Number of latest archived live events to include in the timeline figure.",
    )
    return parser.parse_args()


def configure_style():
    plt.style.use("seaborn-v0_8-whitegrid")
    plt.rcParams.update(
        {
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "axes.edgecolor": "#cbd5e1",
            "axes.labelcolor": "#0f172a",
            "axes.titleweight": "bold",
            "axes.titlesize": 15,
            "axes.labelsize": 11,
            "xtick.color": "#334155",
            "ytick.color": "#334155",
            "legend.frameon": True,
            "legend.facecolor": "white",
            "legend.edgecolor": "#cbd5e1",
            "savefig.facecolor": "white",
            "savefig.bbox": "tight",
        }
    )


def relative_to_root(path, root):
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def split_pipe_row(line):
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def parse_pipe_table(table_lines):
    headers = split_pipe_row(table_lines[0])
    rows = []
    for line in table_lines[2:]:
        if not line.strip().startswith("|"):
            continue
        values = split_pipe_row(line)
        if len(values) != len(headers):
            continue
        rows.append(dict(zip(headers, values)))
    return rows


def table_after(lines, heading):
    start_index = None
    for index, line in enumerate(lines):
        if line.strip() == heading:
            start_index = index
            break
    if start_index is None:
        raise ValueError(f"Heading not found: {heading}")

    table_lines = []
    cursor = start_index + 1
    while cursor < len(lines) and not lines[cursor].strip().startswith("|"):
        cursor += 1
    while cursor < len(lines) and lines[cursor].strip().startswith("|"):
        table_lines.append(lines[cursor].strip())
        cursor += 1
    if len(table_lines) < 2:
        raise ValueError(f"No table found after heading: {heading}")
    return parse_pipe_table(table_lines)


def strip_markup(value):
    return str(value).replace("`", "").replace(",", "").strip()


def to_float(value):
    cleaned = strip_markup(value)
    match = re.search(r"-?\d+(?:\.\d+)?(?:e[+-]?\d+)?", cleaned, flags=re.IGNORECASE)
    return float(match.group()) if match else 0.0


def to_int(value):
    cleaned = strip_markup(value)
    match = re.search(r"-?\d+", cleaned)
    return int(match.group()) if match else 0


def parse_duration_seconds(value):
    cleaned = strip_markup(value)
    minute_match = re.search(r"(\d+)m", cleaned)
    second_match = re.search(r"(\d+(?:\.\d+)?)s", cleaned)
    if minute_match or second_match:
        minutes = int(minute_match.group(1)) if minute_match else 0
        seconds = float(second_match.group(1)) if second_match else 0.0
        return minutes * 60 + seconds
    return to_float(cleaned)


def human_count(value):
    value = float(value)
    if value >= 1_000_000:
        return f"{value / 1_000_000:.2f}M"
    if value >= 1_000:
        return f"{value / 1_000:.1f}k"
    return f"{value:.0f}"


def human_bytes(value):
    value = float(value)
    units = ["B", "KB", "MB", "GB"]
    for unit in units:
        if value < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.2f} GB"


def wrap_labels(labels, width=14):
    return [textwrap.fill(str(label), width=width) for label in labels]


def annotate_bar_container(ax, container, formatter, orientation="vertical"):
    for patch in container:
        if orientation == "horizontal":
            value = patch.get_width()
            position = (value, patch.get_y() + patch.get_height() / 2)
            ha = "left"
            va = "center"
            xytext = (4, 0)
        else:
            value = patch.get_height()
            position = (patch.get_x() + patch.get_width() / 2, value)
            ha = "center"
            va = "bottom"
            xytext = (0, 4)
        if np.isnan(value):
            continue
        ax.annotate(
            formatter(value),
            position,
            ha=ha,
            va=va,
            fontsize=9,
            xytext=xytext,
            textcoords="offset points",
        )


def save_figure(fig, output_dir, filename):
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / filename
    fig.savefig(path, dpi=220)
    plt.close(fig)
    return path


def discover_files(root, patterns):
    files = []
    seen = set()
    for pattern in patterns:
        for path in sorted(root.glob(pattern)):
            resolved_path = path.resolve()
            if path.is_file() and resolved_path not in seen:
                files.append(path)
                seen.add(resolved_path)
    return files


def load_training_summary(root):
    summary_path = root / SUMMARY_FILENAME
    lines = summary_path.read_text(encoding="utf-8").splitlines()
    return {
        "summary_path": summary_path,
        "rows_per_profile": table_after(lines, "## 2. Rows Loaded Per Profile"),
        "class_counts": table_after(lines, "## 3. Class Counts by Stage"),
        "rf_accuracy": table_after(lines, "### 4.1 Accuracy"),
        "rf_capped_report": table_after(lines, "### 4.2 Classification Report (Capped Run)"),
        "rf_full_report": table_after(lines, "### 4.3 Classification Report (Full-Data Run)"),
        "mlp_accuracy": table_after(lines, "### 5.1 Accuracy"),
        "mlp_capped_epochs": table_after(lines, "### 5.2 Epoch-by-Epoch Metrics (Capped Run)"),
        "mlp_full_epochs": table_after(lines, "### 5.3 Epoch-by-Epoch Metrics (Full-Data Run)"),
        "artifacts_capped": table_after(lines, "### 6.1 Capped Run"),
        "artifacts_full": table_after(lines, "### 6.2 Full-Data Run"),
        "comparison": table_after(lines, "## 7. Direct Numeric Comparison"),
        "run_configuration": table_after(lines, "## 1. Run Configuration Numbers"),
    }


def build_accuracy_frame(summary):
    rf_rows = {row["Run"]: to_float(row["Accuracy"]) for row in summary["rf_accuracy"]}
    mlp_rows = {row["Run"]: to_float(row["Accuracy"]) for row in summary["mlp_accuracy"]}
    frame = pd.DataFrame(
        [
            {"run": "Capped", "model": "Random Forest", "accuracy": rf_rows.get("Capped", 0.0)},
            {"run": "Capped", "model": "MLP", "accuracy": mlp_rows.get("Capped", 0.0)},
            {
                "run": "Full-data",
                "model": "Random Forest",
                "accuracy": rf_rows.get("Full-data", 0.0),
            },
            {"run": "Full-data", "model": "MLP", "accuracy": mlp_rows.get("Full-data", 0.0)},
        ]
    )
    return frame


def build_rf_metric_frame(report_rows, run_name):
    records = []
    for row in report_rows:
        if not row["Class"].startswith(("0", "1")):
            continue
        class_name = "Benign" if row["Class"].startswith("0") else "Attack"
        records.append(
            {
                "run": run_name,
                "class_name": class_name,
                "precision": to_float(row["Precision"]),
                "recall": to_float(row["Recall"]),
                "f1": to_float(row["F1-score"]),
                "support": to_int(row["Support"]),
            }
        )
    return pd.DataFrame(records)


def rounded4(value):
    return f"{float(value):.4f}"


def candidate_counts(recall, support):
    center = int(round(recall * support))
    start = max(0, center - 60)
    end = min(support, center + 60)
    return [count for count in range(start, end + 1) if rounded4(count / support) == rounded4(recall)]


def reconstruct_binary_confusion(report_rows):
    benign_row = next(row for row in report_rows if row["Class"].startswith("0"))
    attack_row = next(row for row in report_rows if row["Class"].startswith("1"))

    support_benign = to_int(benign_row["Support"])
    support_attack = to_int(attack_row["Support"])
    precision_benign = to_float(benign_row["Precision"])
    recall_benign = to_float(benign_row["Recall"])
    precision_attack = to_float(attack_row["Precision"])
    recall_attack = to_float(attack_row["Recall"])

    solutions = []
    for true_negative in candidate_counts(recall_benign, support_benign):
        false_positive = support_benign - true_negative
        for true_positive in candidate_counts(recall_attack, support_attack):
            false_negative = support_attack - true_positive
            benign_precision = true_negative / max(true_negative + false_negative, 1)
            attack_precision = true_positive / max(true_positive + false_positive, 1)
            if (
                rounded4(benign_precision) == rounded4(precision_benign)
                and rounded4(attack_precision) == rounded4(precision_attack)
            ):
                diff = (
                    abs(benign_precision - precision_benign)
                    + abs(attack_precision - precision_attack)
                    + abs(true_negative / support_benign - recall_benign)
                    + abs(true_positive / support_attack - recall_attack)
                )
                solutions.append((diff, true_negative, false_positive, false_negative, true_positive))

    if not solutions:
        raise ValueError("Unable to reconstruct a confusion matrix from the saved report metrics.")

    _, true_negative, false_positive, false_negative, true_positive = min(solutions)
    return np.array([[true_negative, false_positive], [false_negative, true_positive]])


def draw_confusion_matrix(ax, matrix, title):
    image = ax.imshow(matrix, cmap="Blues")
    plt.colorbar(image, ax=ax, fraction=0.046, pad=0.04)
    ax.set_title(title)
    ax.set_xlabel("Predicted label")
    ax.set_ylabel("Actual label")
    ax.set_xticks([0, 1], labels=["Benign", "Attack"])
    ax.set_yticks([0, 1], labels=["Benign", "Attack"])

    threshold = matrix.max() / 2 if matrix.size else 0
    for row_index in range(matrix.shape[0]):
        for column_index in range(matrix.shape[1]):
            value = matrix[row_index, column_index]
            ax.text(
                column_index,
                row_index,
                f"{value:,}",
                ha="center",
                va="center",
                color="white" if value > threshold else PRIMARY_COLORS["accent"],
                fontsize=11,
                fontweight="bold",
            )


def plot_rows_per_profile(summary, output_dir):
    rows = summary["rows_per_profile"]
    profile_names = [textwrap.fill(row["Profile"].replace("_", " ").title(), 12) for row in rows]
    capped = [to_int(row["Capped run rows"]) for row in rows]
    full = [to_int(row["Full-data run rows"]) for row in rows]

    fig, ax = plt.subplots(figsize=(12, 6))
    x_positions = np.arange(len(profile_names))
    width = 0.38
    capped_bars = ax.bar(
        x_positions - width / 2,
        capped,
        width=width,
        label="Capped run",
        color=PRIMARY_COLORS["capped"],
    )
    full_bars = ax.bar(
        x_positions + width / 2,
        full,
        width=width,
        label="Full-data run",
        color=PRIMARY_COLORS["full"],
    )
    ax.set_title("Rows Loaded Per Traffic Profile")
    ax.set_ylabel("Rows loaded (log scale)")
    ax.set_yscale("log")
    ax.set_xticks(x_positions, profile_names)
    ax.legend()
    annotate_bar_container(ax, capped_bars, human_count)
    annotate_bar_container(ax, full_bars, human_count)
    return save_figure(fig, output_dir, "01_dataset_rows_per_profile.png")


def plot_class_balance_pipeline(summary, output_dir):
    rows = summary["class_counts"]
    stages = [textwrap.fill(row["Stage"].replace("(", "\n("), 16) for row in rows]
    capped_benign = [to_int(row["Capped benign"]) for row in rows]
    capped_attack = [to_int(row["Capped attack"]) for row in rows]
    full_benign = [to_int(row["Full benign"]) for row in rows]
    full_attack = [to_int(row["Full attack"]) for row in rows]
    x_positions = np.arange(len(stages))

    fig, axes = plt.subplots(1, 2, figsize=(15, 6), sharey=False)
    capped_bottom = axes[0].bar(
        x_positions,
        capped_benign,
        color=PRIMARY_COLORS["benign"],
        label="Benign",
    )
    axes[0].bar(
        x_positions,
        capped_attack,
        bottom=capped_benign,
        color=PRIMARY_COLORS["attack"],
        label="Attack",
    )
    axes[0].set_title("Class Balance Pipeline: Capped Run")
    axes[0].set_ylabel("Rows")
    axes[0].set_xticks(x_positions, stages)
    axes[0].legend()
    annotate_bar_container(axes[0], capped_bottom, human_count)

    full_bottom = axes[1].bar(
        x_positions,
        full_benign,
        color=PRIMARY_COLORS["benign"],
        label="Benign",
    )
    axes[1].bar(
        x_positions,
        full_attack,
        bottom=full_benign,
        color=PRIMARY_COLORS["attack"],
        label="Attack",
    )
    axes[1].set_title("Class Balance Pipeline: Full-data Run")
    axes[1].set_xticks(x_positions, stages)
    axes[1].legend()
    annotate_bar_container(axes[1], full_bottom, human_count)
    return save_figure(fig, output_dir, "02_class_balance_pipeline.png")


def plot_model_accuracy_comparison(summary, output_dir):
    frame = build_accuracy_frame(summary)
    runs = ["Capped", "Full-data"]
    x_positions = np.arange(len(runs))
    width = 0.34
    fig, ax = plt.subplots(figsize=(10, 6))

    rf_values = [
        frame[(frame["run"] == run) & (frame["model"] == "Random Forest")]["accuracy"].iloc[0]
        for run in runs
    ]
    mlp_values = [
        frame[(frame["run"] == run) & (frame["model"] == "MLP")]["accuracy"].iloc[0]
        for run in runs
    ]

    rf_bars = ax.bar(
        x_positions - width / 2,
        rf_values,
        width=width,
        label="Random Forest",
        color=PRIMARY_COLORS["rf"],
    )
    mlp_bars = ax.bar(
        x_positions + width / 2,
        mlp_values,
        width=width,
        label="MLP",
        color=PRIMARY_COLORS["mlp"],
    )
    ax.set_title("Model Accuracy Comparison Across Training Runs")
    ax.set_ylabel("Accuracy")
    ax.set_ylim(0.9, 1.0)
    ax.yaxis.set_major_formatter(PercentFormatter(1.0))
    ax.set_xticks(x_positions, runs)
    ax.legend()
    annotate_bar_container(ax, rf_bars, lambda value: f"{value:.2%}")
    annotate_bar_container(ax, mlp_bars, lambda value: f"{value:.2%}")
    return save_figure(fig, output_dir, "03_model_accuracy_comparison.png")


def plot_rf_per_class_metrics(summary, output_dir):
    capped_frame = build_rf_metric_frame(summary["rf_capped_report"], "Capped")
    full_frame = build_rf_metric_frame(summary["rf_full_report"], "Full-data")
    metrics = ["precision", "recall", "f1"]
    fig, axes = plt.subplots(1, 2, figsize=(15, 6), sharey=True)

    for axis, frame, title in (
        (axes[0], capped_frame, "Random Forest Per-Class Metrics: Capped Run"),
        (axes[1], full_frame, "Random Forest Per-Class Metrics: Full-data Run"),
    ):
        x_positions = np.arange(len(frame["class_name"]))
        width = 0.22
        for offset, metric, color in (
            (-width, "precision", PRIMARY_COLORS["rf"]),
            (0, "recall", PRIMARY_COLORS["mlp"]),
            (width, "f1", PRIMARY_COLORS["full"]),
        ):
            bars = axis.bar(
                x_positions + offset,
                frame[metric],
                width=width,
                label=metric.upper(),
                color=color,
            )
            annotate_bar_container(axis, bars, lambda value: f"{value:.2%}")

        axis.set_title(title)
        axis.set_xticks(x_positions, frame["class_name"])
        axis.set_ylim(0.9, 1.01)
        axis.yaxis.set_major_formatter(PercentFormatter(1.0))
        axis.legend()
    axes[0].set_ylabel("Score")
    return save_figure(fig, output_dir, "04_random_forest_per_class_metrics.png")


def plot_reconstructed_rf_confusions(summary, output_dir):
    capped_matrix = reconstruct_binary_confusion(summary["rf_capped_report"])
    full_matrix = reconstruct_binary_confusion(summary["rf_full_report"])

    fig, axes = plt.subplots(1, 2, figsize=(14, 6))
    draw_confusion_matrix(axes[0], capped_matrix, "Reconstructed RF Confusion Matrix: Capped Run")
    draw_confusion_matrix(axes[1], full_matrix, "Reconstructed RF Confusion Matrix: Full-data Run")
    return save_figure(fig, output_dir, "05_reconstructed_rf_confusion_matrices.png")


def build_epoch_frame(rows):
    frame = pd.DataFrame(rows)
    for column in frame.columns:
        if column == "Epoch":
            frame[column] = frame[column].astype(int)
        elif column == "Epoch time":
            frame[column] = frame[column].map(parse_duration_seconds)
        else:
            frame[column] = frame[column].map(to_float)
    return frame


def plot_mlp_learning_curves(rows, title_prefix, output_dir, filename, include_epoch_time=False):
    frame = build_epoch_frame(rows)
    subplot_count = 3 if include_epoch_time and "Epoch time" in frame.columns else 2
    fig, axes = plt.subplots(subplot_count, 1, figsize=(11, 4.8 * subplot_count), sharex=True)
    if subplot_count == 2:
        axes = np.array(axes)

    epochs = frame["Epoch"]
    axes[0].plot(
        epochs,
        frame.iloc[:, frame.columns.get_loc("Train acc")],
        marker="o",
        linewidth=2.2,
        color=PRIMARY_COLORS["rf"],
        label="Training accuracy",
    )
    axes[0].plot(
        epochs,
        frame.iloc[:, frame.columns.get_loc("Val acc")],
        marker="o",
        linewidth=2.2,
        color=PRIMARY_COLORS["mlp"],
        label="Validation accuracy",
    )
    axes[0].set_title(f"{title_prefix}: Accuracy by Epoch")
    axes[0].set_ylabel("Accuracy")
    axes[0].yaxis.set_major_formatter(PercentFormatter(1.0))
    axes[0].legend()

    axes[1].plot(
        epochs,
        frame.iloc[:, frame.columns.get_loc("Train loss")],
        marker="o",
        linewidth=2.2,
        color=PRIMARY_COLORS["attack"],
        label="Training loss",
    )
    axes[1].plot(
        epochs,
        frame.iloc[:, frame.columns.get_loc("Val loss")],
        marker="o",
        linewidth=2.2,
        color=PRIMARY_COLORS["full"],
        label="Validation loss",
    )
    axes[1].set_title(f"{title_prefix}: Loss by Epoch")
    axes[1].set_ylabel("Binary cross-entropy loss")
    axes[1].legend()

    if subplot_count == 3:
        bars = axes[2].bar(
            epochs,
            frame["Epoch time"],
            color=PRIMARY_COLORS["capped"],
            width=0.6,
        )
        axes[2].set_title(f"{title_prefix}: Epoch Runtime")
        axes[2].set_ylabel("Seconds")
        annotate_bar_container(axes[2], bars, lambda value: f"{value:.0f}s")

    axes[-1].set_xlabel("Epoch")
    axes[-1].set_xticks(epochs)
    return save_figure(fig, output_dir, filename)


def plot_runtime_breakdown(summary, output_dir):
    rows = {row["Metric"]: row for row in summary["run_configuration"]}
    total_runtime = parse_duration_seconds(rows["Runtime"]["Full-data run"])
    mlp_runtime = parse_duration_seconds(rows["MLP-only runtime"]["Full-data run"])
    remaining_runtime = max(total_runtime - mlp_runtime, 0.0)

    fig, ax = plt.subplots(figsize=(10, 4.5))
    ax.barh(
        ["Full-data training runtime"],
        [mlp_runtime],
        color=PRIMARY_COLORS["mlp"],
        label="MLP training time",
    )
    ax.barh(
        ["Full-data training runtime"],
        [remaining_runtime],
        left=[mlp_runtime],
        color=PRIMARY_COLORS["muted"],
        label="All other pipeline steps",
    )
    ax.set_title("Full-data Training Runtime Breakdown")
    ax.set_xlabel("Seconds")
    ax.legend(loc="lower right")
    ax.annotate(
        f"Total: {total_runtime / 60:.1f} min",
        (total_runtime, 0),
        xytext=(8, 0),
        textcoords="offset points",
        va="center",
        fontsize=10,
    )
    return save_figure(fig, output_dir, "08_training_runtime_breakdown.png")


def plot_artifact_sizes(summary, output_dir):
    capped_rows = {row["File"]: to_int(row["Size (bytes)"]) for row in summary["artifacts_capped"]}
    full_rows = {row["File"]: to_int(row["Size (bytes)"]) for row in summary["artifacts_full"]}
    filenames = list(capped_rows.keys())
    x_positions = np.arange(len(filenames))
    width = 0.36

    fig, ax = plt.subplots(figsize=(12, 6))
    capped_bars = ax.bar(
        x_positions - width / 2,
        [capped_rows[name] for name in filenames],
        width=width,
        label="Capped run",
        color=PRIMARY_COLORS["capped"],
    )
    full_bars = ax.bar(
        x_positions + width / 2,
        [full_rows[name] for name in filenames],
        width=width,
        label="Full-data run",
        color=PRIMARY_COLORS["full"],
    )
    ax.set_title("Exported Artifact Size Comparison")
    ax.set_ylabel("File size (bytes, log scale)")
    ax.set_yscale("log")
    ax.set_xticks(x_positions, wrap_labels(filenames, width=16))
    ax.legend()
    annotate_bar_container(ax, capped_bars, human_bytes)
    annotate_bar_container(ax, full_bars, human_bytes)
    return save_figure(fig, output_dir, "09_artifact_size_comparison.png")


def load_feature_importances(root):
    model_path = root / "random_forest_model.pkl"
    model = joblib.load(model_path)
    importances = getattr(model, "feature_importances_", None)
    if importances is None or len(importances) != len(SELECTED_FEATURES):
        raise ValueError("Random Forest model does not expose the expected feature importances.")
    frame = pd.DataFrame({"feature": SELECTED_FEATURES, "importance": importances})
    return frame.sort_values("importance", ascending=True)


def plot_rf_feature_importance(root, output_dir):
    frame = load_feature_importances(root)
    fig, ax = plt.subplots(figsize=(10, 6))
    bars = ax.barh(
        frame["feature"],
        frame["importance"],
        color=PRIMARY_COLORS["rf"],
    )
    ax.set_title("Random Forest Feature Importance")
    ax.set_xlabel("Importance")
    ax.set_axisbelow(True)
    ax.grid(True, axis="both", color="#cbd5e1", linewidth=0.8, alpha=0.8)
    annotate_bar_container(
        ax,
        bars,
        lambda value: f"{value:.3f}",
        orientation="horizontal",
    )
    return save_figure(fig, output_dir, "10_random_forest_feature_importance.png")


def load_sampled_training_dataset(root, rows_per_profile_sample):
    profile_frames = []
    for profile_name, config in iter_selected_dataset_groups(False):
        files = discover_files(root, config["patterns"])
        if not files:
            continue
        per_file_limit = max(250, math.ceil(rows_per_profile_sample / len(files)))
        partial_frames = []
        for path in files:
            frame = pd.read_csv(path, usecols=SELECTED_FEATURES, nrows=per_file_limit)
            frame["label"] = config["label"]
            frame["attack_profile"] = profile_name
            partial_frames.append(frame)
        profile_frame = pd.concat(partial_frames, ignore_index=True)
        if len(profile_frame) > rows_per_profile_sample:
            profile_frame = profile_frame.sample(
                n=rows_per_profile_sample,
                random_state=RANDOM_STATE,
            )
        profile_frames.append(profile_frame.reset_index(drop=True))

    sampled = pd.concat(profile_frames, ignore_index=True)
    for column in SELECTED_FEATURES:
        sampled[column] = pd.to_numeric(sampled[column], errors="coerce")
    sampled["label"] = pd.to_numeric(sampled["label"], errors="coerce").fillna(0).astype(int)
    sampled = sampled.dropna(subset=SELECTED_FEATURES)
    return sampled


def plot_feature_correlation_heatmap(sampled_frame, output_dir):
    correlation = sampled_frame[SELECTED_FEATURES].corr()
    fig, ax = plt.subplots(figsize=(11.5, 9))
    image = ax.imshow(correlation, cmap="coolwarm", vmin=-1, vmax=1)
    plt.colorbar(image, ax=ax, fraction=0.046, pad=0.04, label="Correlation")
    ax.set_title("Correlation Heatmap of Selected IDS Features")
    ax.set_xticks(np.arange(len(SELECTED_FEATURES)), wrap_labels(SELECTED_FEATURES, width=12), rotation=45, ha="right")
    ax.set_yticks(np.arange(len(SELECTED_FEATURES)), wrap_labels(SELECTED_FEATURES, width=12))

    for row_index in range(len(SELECTED_FEATURES)):
        for column_index in range(len(SELECTED_FEATURES)):
            ax.text(
                column_index,
                row_index,
                f"{correlation.iloc[row_index, column_index]:.2f}",
                ha="center",
                va="center",
                fontsize=8,
                color="black",
            )
    return save_figure(fig, output_dir, "11_sampled_feature_correlation_heatmap.png")


def plot_top_feature_distributions(sampled_frame, feature_importances, output_dir):
    top_features = (
        feature_importances.sort_values("importance", ascending=False)["feature"].head(4).tolist()
    )
    benign_frame = sampled_frame[sampled_frame["label"] == 0]
    attack_frame = sampled_frame[sampled_frame["label"] == 1]

    fig, axes = plt.subplots(2, 2, figsize=(14, 10))
    axes = axes.flatten()
    for axis, feature in zip(axes, top_features):
        combined = sampled_frame[feature].dropna()
        lower_quantile, upper_quantile = combined.quantile([0.01, 0.99]).tolist()
        benign_values = benign_frame[feature].clip(lower=lower_quantile, upper=upper_quantile)
        attack_values = attack_frame[feature].clip(lower=lower_quantile, upper=upper_quantile)
        axis.hist(
            benign_values,
            bins=35,
            alpha=0.6,
            density=True,
            color=PRIMARY_COLORS["benign"],
            label="Benign",
        )
        axis.hist(
            attack_values,
            bins=35,
            alpha=0.6,
            density=True,
            color=PRIMARY_COLORS["attack"],
            label="Attack",
        )
        axis.set_title(feature.replace("_", " ").title())
        axis.set_ylabel("Density")
        axis.legend()
    fig.suptitle("Distribution of the Four Most Important IDS Features", fontsize=16, fontweight="bold")
    return save_figure(fig, output_dir, "12_top_feature_distributions.png")


def load_live_events(root):
    log_paths = sorted((root / "logs").glob("*.csv"))
    frames = []
    required_columns = [
        "timestamp",
        "scenario",
        "scenario_display_name",
        "actual_label",
        "rf_probability",
        "rf_prediction",
        "mlp_probability",
        "mlp_prediction",
        "risk_score",
        "latency_ms",
        "node_name",
        "stream_1_count",
        "stream_5_count",
        "channel_1_count",
        "avg_inter_arrival",
        "avg_payload",
        "jitter",
        "tcp_1_count",
    ]
    for path in log_paths:
        frame = pd.read_csv(path, usecols=required_columns)
        frame["source_file"] = path.name
        frames.append(frame)

    events = pd.concat(frames, ignore_index=True)
    events["timestamp"] = pd.to_datetime(events["timestamp"], errors="coerce")
    for column in (
        "actual_label",
        "rf_prediction",
        "mlp_prediction",
    ):
        events[column] = pd.to_numeric(events[column], errors="coerce").fillna(0).astype(int)
    for column in (
        "rf_probability",
        "mlp_probability",
        "risk_score",
        "latency_ms",
        "stream_1_count",
        "stream_5_count",
        "channel_1_count",
        "avg_inter_arrival",
        "avg_payload",
        "jitter",
        "tcp_1_count",
    ):
        events[column] = pd.to_numeric(events[column], errors="coerce").fillna(0.0)
    events["scenario_display_name"] = events["scenario_display_name"].fillna(events["scenario"])
    events["node_name"] = events["node_name"].fillna("unknown-node")
    return events.dropna(subset=["timestamp"]).sort_values("timestamp").reset_index(drop=True)


def plot_live_confusions(events, output_dir):
    fig, axes = plt.subplots(1, 2, figsize=(14, 6))
    rf_matrix = confusion_matrix(events["actual_label"], events["rf_prediction"])
    mlp_matrix = confusion_matrix(events["actual_label"], events["mlp_prediction"])
    draw_confusion_matrix(axes[0], rf_matrix, "Archived Live Evaluation: Random Forest")
    draw_confusion_matrix(axes[1], mlp_matrix, "Archived Live Evaluation: MLP")
    return save_figure(fig, output_dir, "13_live_confusion_matrices.png")


def render_unavailable_figure(output_dir, filename, title, message):
    fig, ax = plt.subplots(figsize=(10, 5.5))
    ax.axis("off")
    ax.text(
        0.5,
        0.62,
        title,
        ha="center",
        va="center",
        fontsize=18,
        fontweight="bold",
        color=PRIMARY_COLORS["accent"],
    )
    ax.text(
        0.5,
        0.42,
        textwrap.fill(message, width=58),
        ha="center",
        va="center",
        fontsize=11,
        color=PRIMARY_COLORS["muted"],
    )
    return save_figure(fig, output_dir, filename)


def resample_live_events(events, aggregation, frequency="1min"):
    if events.empty:
        return pd.DataFrame(columns=["timestamp", *aggregation.keys()])
    return (
        events.set_index("timestamp")
        .sort_index()
        .resample(frequency)
        .agg(aggregation)
        .dropna(how="all")
        .reset_index()
    )


def format_live_node_labels(frame):
    return [
        f"{textwrap.fill(str(node_name), width=16)}\n(n={int(window_count):,})"
        for node_name, window_count in zip(frame["node_name"], frame["window_count"])
    ]


def plot_benign_false_positive_rate_by_vm(events, output_dir):
    benign_events = events[events["actual_label"] == 0].copy()
    if benign_events.empty:
        return render_unavailable_figure(
            output_dir,
            "01_benign_false_positive_rate_by_vm.png",
            "Benign False Positive Rate Not Available",
            "No benign live windows were found in the archived IDS logs.",
        )

    node_frame = (
        benign_events.groupby("node_name")
        .agg(
            window_count=("node_name", "size"),
            rf_false_positive_rate=("rf_prediction", "mean"),
            mlp_false_positive_rate=("mlp_prediction", "mean"),
        )
        .reset_index()
    )
    node_frame["avg_false_positive_rate"] = (
        node_frame["rf_false_positive_rate"] + node_frame["mlp_false_positive_rate"]
    ) / 2.0
    node_frame = node_frame.sort_values("avg_false_positive_rate", ascending=False).reset_index(
        drop=True
    )

    x_positions = np.arange(len(node_frame))
    width = 0.36
    fig, ax = plt.subplots(figsize=(13.5, 6.5))
    rf_bars = ax.bar(
        x_positions - width / 2,
        node_frame["rf_false_positive_rate"],
        width=width,
        color=PRIMARY_COLORS["rf"],
        label="Random Forest",
    )
    mlp_bars = ax.bar(
        x_positions + width / 2,
        node_frame["mlp_false_positive_rate"],
        width=width,
        color=PRIMARY_COLORS["mlp"],
        label="MLP",
    )
    upper_bound = max(
        0.05,
        float(
            node_frame[["rf_false_positive_rate", "mlp_false_positive_rate"]].to_numpy().max()
        ),
    )
    ax.set_title("Benign Live False Positive Rate by VM")
    ax.set_ylabel("False positive rate")
    ax.set_ylim(0, min(1.0, upper_bound * 1.25 + 0.01))
    ax.yaxis.set_major_formatter(PercentFormatter(1.0))
    ax.set_xticks(x_positions, format_live_node_labels(node_frame), rotation=20, ha="right")
    ax.legend()
    annotate_bar_container(ax, rf_bars, lambda value: f"{value:.1%}")
    annotate_bar_container(ax, mlp_bars, lambda value: f"{value:.1%}")
    return save_figure(fig, output_dir, "01_benign_false_positive_rate_by_vm.png")


def plot_benign_latency_by_vm(events, output_dir):
    benign_events = events[events["actual_label"] == 0].copy()
    if benign_events.empty:
        return render_unavailable_figure(
            output_dir,
            "02_benign_latency_by_vm.png",
            "Benign Latency Plot Not Available",
            "No benign live windows were found in the archived IDS logs.",
        )

    node_frame = (
        benign_events.groupby("node_name")
        .agg(
            window_count=("node_name", "size"),
            avg_latency_ms=("latency_ms", "mean"),
            std_latency_ms=("latency_ms", "std"),
        )
        .fillna(0.0)
        .sort_values("avg_latency_ms", ascending=False)
        .reset_index()
    )

    x_positions = np.arange(len(node_frame))
    fig, ax = plt.subplots(figsize=(13.5, 6.5))
    bars = ax.bar(
        x_positions,
        node_frame["avg_latency_ms"],
        color=PRIMARY_COLORS["full"],
        alpha=0.9,
    )
    ax.errorbar(
        x_positions,
        node_frame["avg_latency_ms"],
        yerr=node_frame["std_latency_ms"],
        fmt="none",
        ecolor=PRIMARY_COLORS["accent"],
        elinewidth=1.2,
        capsize=4,
    )
    upper_bound = max(
        1.0,
        float((node_frame["avg_latency_ms"] + node_frame["std_latency_ms"]).max()),
    )
    ax.set_title("Benign Live Inference Latency by VM")
    ax.set_ylabel("Latency (ms)")
    ax.set_ylim(0, upper_bound * 1.15)
    ax.set_xticks(x_positions, format_live_node_labels(node_frame), rotation=20, ha="right")
    annotate_bar_container(ax, bars, lambda value: f"{value:.0f} ms")
    return save_figure(fig, output_dir, "02_benign_latency_by_vm.png")


def plot_benign_probability_timeline(events, output_dir):
    benign_events = events[events["actual_label"] == 0].copy()
    timeline = resample_live_events(
        benign_events,
        {
            "rf_probability": "mean",
            "mlp_probability": "mean",
        },
    )
    if timeline.empty:
        return render_unavailable_figure(
            output_dir,
            "03_benign_probability_timeline.png",
            "Benign Probability Timeline Not Available",
            "No benign live windows were found in the archived IDS logs.",
        )

    fig, ax = plt.subplots(figsize=(14, 6))
    ax.plot(
        timeline["timestamp"],
        timeline["rf_probability"],
        color=PRIMARY_COLORS["rf"],
        linewidth=2.2,
        marker="o",
        markersize=3.5,
        label="Random Forest",
    )
    ax.plot(
        timeline["timestamp"],
        timeline["mlp_probability"],
        color=PRIMARY_COLORS["mlp"],
        linewidth=2.2,
        marker="o",
        markersize=3.5,
        label="MLP",
    )
    ax.axhline(
        0.5,
        color=PRIMARY_COLORS["muted"],
        linestyle="--",
        linewidth=1.3,
        label="Alert threshold",
    )
    ax.set_title("Benign Live Model Probability Timeline (1-minute mean)")
    ax.set_ylabel("Probability")
    ax.set_xlabel("Timestamp")
    ax.set_ylim(0, 1.0)
    ax.legend(loc="upper left")
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%m-%d\n%H:%M"))
    return save_figure(fig, output_dir, "03_benign_probability_timeline.png")


def plot_benign_feature_drift_timeline(events, output_dir):
    benign_events = events[events["actual_label"] == 0].copy()
    feature_specs = (
        ("stream_1_count", "1-second Stream Count", PRIMARY_COLORS["rf"]),
        ("avg_payload", "Average Payload", PRIMARY_COLORS["full"]),
        ("avg_inter_arrival", "Average Inter-arrival", PRIMARY_COLORS["mlp"]),
        ("jitter", "Jitter", PRIMARY_COLORS["attack"]),
    )
    timeline = resample_live_events(
        benign_events,
        {feature_name: "mean" for feature_name, _, _ in feature_specs},
    )
    if timeline.empty:
        return render_unavailable_figure(
            output_dir,
            "04_benign_feature_drift_timeline.png",
            "Benign Feature Drift Timeline Not Available",
            "No benign live windows were found in the archived IDS logs.",
        )

    fig, axes = plt.subplots(2, 2, figsize=(14, 9), sharex=True)
    for axis, (feature_name, title, color) in zip(axes.flatten(), feature_specs):
        axis.plot(
            timeline["timestamp"],
            timeline[feature_name],
            color=color,
            linewidth=2.0,
        )
        axis.set_title(title)
        axis.set_ylabel("Value")
        axis.xaxis.set_major_formatter(mdates.DateFormatter("%m-%d\n%H:%M"))
    for axis in axes[-1]:
        axis.set_xlabel("Timestamp")
    fig.suptitle(
        "Benign Traffic Feature Drift Timeline (1-minute mean)",
        fontsize=16,
        fontweight="bold",
    )
    fig.tight_layout(rect=(0, 0, 1, 0.96))
    return save_figure(fig, output_dir, "04_benign_feature_drift_timeline.png")


def plot_live_roc(events, output_dir):
    if events["actual_label"].nunique() < 2:
        return render_unavailable_figure(
            output_dir,
            "14_live_roc_curves.png",
            "ROC Curve Not Available Yet",
            (
                "The archived live IDS logs currently contain only benign windows. "
                "Capture and archive at least one labeled attack run to generate a "
                "true live ROC curve."
            ),
        )

    fig, ax = plt.subplots(figsize=(8, 7))
    for probability_column, label, color in (
        ("rf_probability", "Random Forest", PRIMARY_COLORS["rf"]),
        ("mlp_probability", "MLP", PRIMARY_COLORS["mlp"]),
    ):
        false_positive_rate, true_positive_rate, _ = roc_curve(
            events["actual_label"],
            events[probability_column],
        )
        auc_score = auc(false_positive_rate, true_positive_rate)
        ax.plot(
            false_positive_rate,
            true_positive_rate,
            linewidth=2.2,
            color=color,
            label=f"{label} (AUC = {auc_score:.3f})",
        )
    ax.plot([0, 1], [0, 1], linestyle="--", color=PRIMARY_COLORS["muted"], linewidth=1.5)
    ax.set_title("ROC Curves from Archived Live IDS Events")
    ax.set_xlabel("False positive rate")
    ax.set_ylabel("True positive rate")
    ax.legend()
    return save_figure(fig, output_dir, "14_live_roc_curves.png")


def plot_live_pr(events, output_dir):
    if events["actual_label"].nunique() < 2:
        return render_unavailable_figure(
            output_dir,
            "15_live_precision_recall_curves.png",
            "Precision-Recall Curve Not Available Yet",
            (
                "The archived live IDS logs currently contain only benign windows. "
                "Archive at least one labeled attack scenario to generate a valid "
                "live precision-recall curve."
            ),
        )

    fig, ax = plt.subplots(figsize=(8, 7))
    for probability_column, label, color in (
        ("rf_probability", "Random Forest", PRIMARY_COLORS["rf"]),
        ("mlp_probability", "MLP", PRIMARY_COLORS["mlp"]),
    ):
        precision, recall, _ = precision_recall_curve(
            events["actual_label"],
            events[probability_column],
        )
        average_precision = average_precision_score(
            events["actual_label"],
            events[probability_column],
        )
        ax.plot(
            recall,
            precision,
            linewidth=2.2,
            color=color,
            label=f"{label} (AP = {average_precision:.3f})",
        )
    ax.set_title("Precision-Recall Curves from Archived Live IDS Events")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.legend()
    return save_figure(fig, output_dir, "15_live_precision_recall_curves.png")


def plot_live_scenario_accuracy(events, output_dir):
    scenario_frame = (
        events.groupby("scenario_display_name")
        .apply(
            lambda frame: pd.Series(
                {
                    "rf_accuracy": (frame["rf_prediction"] == frame["actual_label"]).mean(),
                    "mlp_accuracy": (frame["mlp_prediction"] == frame["actual_label"]).mean(),
                    "count": len(frame),
                }
            ),
            include_groups=False,
        )
        .sort_values("rf_accuracy", ascending=False)
        .reset_index()
    )
    x_positions = np.arange(len(scenario_frame))
    width = 0.36
    fig, ax = plt.subplots(figsize=(12, 6))
    rf_bars = ax.bar(
        x_positions - width / 2,
        scenario_frame["rf_accuracy"],
        width=width,
        color=PRIMARY_COLORS["rf"],
        label="Random Forest",
    )
    mlp_bars = ax.bar(
        x_positions + width / 2,
        scenario_frame["mlp_accuracy"],
        width=width,
        color=PRIMARY_COLORS["mlp"],
        label="MLP",
    )
    ax.set_title("Archived Live Accuracy by Scenario")
    ax.set_ylabel("Accuracy")
    ax.set_ylim(0, 1.05)
    ax.yaxis.set_major_formatter(PercentFormatter(1.0))
    ax.set_xticks(x_positions, wrap_labels(scenario_frame["scenario_display_name"], width=14), rotation=0)
    ax.legend()
    annotate_bar_container(ax, rf_bars, lambda value: f"{value:.1%}")
    annotate_bar_container(ax, mlp_bars, lambda value: f"{value:.1%}")
    return save_figure(fig, output_dir, "16_live_scenario_accuracy.png")


def plot_live_latency_by_scenario(events, output_dir):
    scenario_frame = (
        events.groupby("scenario_display_name")
        .agg(
            avg_latency_ms=("latency_ms", "mean"),
            std_latency_ms=("latency_ms", "std"),
        )
        .fillna(0.0)
        .sort_values("avg_latency_ms", ascending=False)
        .reset_index()
    )
    fig, ax = plt.subplots(figsize=(12, 6))
    bars = ax.bar(
        wrap_labels(scenario_frame["scenario_display_name"], width=14),
        scenario_frame["avg_latency_ms"],
        yerr=scenario_frame["std_latency_ms"],
        color=PRIMARY_COLORS["full"],
        alpha=0.85,
        capsize=4,
    )
    ax.set_title("Average Detection Latency by Archived Scenario")
    ax.set_ylabel("Latency (ms)")
    annotate_bar_container(ax, bars, lambda value: f"{value:.0f} ms")
    return save_figure(fig, output_dir, "17_live_latency_by_scenario.png")


def shade_attack_windows(ax, timeline_frame):
    attack_mask = timeline_frame["actual_label"].to_numpy() == 1
    timestamps = timeline_frame["timestamp"].to_list()
    start_time = None
    for timestamp, is_attack in zip(timestamps, attack_mask):
        if is_attack and start_time is None:
            start_time = timestamp
        elif not is_attack and start_time is not None:
            ax.axvspan(start_time, timestamp, color="#fecaca", alpha=0.35, linewidth=0)
            start_time = None
    if start_time is not None:
        ax.axvspan(start_time, timestamps[-1], color="#fecaca", alpha=0.35, linewidth=0)


def plot_live_risk_timeline(events, output_dir, timeline_points):
    timeline_frame = events.tail(timeline_points).copy()
    fig, axes = plt.subplots(2, 1, figsize=(14, 8), sharex=True)

    shade_attack_windows(axes[0], timeline_frame)
    shade_attack_windows(axes[1], timeline_frame)

    axes[0].plot(
        timeline_frame["timestamp"],
        timeline_frame["risk_score"],
        color=PRIMARY_COLORS["attack"],
        linewidth=1.8,
        label="Risk score",
    )
    axes[0].axhline(0.5, color=PRIMARY_COLORS["muted"], linestyle="--", linewidth=1.3, label="Alert threshold")
    axes[0].set_title("Archived Live Risk Score Timeline")
    axes[0].set_ylabel("Risk score")
    axes[0].legend(loc="upper left")

    axes[1].plot(
        timeline_frame["timestamp"],
        timeline_frame["rf_probability"],
        color=PRIMARY_COLORS["rf"],
        linewidth=1.8,
        label="RF probability",
    )
    axes[1].plot(
        timeline_frame["timestamp"],
        timeline_frame["mlp_probability"],
        color=PRIMARY_COLORS["mlp"],
        linewidth=1.8,
        label="MLP probability",
    )
    axes[1].set_title("Archived Live Model Probabilities Timeline")
    axes[1].set_ylabel("Probability")
    axes[1].set_xlabel("Timestamp")
    axes[1].legend(loc="upper left")
    axes[1].xaxis.set_major_formatter(mdates.DateFormatter("%m-%d\n%H:%M"))
    return save_figure(fig, output_dir, "18_live_risk_timeline.png")


def generate_figures(root, output_dir, rows_per_profile_sample, timeline_points):
    summary = load_training_summary(root)
    feature_importances = load_feature_importances(root)
    sampled_frame = load_sampled_training_dataset(root, rows_per_profile_sample)
    live_events = load_live_events(root)
    live_output_dir = output_dir / "live"

    generated_paths = [
        plot_rows_per_profile(summary, output_dir),
        plot_class_balance_pipeline(summary, output_dir),
        plot_model_accuracy_comparison(summary, output_dir),
        plot_rf_per_class_metrics(summary, output_dir),
        plot_reconstructed_rf_confusions(summary, output_dir),
        plot_mlp_learning_curves(
            summary["mlp_capped_epochs"],
            "MLP Capped Run",
            output_dir,
            "06_mlp_capped_learning_curves.png",
            include_epoch_time=False,
        ),
        plot_mlp_learning_curves(
            summary["mlp_full_epochs"],
            "MLP Full-data Run",
            output_dir,
            "07_mlp_full_learning_curves.png",
            include_epoch_time=True,
        ),
        plot_runtime_breakdown(summary, output_dir),
        plot_artifact_sizes(summary, output_dir),
        plot_rf_feature_importance(root, output_dir),
        plot_feature_correlation_heatmap(sampled_frame, output_dir),
        plot_top_feature_distributions(sampled_frame, feature_importances, output_dir),
        plot_live_confusions(live_events, output_dir),
        plot_live_roc(live_events, output_dir),
        plot_live_pr(live_events, output_dir),
        plot_live_scenario_accuracy(live_events, output_dir),
        plot_live_latency_by_scenario(live_events, output_dir),
        plot_live_risk_timeline(live_events, output_dir, timeline_points),
        plot_benign_false_positive_rate_by_vm(live_events, live_output_dir),
        plot_benign_latency_by_vm(live_events, live_output_dir),
        plot_benign_probability_timeline(live_events, live_output_dir),
        plot_benign_feature_drift_timeline(live_events, live_output_dir),
    ]
    return generated_paths


def main():
    args = parse_args()
    root = args.root.resolve()
    output_dir = (args.output_dir or (root / "report_figures")).resolve()
    configure_style()

    generated_paths = generate_figures(
        root=root,
        output_dir=output_dir,
        rows_per_profile_sample=args.rows_per_profile_sample,
        timeline_points=args.timeline_points,
    )

    print(f"Generated {len(generated_paths)} report figure(s) in {relative_to_root(output_dir, root)}:")
    for path in generated_paths:
        print(f"- {relative_to_root(path, root)}")


if __name__ == "__main__":
    main()
