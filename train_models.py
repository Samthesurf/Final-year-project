import argparse
import json
import math
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from tensorflow.keras.layers import Dense, Dropout, Input
from tensorflow.keras.models import Sequential

from ids_config import (
    ATTACK_PROFILES,
    BASE_DIR,
    DEVICE_PROFILES,
    SELECTED_FEATURES,
    iter_selected_dataset_groups,
)

RANDOM_STATE = 42


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Train lightweight binary IDS models for the Raspberry Pi "
            "using the selected first-round attack scope."
        )
    )
    parser.add_argument(
        "--dataset-root",
        type=Path,
        default=BASE_DIR,
        help="Root folder that contains the downloaded CSV datasets.",
    )
    parser.add_argument(
        "--rows-per-profile",
        type=int,
        default=0,
        help=(
            "Maximum rows to keep for each dataset profile after loading. "
            "Default is 0, which keeps all rows."
        ),
    )
    parser.add_argument(
        "--test-size",
        type=float,
        default=0.2,
        help="Test split ratio for evaluation.",
    )
    parser.add_argument(
        "--epochs",
        type=int,
        default=5,
        help="Training epochs for the MLP.",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=32,
        help="Batch size for the MLP.",
    )
    parser.add_argument(
        "--include-optional-attacks",
        action="store_true",
        help="Also include optional extension datasets such as Mirai and ACK fragmentation.",
    )
    return parser.parse_args()


def artifact_path(dataset_root, filename):
    return dataset_root / filename


def save_numpy_mlp_weights(mlp, output_path):
    weights = mlp.get_weights()
    if len(weights) != 6:
        raise ValueError(
            "Expected a 3-layer dense MLP with 6 weight tensors, "
            f"but found {len(weights)} tensors."
        )
    np.savez(
        output_path,
        dense0_kernel=np.array(weights[0], dtype=np.float32),
        dense0_bias=np.array(weights[1], dtype=np.float32),
        dense1_kernel=np.array(weights[2], dtype=np.float32),
        dense1_bias=np.array(weights[3], dtype=np.float32),
        output_kernel=np.array(weights[4], dtype=np.float32),
        output_bias=np.array(weights[5], dtype=np.float32),
    )


def discover_files(dataset_root, patterns):
    files = []
    seen = set()
    for pattern in patterns:
        for path in sorted(dataset_root.glob(pattern)):
            resolved_path = path.resolve()
            if resolved_path not in seen and path.is_file():
                files.append(path)
                seen.add(resolved_path)
    return files


def load_profile_frame(dataset_root, profile_name, config, rows_per_profile):
    files = discover_files(dataset_root, config["patterns"])
    if not files:
        raise FileNotFoundError(
            f"No CSV files found for profile '{profile_name}' using patterns: {config['patterns']}"
        )

    per_file_limit = None
    if rows_per_profile:
        per_file_limit = max(1, math.ceil(rows_per_profile / len(files)))

    frames = []
    for file_path in files:
        print(f"Reading {file_path.relative_to(dataset_root)}...")
        frame = pd.read_csv(
            file_path,
            usecols=SELECTED_FEATURES,
            nrows=per_file_limit,
        )
        frame["label"] = config["label"]
        frame["attack_profile"] = profile_name
        frames.append(frame)

    combined = pd.concat(frames, ignore_index=True)
    if rows_per_profile and len(combined) > rows_per_profile:
        combined = combined.sample(n=rows_per_profile, random_state=RANDOM_STATE)

    return combined.reset_index(drop=True), [str(path.relative_to(dataset_root)) for path in files]


def balance_binary_classes(data):
    class_counts = data["label"].value_counts().to_dict()
    target_size = min(class_counts.values())

    balanced_frames = []
    for label_value, group in data.groupby("label"):
        if len(group) > target_size:
            group = group.sample(n=target_size, random_state=RANDOM_STATE)
        balanced_frames.append(group)

    balanced = pd.concat(balanced_frames, ignore_index=True)
    balanced = balanced.sample(frac=1.0, random_state=RANDOM_STATE).reset_index(drop=True)
    return balanced, class_counts, balanced["label"].value_counts().to_dict()


def build_metadata(dataset_root, selected_profiles, profile_summaries, class_counts, balanced_counts):
    return {
        "dataset_root": str(dataset_root),
        "selected_profiles": selected_profiles,
        "selected_features": SELECTED_FEATURES,
        "profile_summaries": profile_summaries,
        "class_counts_before_balance": class_counts,
        "class_counts_after_balance": balanced_counts,
        "default_device_profile": "remote_camera",
        "device_profiles": DEVICE_PROFILES,
        "attack_profiles": {
            name: ATTACK_PROFILES[name]
            for name in selected_profiles
            if name in ATTACK_PROFILES
        },
    }


def main():
    args = parse_args()
    dataset_root = args.dataset_root.resolve()
    rows_per_profile = args.rows_per_profile if args.rows_per_profile > 0 else None

    np.random.seed(RANDOM_STATE)
    tf.random.set_seed(RANDOM_STATE)

    print("Loading datasets...")
    print(f"Dataset root: {dataset_root}")

    selected_profiles = []
    profile_frames = []
    profile_summaries = {}

    for profile_name, config in iter_selected_dataset_groups(args.include_optional_attacks):
        profile_frame, source_files = load_profile_frame(
            dataset_root,
            profile_name,
            config,
            rows_per_profile,
        )
        selected_profiles.append(profile_name)
        profile_frames.append(profile_frame)
        profile_summaries[profile_name] = {
            "label": config["label"],
            "rows_loaded": int(len(profile_frame)),
            "source_files": source_files,
        }
        print(
            f"Loaded {len(profile_frame):,} rows for '{profile_name}' "
            f"from {len(source_files)} file(s)."
        )

    data = pd.concat(profile_frames, ignore_index=True)
    data = data.fillna(0)
    data, class_counts, balanced_counts = balance_binary_classes(data)

    print(f"Selected attack scope: {', '.join(selected_profiles)}")
    print(f"Class counts before balancing: {class_counts}")
    print(f"Class counts after balancing: {balanced_counts}")
    print(f"Using features: {SELECTED_FEATURES}")

    X = data[SELECTED_FEATURES]
    y = data["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=args.test_size,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    print("\nTraining Random Forest Classifier...")
    rf_clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=12,
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    rf_clf.fit(X_train_scaled, y_train)
    y_pred_rf = rf_clf.predict(X_test_scaled)
    print("Random Forest Accuracy:", accuracy_score(y_test, y_pred_rf))
    print(classification_report(y_test, y_pred_rf, digits=4))

    print("\nTraining Multi-Layer Perceptron (MLP)...")
    mlp = Sequential(
        [
            Input(shape=(X_train_scaled.shape[1],)),
            Dense(32, activation="relu"),
            Dropout(0.2),
            Dense(16, activation="relu"),
            Dense(1, activation="sigmoid"),
        ]
    )

    mlp.compile(optimizer="adam", loss="binary_crossentropy", metrics=["accuracy"])
    mlp.fit(
        X_train_scaled,
        y_train,
        epochs=args.epochs,
        batch_size=args.batch_size,
        validation_data=(X_test_scaled, y_test),
        verbose=1,
    )

    _, mlp_acc = mlp.evaluate(X_test_scaled, y_test, verbose=0)
    print("MLP Accuracy:", mlp_acc)

    joblib.dump(rf_clf, artifact_path(dataset_root, "random_forest_model.pkl"))
    joblib.dump(scaler, artifact_path(dataset_root, "scaler.pkl"))
    print("Saved Random Forest model and scaler.")

    mlp.save(artifact_path(dataset_root, "mlp_model.keras"))
    save_numpy_mlp_weights(mlp, artifact_path(dataset_root, "mlp_model_weights.npz"))
    converter = tf.lite.TFLiteConverter.from_keras_model(mlp)
    tflite_model = converter.convert()

    with open(artifact_path(dataset_root, "mlp_model.tflite"), "wb") as file_handle:
        file_handle.write(tflite_model)

    metadata = build_metadata(
        dataset_root,
        selected_profiles,
        profile_summaries,
        class_counts,
        balanced_counts,
    )
    with open(artifact_path(dataset_root, "ids_model_metadata.json"), "w", encoding="utf-8") as file_handle:
        json.dump(metadata, file_handle, indent=2)

    print("Saved MLP model as Keras, NumPy weights, and TFLite.")
    print("Saved IDS training metadata.")
    print(
        "\nTraining complete. Transfer 'random_forest_model.pkl', "
        "'scaler.pkl', 'mlp_model.tflite', and 'mlp_model_weights.npz' "
        "to your Raspberry Pi or VM monitor."
    )


if __name__ == "__main__":
    main()
