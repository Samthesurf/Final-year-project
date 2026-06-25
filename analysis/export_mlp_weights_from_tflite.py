#!/usr/bin/env python3
import argparse
from pathlib import Path

import numpy as np
import tensorflow as tf


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Extract Dense layer weights from the deployed TFLite IDS MLP "
            "and save them as a NumPy artifact for runtime environments "
            "that do not support LiteRT directly."
        )
    )
    parser.add_argument(
        "--input-model",
        type=Path,
        required=True,
        help="Path to the input mlp_model.tflite file.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Path to the output mlp_model_weights.npz file.",
    )
    return parser.parse_args()


def match_tensor(details, required_fragments, required_rank, suffix_only=False):
    matches = []
    for detail in details:
        tensor_name = detail["name"]
        tensor_shape = detail.get("shape", [])
        if required_rank is not None and len(tensor_shape) != required_rank:
            continue
        if suffix_only:
            if not tensor_name.endswith(required_fragments[-1]):
                continue
        elif not all(fragment in tensor_name for fragment in required_fragments):
            continue
        if not suffix_only or tensor_name.endswith(required_fragments[-1]):
            matches.append(detail)
    if len(matches) != 1:
        joined = required_fragments[-1] if suffix_only else ", ".join(required_fragments)
        raise ValueError(
            f"Expected exactly one tensor match for {joined}, found {len(matches)}."
        )
    return matches[0]


def extract_weights(input_model):
    interpreter = tf.lite.Interpreter(model_path=str(input_model))
    interpreter.allocate_tensors()
    tensor_details = interpreter.get_tensor_details()

    dense0_kernel = interpreter.get_tensor(
        match_tensor(tensor_details, ("dense_1/MatMul",), 2, suffix_only=True)["index"]
    ).T
    dense0_bias = interpreter.get_tensor(
        match_tensor(tensor_details, ("dense_1/Relu", "BiasAdd"), 1)["index"]
    )
    dense1_kernel = interpreter.get_tensor(
        match_tensor(tensor_details, ("dense_1_2/MatMul",), 2, suffix_only=True)["index"]
    ).T
    dense1_bias = interpreter.get_tensor(
        match_tensor(tensor_details, ("dense_1_2/Relu", "BiasAdd"), 1)["index"]
    )
    output_kernel = interpreter.get_tensor(
        match_tensor(tensor_details, ("dense_2_1/MatMul",), 2, suffix_only=True)["index"]
    ).T
    output_bias = interpreter.get_tensor(
        match_tensor(tensor_details, ("dense_2_1/Add",), 1, suffix_only=True)["index"]
    )

    return {
        "dense0_kernel": np.array(dense0_kernel, dtype=np.float32),
        "dense0_bias": np.array(dense0_bias, dtype=np.float32),
        "dense1_kernel": np.array(dense1_kernel, dtype=np.float32),
        "dense1_bias": np.array(dense1_bias, dtype=np.float32),
        "output_kernel": np.array(output_kernel, dtype=np.float32),
        "output_bias": np.array(output_bias, dtype=np.float32),
    }


def main():
    args = parse_args()
    weights = extract_weights(args.input_model)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    np.savez(args.output, **weights)
    print(f"Saved NumPy MLP weights to {args.output}")


if __name__ == "__main__":
    main()
