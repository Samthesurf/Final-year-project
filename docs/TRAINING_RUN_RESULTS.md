# Training Run Results for `train_models.py` on 2026-03-21

## 1. Purpose of This Record

This document records the output of the IDS training run executed on `2026-03-21` with the default command:

```bash
python train_models.py
```

The goal is to preserve the exact dataset scope, class balance, model performance, and exported artifacts from this run so they can be referenced in the project report and Raspberry Pi deployment workflow.

## 2. Run Configuration

| Item | Value |
| --- | --- |
| Execution date | `2026-03-21` |
| Dataset root | `/home/samuelsurf/Downloads/Dataset` |
| Command | `python train_models.py` |
| GPU status | TensorFlow ran in CPU-only mode because CUDA drivers were not available |
| Rows per profile | `50000` |
| Test size | `0.2` |
| MLP epochs | `5` |
| MLP batch size | `32` |
| Random state | `42` |
| Random Forest settings | `n_estimators=100`, `max_depth=12`, `n_jobs=-1` |

The CUDA-related warnings in the terminal output did not stop training. The run completed successfully and all expected artifacts were written.

## 3. Dataset Scope Used in This Run

### Selected profiles

| Profile | Binary label | Rows loaded | Source files |
| --- | --- | ---: | --- |
| `benign` | `0` | `50000` | `benign dataset/BenignTraffic.csv`<br>`benign dataset/BenignTraffic1.csv`<br>`benign dataset/BenignTraffic2.csv`<br>`benign dataset/BenignTraffic3.csv` |
| `tcp_flood` | `1` | `50000` | `DOS/DoS-TCP_Flood.csv`<br>`DDoS-TCP_Flood1.csv`<br>`DDoS-TCP_Flood2.csv`<br>`DDoS-TCP_Flood3.csv`<br>`DDoS-TCP_Flood4.csv`<br>`DDoS-TCP_Flood5.csv`<br>`DDoS-TCP_Flood6.csv` |
| `http_flood` | `1` | `50000` | `DDoS-HTTP_Flood-(1).csv` |
| `arp_spoofing` | `1` | `50000` | `ARP Spoofing/MITM-ArpSpoofing.csv`<br>`ARP Spoofing/MITM-ArpSpoofing1.csv` |
| `dictionary_bruteforce` | `1` | `50000` | `Brute force/DictionaryBruteForce.csv` |

### Class balance

| Stage | Benign (`0`) | Attack (`1`) | Total rows |
| --- | ---: | ---: | ---: |
| Before balancing | `50000` | `200000` | `250000` |
| After balancing | `50000` | `50000` | `100000` |
| Training split (`80%`) | `40000` | `40000` | `80000` |
| Test split (`20%`) | `10000` | `10000` | `20000` |

This means the script downsampled the combined attack class to match the benign class before model training. That balancing step is important because it prevents the majority attack class from making the final accuracy look artificially strong.

## 4. Features Used

This run used the same lightweight `10`-feature set intended for Raspberry Pi deployment:

- `inter_arrival_time`
- `payload_length`
- `tcp_window_size`
- `stream_1_count`
- `stream_5_count`
- `stream_10_count`
- `jitter`
- `stream_jitter_1_var`
- `channel_1_count`
- `var_p`

## 5. Random Forest Results

The Random Forest classifier produced the stronger result in this run.

### Overall accuracy

- Accuracy: `0.97765`

### Classification report

| Class | Precision | Recall | F1-score | Support |
| --- | ---: | ---: | ---: | ---: |
| `0` (benign) | `0.9584` | `0.9987` | `0.9781` | `10000` |
| `1` (attack) | `0.9986` | `0.9566` | `0.9772` | `10000` |
| Macro average | `0.9785` | `0.9777` | `0.9776` | `20000` |
| Weighted average | `0.9785` | `0.9777` | `0.9776` | `20000` |

### Interpretation

- The model achieved very strong overall offline performance on the balanced test set.
- Benign recall was extremely high at `0.9987`, which means the model rarely mislabeled benign traffic as attack.
- Attack precision was also extremely high at `0.9986`, which means most attack predictions were correct.
- The main weakness in this run is attack recall at `0.9566`, which means some attack samples were still missed.

## 6. MLP Results

The MLP also performed well, although it did not match the Random Forest in this run.

### Overall accuracy

- Accuracy: `0.9480000138282776`

### Epoch-by-epoch training summary

| Epoch | Training accuracy | Training loss | Validation accuracy | Validation loss |
| --- | ---: | ---: | ---: | ---: |
| `1` | `0.9177` | `0.2253` | `0.9374` | `0.1700` |
| `2` | `0.9392` | `0.1719` | `0.9420` | `0.1594` |
| `3` | `0.9421` | `0.1634` | `0.9445` | `0.1534` |
| `4` | `0.9439` | `0.1580` | `0.9448` | `0.1499` |
| `5` | `0.9462` | `0.1546` | `0.9480` | `0.1456` |

### Interpretation

- The MLP improved steadily across all `5` epochs.
- Validation accuracy increased from `0.9374` to `0.9480`.
- Validation loss decreased each epoch, so there was no obvious sign of divergence during this short run.
- Even so, the final MLP accuracy remained about `2.97` percentage points below the Random Forest result.

## 7. Exported Artifacts

The run produced the following deployment and documentation artifacts:

| File | Purpose | Size | Modified time |
| --- | --- | ---: | --- |
| `random_forest_model.pkl` | Serialized Random Forest model for offline or Pi-side inference | `4,844,009 bytes` | `2026-03-21 16:12:38 +0100` |
| `scaler.pkl` | Shared feature scaler used before inference | `1,239 bytes` | `2026-03-21 16:12:38 +0100` |
| `mlp_model.keras` | Saved Keras-format MLP model | `38,454 bytes` | `2026-03-21 16:12:38 +0100` |
| `mlp_model.tflite` | TensorFlow Lite export for Raspberry Pi deployment | `5,740 bytes` | `2026-03-21 16:12:41 +0100` |
| `ids_model_metadata.json` | Run metadata including profiles, features, and balance information | `2,591 bytes` | `2026-03-21 16:12:41 +0100` |

For the Raspberry Pi deployment step, the script explicitly recommends transferring:

- `random_forest_model.pkl`
- `scaler.pkl`
- `mlp_model.tflite`

## 8. Main Takeaways from This Run

1. The full training pipeline completed successfully in CPU-only mode.
2. The selected first-round dataset scope loaded correctly from the folder-based dataset structure.
3. Class balancing reduced the original `250000` rows to a balanced `100000`-row binary dataset.
4. The Random Forest was the best-performing model in this run with `97.765%` accuracy.
5. The MLP reached `94.8%` accuracy and was successfully exported to TensorFlow Lite for edge deployment.
6. This run supports using the Random Forest as the strongest offline baseline while keeping the TFLite MLP as the lightweight neural comparison model for Raspberry Pi testing.

## 9. Methodological Note

The results above are useful and strong, but one detail should be stated clearly in the final report: during MLP training, the script used the test split as `validation_data`. That means the epoch-by-epoch validation numbers are still informative, but a later experimental version should ideally use a separate validation split for stricter evaluation.
