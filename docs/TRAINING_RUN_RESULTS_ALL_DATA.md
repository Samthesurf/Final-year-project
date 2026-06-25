# Training Run Results for `train_models.py` Using All Available Data

## 1. Purpose of This Record

This document records the full-data IDS training run completed on `2026-03-21` after `train_models.py` was changed to load all available rows by default.

The run command was:

```bash
python train_models.py
```

Unlike the earlier capped run, this execution did not stop at `50000` rows per profile. It loaded every row available in the selected dataset files, then trained the Random Forest and MLP on the balanced result.

## 2. Run Summary

| Item | Value |
| --- | --- |
| Execution date | `2026-03-21` |
| Dataset root | `/home/samuelsurf/Downloads/Dataset` |
| Row cap | none |
| Effective `rows_per_profile` behavior | load all rows |
| Test split | `0.2` |
| MLP epochs | `5` |
| MLP batch size | `32` |
| Total wall-clock duration | `54m 43.978s` |
| GPU status | CPU-only execution because CUDA drivers were not available |

This was a much heavier run than the earlier limited-row experiment. The long runtime is expected because the training set expanded from `100000` balanced rows in the smaller run to `2365596` balanced rows in this full-data run.

## 3. Dataset Scope Used in This Run

### Selected profiles

| Profile | Binary label | Rows loaded | Source files |
| --- | --- | ---: | --- |
| `benign` | `0` | `1182798` | `benign dataset/BenignTraffic.csv`<br>`benign dataset/BenignTraffic1.csv`<br>`benign dataset/BenignTraffic2.csv`<br>`benign dataset/BenignTraffic3.csv` |
| `tcp_flood` | `1` | `619201` | `DOS/DoS-TCP_Flood.csv`<br>`DDoS-TCP_Flood1.csv`<br>`DDoS-TCP_Flood2.csv`<br>`DDoS-TCP_Flood3.csv`<br>`DDoS-TCP_Flood4.csv`<br>`DDoS-TCP_Flood5.csv`<br>`DDoS-TCP_Flood6.csv` |
| `http_flood` | `1` | `290346` | `DDoS-HTTP_Flood-(1).csv` |
| `arp_spoofing` | `1` | `587798` | `ARP Spoofing/MITM-ArpSpoofing.csv`<br>`ARP Spoofing/MITM-ArpSpoofing1.csv` |
| `dictionary_bruteforce` | `1` | `131477` | `Brute force/DictionaryBruteForce.csv` |

### Total rows by stage

| Stage | Benign (`0`) | Attack (`1`) | Total rows |
| --- | ---: | ---: | ---: |
| Before balancing | `1182798` | `1628822` | `2811620` |
| After balancing | `1182798` | `1182798` | `2365596` |
| Training split (`80%`) | `946238` | `946238` | `1892476` |
| Test split (`20%`) | `236560` | `236560` | `473120` |

### Why balancing still mattered

Even when all rows were loaded, the attack class was still larger than the benign class. The script therefore downsampled the attack class from `1628822` rows to `1182798` rows so both labels had equal representation before the train/test split.

## 4. Features Used

This run still used the same `10` lightweight deployment-oriented features:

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

Using the same feature set is important because it means the experiment changed dataset scale, not feature design.

## 5. Random Forest Results

### Overall accuracy

- Accuracy: `0.9711996956374704`

### Classification report

| Class | Precision | Recall | F1-score | Support |
| --- | ---: | ---: | ---: | ---: |
| `0` (benign) | `0.9477` | `0.9975` | `0.9719` | `236560` |
| `1` (attack) | `0.9973` | `0.9449` | `0.9704` | `236560` |
| Macro average | `0.9725` | `0.9712` | `0.9712` | `473120` |
| Weighted average | `0.9725` | `0.9712` | `0.9712` | `473120` |

### Interpretation

- The Random Forest still performed very strongly on the much larger balanced test set.
- Benign recall remained extremely high at `0.9975`.
- Attack precision also remained extremely high at `0.9973`.
- Attack recall was `0.9449`, so some attacks were still missed even though overall performance stayed strong.

## 6. MLP Results

### Overall accuracy

- Accuracy: `0.9607752561569214`

### Epoch-by-epoch training summary

| Epoch | Training accuracy | Training loss | Validation accuracy | Validation loss | Epoch time |
| --- | ---: | ---: | ---: | ---: | ---: |
| `1` | `0.9502` | `0.1511` | `0.9567` | `0.1293` | `563s` |
| `2` | `0.9564` | `0.1324` | `0.9589` | `0.1248` | `561s` |
| `3` | `0.9574` | `0.1294` | `0.9591` | `0.1202` | `548s` |
| `4` | `0.9585` | `0.1259` | `0.9602` | `0.1201` | `548s` |
| `5` | `0.9592` | `0.1289` | `0.9608` | `0.1148` | `559s` |

### MLP runtime note

The five MLP epochs alone consumed about `2779` seconds, which is approximately `46m 19s`. That means most of the total `54m 43.978s` runtime was spent on neural-network training.

### Interpretation

- The MLP improved gradually across the full run.
- Validation accuracy increased from `0.9567` to `0.9608`.
- Validation loss generally decreased and ended at `0.1148`.
- The MLP remained weaker than the Random Forest in absolute accuracy, but it still achieved a strong `96.08%` result on a very large evaluation set.

## 7. Exported Artifacts from This Run

| File | Purpose | Size | Modified time |
| --- | --- | ---: | --- |
| `random_forest_model.pkl` | Serialized Random Forest model | `10250889 bytes` | `2026-03-21 17:18:23 +0100` |
| `scaler.pkl` | Shared feature scaler | `1239 bytes` | `2026-03-21 17:18:23 +0100` |
| `mlp_model.keras` | Saved Keras-format MLP model | `38454 bytes` | `2026-03-21 17:18:24 +0100` |
| `mlp_model.tflite` | TensorFlow Lite export for Raspberry Pi deployment | `5740 bytes` | `2026-03-21 17:18:25 +0100` |
| `ids_model_metadata.json` | Training metadata for this full-data run | `2604 bytes` | `2026-03-21 17:18:25 +0100` |

For Raspberry Pi deployment, the most important transfer artifacts remain:

- `random_forest_model.pkl`
- `scaler.pkl`
- `mlp_model.tflite`

## 8. Main Takeaways from the Full-Data Run

1. The updated script successfully loaded all available rows across the selected dataset scope.
2. The raw dataset size before balancing reached `2811620` rows.
3. The balanced dataset used for training and testing reached `2365596` rows.
4. The full run completed successfully in `54m 43.978s` on CPU.
5. The Random Forest remained the strongest model with `97.12%` accuracy.
6. The MLP achieved `96.08%` accuracy and remained suitable for TFLite export and edge-side comparison.
7. This run provides stronger evidence than the limited-row run because the models were evaluated on a much larger sample of the available data.

## 9. Methodological Note

One evaluation caveat remains the same as in the smaller run: the MLP training process still uses the test split as `validation_data`. The final accuracy is still useful, but a stricter future experiment should separate training, validation, and test data explicitly.
