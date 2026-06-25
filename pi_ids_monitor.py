import argparse
import csv
import json
import socket
import time
from collections import Counter, deque
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
from scapy.all import ARP, IP, TCP, sniff

from ids_config import (
    ATTACK_PROFILES,
    DEVICE_PROFILES,
    MONITOR_NODE_ROLES,
    classify_risk_level,
    get_department_profile,
    list_department_choices,
    normalize_department_name,
)

TFLITE_RUNTIME_NAME = ""
try:
    import ai_edge_litert.interpreter as tflite

    TFLITE_RUNTIME_NAME = "ai_edge_litert"
except ImportError:
    try:
        import tflite_runtime.interpreter as tflite

        TFLITE_RUNTIME_NAME = "tflite_runtime"
    except ImportError:
        try:
            import tensorflow.lite as tflite

            TFLITE_RUNTIME_NAME = "tensorflow.lite"
        except ImportError:
            tflite = None


def parse_args():
    script_dir = Path(__file__).resolve().parent
    department_help = ", ".join(list_department_choices())
    parser = argparse.ArgumentParser(
        description=(
            "Run lightweight real-time IDS inference and log scenario-aware "
            "risk scores for Raspberry Pi or VM-based lab deployments."
        )
    )
    parser.add_argument(
        "--model-dir",
        type=Path,
        default=script_dir,
        help=(
            "Directory that contains scaler.pkl, random_forest_model.pkl, "
            "and either mlp_model.tflite or mlp_model_weights.npz."
        ),
    )
    parser.add_argument(
        "--scenario",
        choices=sorted(ATTACK_PROFILES.keys()),
        default="benign",
        help="Lab scenario label used for risk scoring and report logging.",
    )
    parser.add_argument(
        "--device-profile",
        choices=sorted(DEVICE_PROFILES.keys()),
        default="remote_camera",
        help="Device vulnerability profile used in the dynamic risk score.",
    )
    parser.add_argument(
        "--node-name",
        default="",
        help="Optional stable node identifier written to CSV logs.",
    )
    parser.add_argument(
        "--vm-name",
        default="",
        help="Optional VM name written to CSV logs and dashboard feeds.",
    )
    parser.add_argument(
        "--vm-role",
        choices=sorted(MONITOR_NODE_ROLES.keys()),
        default="sensor",
        help="Node role written to CSV logs for dashboard grouping.",
    )
    parser.add_argument(
        "--department",
        default="",
        help=f"Optional department slug or name. Known values: {department_help}.",
    )
    parser.add_argument(
        "--container-name",
        default="",
        help="Optional container identifier when the monitor is associated with a containerized service.",
    )
    parser.add_argument(
        "--run-id",
        default="",
        help="Optional experiment or run identifier used to group log rows later.",
    )
    parser.add_argument(
        "--interface",
        default="",
        help="Optional network interface, for example eth0 or wlan0.",
    )
    parser.add_argument(
        "--sniff-filter",
        default="ip or arp",
        help="BPF filter for packet capture. Includes ARP so MITM tests are visible.",
    )
    parser.add_argument(
        "--buffer-size",
        type=int,
        default=2000,
        help="Rolling packet buffer size for feature aggregation.",
    )
    parser.add_argument(
        "--prediction-packet-interval",
        type=int,
        default=100,
        help="Run inference every N captured packets.",
    )
    parser.add_argument(
        "--min-packets-before-analysis",
        type=int,
        default=30,
        help="Minimum packets required before the first inference.",
    )
    parser.add_argument(
        "--min-seconds-between-analysis",
        type=float,
        default=1.0,
        help="Minimum delay between inference windows.",
    )
    parser.add_argument(
        "--attack-threshold",
        type=float,
        default=0.5,
        help="Probability threshold used to convert the MLP output into an attack label.",
    )
    parser.add_argument(
        "--risk-threshold",
        type=float,
        default=0.5,
        help="Risk score threshold for emitting alerts.",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=script_dir / "ids_monitor_log.csv",
        help="CSV log file used to support the results chapter and dashboard updates.",
    )
    parser.add_argument(
        "--state-file",
        type=Path,
        default=None,
        help="Optional JSON file that stores the latest monitor snapshot for dashboards.",
    )
    parser.add_argument(
        "--override-file",
        type=Path,
        default=None,
        help=(
            "Optional JSON file written by the attack orchestrator. When present, "
            "its scenario/run_id/device_profile values replace the monitor's "
            "startup defaults so live IDS rows line up with the active attack."
        ),
    )
    parser.add_argument(
        "--override-stale-seconds",
        type=float,
        default=3600.0,
        help=(
            "Ignore the override file when it is older than this many seconds, "
            "so a crashed orchestrator cannot pin the monitor forever."
        ),
    )
    return parser.parse_args()


def build_monitor_metadata(args):
    department = normalize_department_name(args.department)
    department_profile = get_department_profile(department)
    department_display_name = (
        department_profile["display_name"]
        if department_profile
        else args.department.strip()
    )

    vm_name = args.vm_name
    if not vm_name and department_profile and args.vm_role == "department":
        vm_name = department_profile["vm_name"]

    node_name = args.node_name or args.container_name or vm_name or socket.gethostname()
    return {
        "node_name": node_name,
        "department": department,
        "department_display_name": department_display_name,
        "vm_name": vm_name,
        "vm_role": args.vm_role,
        "vm_role_display_name": MONITOR_NODE_ROLES[args.vm_role],
        "container_name": args.container_name,
        "run_id": args.run_id,
        "interface_name": args.interface or "auto",
    }


class CsvPredictionLogger:
    fieldnames = [
        "timestamp",
        "scenario",
        "scenario_display_name",
        "actual_label",
        "device_profile",
        "device_display_name",
        "rf_probability",
        "rf_prediction",
        "mlp_probability",
        "mlp_prediction",
        "impact_factor",
        "vulnerability_weight",
        "risk_score",
        "risk_level",
        "latency_ms",
        "stream_1_count",
        "stream_5_count",
        "stream_10_count",
        "channel_1_count",
        "avg_inter_arrival",
        "avg_payload",
        "avg_tcp_window",
        "jitter",
        "stream_jitter_1_var",
        "var_p",
        "packet_buffer_size",
        "node_name",
        "department",
        "department_display_name",
        "vm_name",
        "vm_role",
        "vm_role_display_name",
        "container_name",
        "run_id",
        "interface_name",
        "top_talker_pair",
        "arp_1_count",
        "ip_1_count",
        "tcp_1_count",
    ]

    def __init__(self, path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        file_exists = self.path.exists() and self.path.stat().st_size > 0
        self.file_handle = self.path.open("a", newline="", encoding="utf-8")
        self.writer = csv.DictWriter(self.file_handle, fieldnames=self.fieldnames)
        if not file_exists:
            self.writer.writeheader()
            self.file_handle.flush()

    def log(self, row):
        self.writer.writerow(row)
        self.file_handle.flush()

    def close(self):
        self.file_handle.close()


class IdsMonitor:
    def __init__(self, args):
        self.args = args
        self.packet_buffer = deque(maxlen=args.buffer_size)
        self.last_packet_time = None
        self.last_analysis_time = 0.0
        self.profile = ATTACK_PROFILES[args.scenario]
        self.device_profile = DEVICE_PROFILES[args.device_profile]
        self.monitor_metadata = build_monitor_metadata(args)
        self.logger = CsvPredictionLogger(args.log_file)

        # Snapshot of the startup configuration so we can revert cleanly
        # whenever the orchestrator clears the override file.
        self._default_scenario = args.scenario
        self._default_device_profile_name = args.device_profile
        self._default_run_id = args.run_id
        self._override_active = False
        self._override_source_mtime = None
        self._override_expires_at = None

        print("Loading models...")
        self.scaler = joblib.load(args.model_dir / "scaler.pkl")
        self.rf_clf = joblib.load(args.model_dir / "random_forest_model.pkl")
        self.interpreter = None
        self.input_index = None
        self.output_index = None
        self.input_dtype = np.float32
        self.input_scale, self.input_zero_point = (0.0, 0)
        self.output_scale, self.output_zero_point = (0.0, 0)
        self.mlp_numpy_weights = None
        self.mlp_status = "unavailable"
        self.mlp_provider = "none"
        self.mlp_detail = ""

        # Keep monitor alive on minimal Alpine images even when MLP runtime is unavailable.
        self.configure_mlp_backend()
        print("Models loaded successfully.")
        self.write_state_snapshot()

    def configure_mlp_backend(self):
        tflite_path = self.args.model_dir / "mlp_model.tflite"
        numpy_weights_path = self.args.model_dir / "mlp_model_weights.npz"
        init_messages = []

        if tflite is None:
            init_messages.append(
                "No LiteRT/TensorFlow Lite interpreter module is installed."
            )
        elif not tflite_path.exists():
            init_messages.append(f"Missing {tflite_path.name}.")
        else:
            try:
                self.interpreter = tflite.Interpreter(model_path=str(tflite_path))
                self.interpreter.allocate_tensors()
                input_details = self.interpreter.get_input_details()
                output_details = self.interpreter.get_output_details()
                self.input_index = input_details[0]["index"]
                self.output_index = output_details[0]["index"]
                self.input_dtype = input_details[0]["dtype"]
                self.input_scale, self.input_zero_point = input_details[0].get(
                    "quantization", (0.0, 0)
                )
                self.output_scale, self.output_zero_point = output_details[0].get(
                    "quantization", (0.0, 0)
                )
                self.mlp_status = "ready"
                self.mlp_provider = TFLITE_RUNTIME_NAME or "tflite"
                self.mlp_detail = (
                    f"Loaded {tflite_path.name} via {self.mlp_provider}."
                )
                print(f"[INFO] {self.mlp_detail}")
                return
            except Exception as exc:
                self.interpreter = None
                init_messages.append(
                    f"Failed to initialize {tflite_path.name} via "
                    f"{TFLITE_RUNTIME_NAME or 'tflite'} ({exc})."
                )

        if numpy_weights_path.exists():
            try:
                self.load_numpy_mlp_weights(numpy_weights_path)
                self.mlp_status = "ready"
                self.mlp_provider = "numpy_weights"
                self.mlp_detail = (
                    f"Loaded {numpy_weights_path.name} for NumPy MLP inference."
                )
                if init_messages:
                    print(
                        "[WARN] "
                        + " ".join(init_messages)
                        + f" Using {numpy_weights_path.name} instead."
                    )
                else:
                    print(f"[INFO] {self.mlp_detail}")
                return
            except Exception as exc:
                init_messages.append(
                    f"Failed to load {numpy_weights_path.name} ({exc})."
                )
        else:
            init_messages.append(f"Missing {numpy_weights_path.name}.")

        self.mlp_status = "unavailable"
        self.mlp_provider = "none"
        self.mlp_detail = " ".join(init_messages)
        print(f"[WARN] {self.mlp_detail}")

    def load_numpy_mlp_weights(self, path):
        required_keys = (
            "dense0_kernel",
            "dense0_bias",
            "dense1_kernel",
            "dense1_bias",
            "output_kernel",
            "output_bias",
        )
        with np.load(path, allow_pickle=False) as weights:
            self.mlp_numpy_weights = {
                key: np.array(weights[key], dtype=np.float32, copy=True)
                for key in required_keys
            }

    @staticmethod
    def sigmoid(values):
        return 1.0 / (1.0 + np.exp(-np.clip(values, -60.0, 60.0)))

    def extract_flow_endpoints(self, packet):
        if IP in packet:
            return packet[IP].src, packet[IP].dst
        if ARP in packet:
            return packet[ARP].psrc or packet[ARP].hwsrc, packet[ARP].pdst or packet[ARP].hwdst
        return "unknown", "unknown"

    def detect_protocol(self, packet):
        if ARP in packet:
            return "ARP"
        if TCP in packet and IP in packet:
            return "TCP"
        if IP in packet:
            return "IP"
        return "OTHER"

    def extract_payload_length(self, packet):
        if IP in packet:
            return float(len(bytes(packet[IP].payload)))
        if ARP in packet:
            return float(len(bytes(packet[ARP])))
        return float(len(bytes(packet)))

    def process_packet(self, packet):
        if IP not in packet and ARP not in packet:
            return

        current_time = time.time()
        inter_arrival_time = 0.0
        if self.last_packet_time is not None:
            inter_arrival_time = max(0.0, current_time - self.last_packet_time)
        self.last_packet_time = current_time

        src_id, dst_id = self.extract_flow_endpoints(packet)
        tcp_window_size = float(packet[TCP].window) if TCP in packet else 0.0

        self.packet_buffer.append(
            {
                "time": current_time,
                "src_id": src_id,
                "dst_id": dst_id,
                "protocol": self.detect_protocol(packet),
                "inter_arrival_time": inter_arrival_time,
                "payload_length": self.extract_payload_length(packet),
                "tcp_window_size": tcp_window_size,
            }
        )

        enough_packets = len(self.packet_buffer) >= self.args.min_packets_before_analysis
        due_for_analysis = (
            len(self.packet_buffer) % self.args.prediction_packet_interval == 0
        )
        enough_time_gap = (
            current_time - self.last_analysis_time >= self.args.min_seconds_between_analysis
        )

        if enough_packets and due_for_analysis and enough_time_gap:
            self.analyze_traffic(current_time)

    def recent_packets(self, current_time, seconds):
        return [packet for packet in self.packet_buffer if current_time - packet["time"] <= seconds]

    @staticmethod
    def mean_from_packets(packets, key):
        if not packets:
            return 0.0
        return float(np.mean([packet[key] for packet in packets]))

    @staticmethod
    def variance_from_packets(packets, key):
        if len(packets) < 2:
            return 0.0
        return float(np.var([packet[key] for packet in packets]))

    @staticmethod
    def dominant_channel_count(packets):
        if not packets:
            return 0.0
        counts = Counter((packet["src_id"], packet["dst_id"]) for packet in packets)
        return float(max(counts.values()))

    @staticmethod
    def top_talker_pair(packets):
        if not packets:
            return ""
        counts = Counter((packet["src_id"], packet["dst_id"]) for packet in packets)
        (src_id, dst_id), _ = counts.most_common(1)[0]
        return f"{src_id}->{dst_id}"

    @staticmethod
    def protocol_count(packets, protocol_name):
        return sum(1 for packet in packets if packet["protocol"] == protocol_name)

    def predict_mlp_probability(self, features_scaled):
        if self.interpreter is not None:
            input_tensor = features_scaled
            if self.input_dtype != np.float32:
                if self.input_scale and self.input_scale > 0:
                    input_tensor = np.round(
                        input_tensor / self.input_scale + self.input_zero_point
                    )
                input_tensor = input_tensor.astype(self.input_dtype)
            else:
                input_tensor = input_tensor.astype(np.float32)

            self.interpreter.set_tensor(self.input_index, input_tensor)
            self.interpreter.invoke()
            output_tensor = self.interpreter.get_tensor(self.output_index)
            if self.output_scale and self.output_scale > 0:
                output_tensor = (
                    output_tensor.astype(np.float32) - self.output_zero_point
                ) * self.output_scale
            return float(np.clip(output_tensor[0][0], 0.0, 1.0))

        if self.mlp_numpy_weights is None:
            return None

        activations = features_scaled.astype(np.float32)
        activations = np.maximum(
            0.0,
            activations @ self.mlp_numpy_weights["dense0_kernel"]
            + self.mlp_numpy_weights["dense0_bias"],
        )
        activations = np.maximum(
            0.0,
            activations @ self.mlp_numpy_weights["dense1_kernel"]
            + self.mlp_numpy_weights["dense1_bias"],
        )
        logits = (
            activations @ self.mlp_numpy_weights["output_kernel"]
            + self.mlp_numpy_weights["output_bias"]
        )
        output = self.sigmoid(logits)
        return float(np.clip(output[0][0], 0.0, 1.0))

    def build_model_health(self):
        return {
            "random_forest": {
                "status": "ready",
                "provider": "scikit-learn",
                "detail": "Loaded random_forest_model.pkl via joblib.",
            },
            "mlp": {
                "status": self.mlp_status,
                "provider": self.mlp_provider,
                "detail": self.mlp_detail,
            },
        }

    def write_state_snapshot(self, log_row=None, risk_source_model=""):
        if not self.args.state_file:
            return

        payload = dict(self.monitor_metadata)
        payload["model_health"] = self.build_model_health()
        payload["risk_source_model"] = risk_source_model
        payload["last_updated"] = datetime.now().isoformat(timespec="seconds")
        if log_row:
            payload.update(log_row)
            payload["latest_inference"] = dict(log_row)
            payload["last_updated"] = log_row["timestamp"]
        self.args.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.args.state_file.write_text(
            json.dumps(payload, indent=2),
            encoding="utf-8",
        )

    def _revert_to_defaults(self):
        self.args.scenario = self._default_scenario
        self.profile = ATTACK_PROFILES[self._default_scenario]
        self.args.device_profile = self._default_device_profile_name
        self.device_profile = DEVICE_PROFILES[self._default_device_profile_name]
        self.args.run_id = self._default_run_id
        self.monitor_metadata["run_id"] = self._default_run_id
        self._override_active = False
        self._override_source_mtime = None
        self._override_expires_at = None

    def _apply_override_payload(self, data):
        scenario = str(data.get("scenario", "") or "").strip()
        if scenario and scenario in ATTACK_PROFILES:
            self.args.scenario = scenario
            self.profile = ATTACK_PROFILES[scenario]

        device = str(data.get("device_profile", "") or "").strip()
        if device and device in DEVICE_PROFILES:
            self.args.device_profile = device
            self.device_profile = DEVICE_PROFILES[device]

        run_id = str(data.get("run_id", "") or "").strip()
        if run_id:
            self.args.run_id = run_id
            self.monitor_metadata["run_id"] = run_id

        expires_raw = str(data.get("expires_at", "") or "").strip()
        expires_at = None
        if expires_raw:
            try:
                expires_at = datetime.fromisoformat(expires_raw)
            except ValueError:
                expires_at = None
        self._override_expires_at = expires_at

    def refresh_scenario_override(self):
        """Poll the override file and mirror its scenario/run_id/device profile.

        The host-side attack orchestrator drops a JSON file here when it kicks
        off an attack and deletes it on teardown. While the file exists the
        monitor behaves as if it had been started with those flags, which is
        what makes live dashboard risk scoring and run correlation work.
        """
        override_path = getattr(self.args, "override_file", None)
        if not override_path:
            return
        try:
            stat = override_path.stat()
        except FileNotFoundError:
            if self._override_active:
                self._revert_to_defaults()
            return
        except OSError:
            return

        stale_limit = float(getattr(self.args, "override_stale_seconds", 0.0) or 0.0)
        if stale_limit > 0 and (time.time() - stat.st_mtime) > stale_limit:
            if self._override_active:
                self._revert_to_defaults()
            return

        if (
            self._override_active
            and self._override_source_mtime == stat.st_mtime
            and (
                self._override_expires_at is None
                or datetime.now() <= self._override_expires_at
            )
        ):
            return

        try:
            data = json.loads(override_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(data, dict):
            return

        self._apply_override_payload(data)
        if (
            self._override_expires_at is not None
            and datetime.now() > self._override_expires_at
        ):
            if self._override_active:
                self._revert_to_defaults()
            return

        self._override_source_mtime = stat.st_mtime
        self._override_active = True

    def analyze_traffic(self, current_time):
        self.refresh_scenario_override()
        analysis_start = time.perf_counter()

        packets = list(self.packet_buffer)
        packets_1s = self.recent_packets(current_time, 1)
        packets_5s = self.recent_packets(current_time, 5)
        packets_10s = self.recent_packets(current_time, 10)

        avg_inter_arrival = self.mean_from_packets(packets, "inter_arrival_time")
        avg_payload = self.mean_from_packets(packets, "payload_length")
        avg_tcp_window = self.mean_from_packets(packets, "tcp_window_size")
        jitter = (
            float(np.std([packet["inter_arrival_time"] for packet in packets]))
            if len(packets) > 1
            else 0.0
        )
        stream_jitter_1_var = self.variance_from_packets(packets_1s, "inter_arrival_time")
        channel_1_count = self.dominant_channel_count(packets_1s)
        var_p = self.variance_from_packets(packets, "payload_length")
        top_talker_pair = self.top_talker_pair(packets_1s)
        arp_1_count = self.protocol_count(packets_1s, "ARP")
        ip_1_count = self.protocol_count(packets_1s, "IP")
        tcp_1_count = self.protocol_count(packets_1s, "TCP")

        features = np.array(
            [
                [
                    avg_inter_arrival,
                    avg_payload,
                    avg_tcp_window,
                    float(len(packets_1s)),
                    float(len(packets_5s)),
                    float(len(packets_10s)),
                    jitter,
                    stream_jitter_1_var,
                    channel_1_count,
                    var_p,
                ]
            ],
            dtype=np.float32,
        )

        features_scaled = self.scaler.transform(features)
        rf_pred = int(self.rf_clf.predict(features_scaled)[0])
        rf_prob = (
            float(self.rf_clf.predict_proba(features_scaled)[0][1])
            if hasattr(self.rf_clf, "predict_proba")
            else float(rf_pred)
        )
        mlp_prob = self.predict_mlp_probability(features_scaled)
        mlp_pred = (
            int(mlp_prob >= self.args.attack_threshold) if mlp_prob is not None else None
        )

        impact_factor = self.profile["impact_factor"]
        vulnerability_weight = self.device_profile["vulnerability_weight"]
        risk_source_model = "mlp" if mlp_prob is not None else "random_forest"
        risk_probability = mlp_prob if mlp_prob is not None else rf_prob
        risk_score = float(risk_probability * impact_factor * vulnerability_weight)
        risk_level = classify_risk_level(risk_score)
        latency_ms = (time.perf_counter() - analysis_start) * 1000.0
        actual_label = 0 if self.args.scenario == "benign" else 1

        log_row = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "scenario": self.args.scenario,
            "scenario_display_name": self.profile["display_name"],
            "actual_label": actual_label,
            "device_profile": self.args.device_profile,
            "device_display_name": self.device_profile["display_name"],
            "rf_probability": round(rf_prob, 6),
            "rf_prediction": rf_pred,
            "mlp_probability": round(mlp_prob, 6) if mlp_prob is not None else "",
            "mlp_prediction": mlp_pred if mlp_pred is not None else "",
            "impact_factor": impact_factor,
            "vulnerability_weight": vulnerability_weight,
            "risk_score": round(risk_score, 6),
            "risk_level": risk_level,
            "latency_ms": round(latency_ms, 3),
            "stream_1_count": float(len(packets_1s)),
            "stream_5_count": float(len(packets_5s)),
            "stream_10_count": float(len(packets_10s)),
            "channel_1_count": round(channel_1_count, 3),
            "avg_inter_arrival": round(avg_inter_arrival, 6),
            "avg_payload": round(avg_payload, 6),
            "avg_tcp_window": round(avg_tcp_window, 6),
            "jitter": round(jitter, 6),
            "stream_jitter_1_var": round(stream_jitter_1_var, 6),
            "var_p": round(var_p, 6),
            "packet_buffer_size": len(packets),
            "top_talker_pair": top_talker_pair,
            "arp_1_count": arp_1_count,
            "ip_1_count": ip_1_count,
            "tcp_1_count": tcp_1_count,
        }
        log_row.update(self.monitor_metadata)

        self.logger.log(log_row)
        self.write_state_snapshot(log_row, risk_source_model=risk_source_model)

        mlp_display = (
            f"{mlp_prob:.4f} ({mlp_pred})"
            if mlp_prob is not None
            else f"unavailable [{self.mlp_provider}]"
        )
        risk_source_display = "MLP" if risk_source_model == "mlp" else "Random Forest"

        print("-" * 60)
        print(
            f"{log_row['timestamp']} | Node: {log_row['node_name']} | "
            f"Scenario: {self.profile['display_name']} | RF={rf_prob:.4f} ({rf_pred}) | "
            f"MLP={mlp_display}"
        )
        print(
            f"Risk={risk_score:.4f} ({risk_level}) | Impact={impact_factor:.2f} | "
            f"Vulnerability={vulnerability_weight:.2f} | Source={risk_source_display} | "
            f"Latency={latency_ms:.2f}ms"
        )
        print(
            f"Window counts: 1s={len(packets_1s)} 5s={len(packets_5s)} 10s={len(packets_10s)} | "
            f"ARP={arp_1_count} IP={ip_1_count} TCP={tcp_1_count} | Avg payload={avg_payload:.2f} bytes"
        )

        if risk_score >= self.args.risk_threshold:
            print(">>> ALERT: High-risk network activity detected. <<<")

        self.last_analysis_time = current_time

    def run(self):
        print("Starting real-time network monitor...")
        print(
            f"Scenario='{self.args.scenario}' | Device profile='{self.args.device_profile}' | "
            f"Node='{self.monitor_metadata['node_name']}' | Role='{self.monitor_metadata['vm_role']}' | "
            f"Log file='{self.args.log_file}'"
        )

        if self.monitor_metadata["department"]:
            print(
                f"Department='{self.monitor_metadata['department_display_name'] or self.monitor_metadata['department']}' "
                f"| VM='{self.monitor_metadata['vm_name'] or 'n/a'}'"
            )

        sniff_kwargs = {"prn": self.process_packet, "store": False}
        if self.args.interface:
            sniff_kwargs["iface"] = self.args.interface
        if self.args.sniff_filter:
            sniff_kwargs["filter"] = self.args.sniff_filter

        try:
            sniff(**sniff_kwargs)
        finally:
            self.logger.close()


def main():
    args = parse_args()
    monitor = IdsMonitor(args)
    monitor.run()


if __name__ == "__main__":
    main()
