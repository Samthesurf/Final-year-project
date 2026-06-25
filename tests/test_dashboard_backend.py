import json
import os
import tempfile
import textwrap
import unittest
from datetime import datetime, timedelta
from pathlib import Path

import dashboard_backend as backend


CSV_HEADER = (
    "timestamp,scenario,scenario_display_name,actual_label,device_profile,"
    "device_display_name,rf_probability,rf_prediction,mlp_probability,mlp_prediction,"
    "impact_factor,vulnerability_weight,risk_score,risk_level,latency_ms,stream_1_count,"
    "stream_5_count,stream_10_count,channel_1_count,avg_inter_arrival,avg_payload,"
    "avg_tcp_window,jitter,stream_jitter_1_var,var_p,packet_buffer_size,node_name,"
    "department,department_display_name,vm_name,vm_role,vm_role_display_name,"
    "container_name,run_id,interface_name,top_talker_pair,arp_1_count,ip_1_count,"
    "tcp_1_count\n"
)


class DashboardBackendTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        now_iso = datetime.now().isoformat(timespec="seconds")
        later_iso = (datetime.now() + timedelta(seconds=5)).isoformat(timespec="seconds")
        (self.root / "orchestration").mkdir(parents=True, exist_ok=True)
        (self.root / "telemetry" / "heartbeats").mkdir(parents=True, exist_ok=True)
        (self.root / "telemetry" / "container_stats").mkdir(parents=True, exist_ok=True)
        (self.root / "telemetry" / "monitor_states").mkdir(parents=True, exist_ok=True)
        (self.root / "telemetry" / "run_manifests").mkdir(parents=True, exist_ok=True)
        (self.root / "traffic_logs").mkdir(parents=True, exist_ok=True)

        (self.root / "orchestration" / "college_topology.json").write_text(
            json.dumps(
                {
                    "lab_name": "test-lab",
                    "vms": [
                        {
                            "name": "router-vm",
                            "role": "router",
                            "display_name": "Router VM",
                            "layout": {"x": 100, "y": 100},
                        },
                        {
                            "name": "dept-computer-vm",
                            "role": "department",
                            "department": "computer",
                            "display_name": "Computer Engineering",
                            "container_count": 6,
                            "layout": {"x": 300, "y": 100},
                        },
                    ],
                    "links": [
                        {
                            "source": "router-vm",
                            "target": "dept-computer-vm",
                            "network": "campus-backbone",
                        }
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        (self.root / "ids_model_metadata.json").write_text(
            json.dumps(
                {
                    "selected_features": ["inter_arrival_time", "payload_length"],
                    "selected_profiles": ["benign", "http_flood"],
                    "device_profiles": {"department_service": {"display_name": "Department Service Node"}},
                    "attack_profiles": {"http_flood": {"display_name": "HTTP Flood"}},
                    "default_device_profile": "department_service",
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        for filename, rf_accuracy, mlp_accuracy in (
            ("TRAINING_RUN_RESULTS.md", "0.97765", "0.9480000138"),
            ("TRAINING_RUN_RESULTS_ALL_DATA.md", "0.9711996956", "0.9607752561"),
        ):
            (self.root / filename).write_text(
                textwrap.dedent(
                    f"""
                    ## 5. Random Forest Results

                    - Accuracy: `{rf_accuracy}`

                    ## 6. MLP Results

                    - Accuracy: `{mlp_accuracy}`
                    """
                ).strip()
                + "\n",
                encoding="utf-8",
            )

        (self.root / "ids_monitor_log.csv").write_text(
            CSV_HEADER
            + (
                f"{now_iso},benign,Benign,0,department_service,Department Service Node,"
                "0.11,0,0.09,0,0.0,0.82,0.0,Low,5.2,12,60,120,4,0.01,320,512,0.02,0.0004,"
                "18.0,400,dept-computer-vm,computer,Computer Engineering,dept-computer-vm,"
                "department,Department VM,,benign_run_01,eth0,10.60.13.20->10.60.13.30,0,12,8\n"
            )
            + (
                f"{later_iso},http_flood,HTTP Flood,1,department_service,Department Service Node,"
                "0.96,1,0.92,1,0.8,0.82,0.603,High,6.1,122,530,880,31,0.001,910,620,0.43,0.12,"
                "640.0,900,dept-computer-vm,computer,Computer Engineering,dept-computer-vm,"
                "department,Department VM,,http_demo_01,eth0,10.50.0.2->10.60.13.20,5,40,118\n"
            ),
            encoding="utf-8",
        )

        (self.root / "telemetry" / "heartbeats" / "dept-computer-vm.json").write_text(
            json.dumps(
                {
                    "node_name": "dept-computer-vm",
                    "department": "computer",
                    "role": "department",
                    "status": "online",
                    "ip": "10.60.13.20",
                    "last_seen": now_iso,
                    "cpu_percent": 12.5,
                    "memory_percent": 31.4,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        (self.root / "telemetry" / "container_stats" / "dept-computer-vm.json").write_text(
            json.dumps(
                {
                    "node_name": "dept-computer-vm",
                    "department": "computer",
                    "runtime": "docker",
                    "generated_at": now_iso,
                    "running": 6,
                    "stopped": 0,
                    "under_attack": 1,
                    "containers": [{"name": "cpe-pc-01", "status": "running"}],
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        (self.root / "telemetry" / "monitor_states" / "dept-computer-vm.json").write_text(
            json.dumps(
                {
                    "node_name": "dept-computer-vm",
                    "department": "computer",
                    "department_display_name": "Computer Engineering",
                    "last_updated": later_iso,
                    "risk_source_model": "mlp",
                    "model_health": {
                        "random_forest": {
                            "status": "ready",
                            "provider": "scikit-learn",
                            "detail": "Loaded random_forest_model.pkl via joblib.",
                        },
                        "mlp": {
                            "status": "ready",
                            "provider": "numpy_weights",
                            "detail": "Loaded mlp_model_weights.npz for NumPy MLP inference.",
                        },
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        (self.root / "telemetry" / "run_manifests" / "http_demo_01.json").write_text(
            json.dumps(
                {
                    "run_id": "http_demo_01",
                    "scenario": "http_flood",
                    "started_at": "2026-04-11T12:00:04",
                    "finished_at": "2026-04-11T12:00:15",
                    "status": "completed",
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_build_summary_and_topology(self):
        summary = backend.build_summary(self.root)
        topology = backend.build_topology(self.root)

        self.assertEqual(summary["event_count"], 2)
        self.assertEqual(summary["highest_risk_band"], "High")
        self.assertEqual(topology["lab_name"], "test-lab")
        self.assertEqual(len(topology["nodes"]), 2)
        department_node = next(node for node in topology["nodes"] if node["name"] == "dept-computer-vm")
        self.assertEqual(department_node["status"], "online")
        self.assertEqual(department_node["container_running"], 6)
        self.assertEqual(department_node["risk_level"], "High")
        self.assertEqual(topology["links"][0]["state"], "attack")
        self.assertTrue(topology["links"][0]["active"])

    def test_load_events_limit_none_reads_full_log(self):
        now_iso = datetime.now().isoformat(timespec="seconds")
        rows = []
        for index in range(510):
            rows.append(
                f"{now_iso},benign,Benign,0,department_service,Department Service Node,"
                "0.11,0,0.09,0,0.0,0.82,0.0,Low,5.2,12,60,120,4,0.01,320,512,0.02,0.0004,"
                "18.0,400,dept-computer-vm,computer,Computer Engineering,dept-computer-vm,"
                f"department,Department VM,,benign_run_{index:03d},eth0,10.60.13.20->10.60.13.30,0,12,8\n"
            )
        (self.root / "ids_monitor_log.csv").write_text(CSV_HEADER + "".join(rows), encoding="utf-8")

        self.assertEqual(len(backend.load_events(self.root)), 500)
        self.assertEqual(len(backend.load_events(self.root, limit=None)), 510)

    def test_build_model_metadata(self):
        metadata = backend.build_model_metadata(self.root)
        self.assertEqual(metadata["selected_profiles"], ["benign", "http_flood"])
        self.assertEqual(len(metadata["baseline_runs"]), 2)
        self.assertAlmostEqual(metadata["baseline_runs"][0]["random_forest_accuracy"], 0.97765)
        self.assertEqual(metadata["live_runtime"]["nodes_reporting"], 1)
        self.assertEqual(metadata["live_runtime"]["mlp_ready_nodes"], 1)
        self.assertEqual(metadata["live_runtime"]["provider_counts"]["numpy_weights"], 1)

    def test_build_raw_latest_includes_model_health(self):
        latest = backend.build_raw_latest(self.root)
        self.assertEqual(latest["node_name"], "dept-computer-vm")
        self.assertEqual(latest["risk_source_model"], "mlp")
        self.assertEqual(latest["model_health"]["mlp"]["provider"], "numpy_weights")

    def test_blank_mlp_fields_remain_unavailable(self):
        now_iso = datetime.now().isoformat(timespec="seconds")
        (self.root / "ids_monitor_log.csv").write_text(
            CSV_HEADER
            + (
                f"{now_iso},benign,Benign,0,department_service,Department Service Node,"
                "0.11,0,,,0.0,0.82,0.0902,Low,5.2,12,60,120,4,0.01,320,512,0.02,0.0004,"
                "18.0,400,dept-computer-vm,computer,Computer Engineering,dept-computer-vm,"
                "department,Department VM,,benign_run_02,eth0,10.60.13.20->10.60.13.30,0,12,8\n"
            ),
            encoding="utf-8",
        )
        latest = backend.build_raw_latest(self.root)
        self.assertIsNone(latest["mlp_probability"])
        self.assertIsNone(latest["mlp_prediction"])

    def test_build_attack_detection_matches_runs_to_ids_events(self):
        attack_detection = backend.build_attack_detection(self.root, limit=10)
        self.assertEqual(attack_detection["summary"]["total_runs"], 1)
        row = attack_detection["runs"][0]
        self.assertEqual(row["run_id"], "http_demo_01")
        self.assertEqual(row["ids_state"], "detected")
        self.assertEqual(row["mlp_hits"], 1)
        self.assertEqual(row["rf_hits"], 1)

    def test_active_attack_from_event_log_marks_link_as_attack(self):
        now_iso = datetime.now().isoformat(timespec="seconds")
        (self.root / "orchestration" / "college_topology.json").write_text(
            json.dumps(
                {
                    "lab_name": "test-lab",
                    "vms": [
                        {
                            "name": "attacker-vm",
                            "role": "attacker",
                            "display_name": "Attacker VM",
                            "layout": {"x": 20, "y": 100},
                        },
                        {
                            "name": "router-vm",
                            "role": "router",
                            "display_name": "Router VM",
                            "layout": {"x": 180, "y": 100},
                        },
                    ],
                    "links": [
                        {
                            "source": "attacker-vm",
                            "target": "router-vm",
                            "network": "attacker-net",
                        }
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        (self.root / "ids_monitor_log.csv").write_text(
            CSV_HEADER
            + (
                f"{now_iso},benign,Benign,0,router_monitor,Router Observation Point,"
                "0.10,0,0.08,0,0.0,0.88,0.0,Low,4.8,20,80,140,6,0.01,300,500,0.02,0.0004,"
                "14.0,420,router-vm,,,router-vm,router,Router VM,,flow_run_router,eth0,"
                "10.50.0.3->10.60.13.20,1,10,9\n"
            ),
            encoding="utf-8",
        )
        (self.root / "traffic_logs" / "attack_runner.jsonl").write_text(
            json.dumps(
                {
                    "timestamp": now_iso,
                    "run_id": "tcp_live_01",
                    "scenario": "tcp_flood",
                    "event": "started",
                }
            )
            + "\n",
            encoding="utf-8",
        )

        topology = backend.build_topology(self.root)
        self.assertEqual(topology["links"][0]["state"], "attack")
        self.assertTrue(topology["links"][0]["active"])

    def test_stale_heartbeat_marks_node_offline(self):
        heartbeat_path = self.root / "telemetry" / "heartbeats" / "dept-computer-vm.json"
        heartbeat_path.write_text(
            json.dumps(
                {
                    "node_name": "dept-computer-vm",
                    "department": "computer",
                    "role": "department",
                    "status": "online",
                    "ip": "10.60.13.20",
                    "last_seen": "2000-01-01T00:00:00",
                    "cpu_percent": 12.5,
                    "memory_percent": 31.4,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        old_epoch = datetime(2000, 1, 1).timestamp()
        os.utime(heartbeat_path, (old_epoch, old_epoch))

        topology = backend.build_topology(self.root)
        department_node = next(node for node in topology["nodes"] if node["name"] == "dept-computer-vm")

        self.assertEqual(department_node["status"], "offline")
        self.assertFalse(department_node["heartbeat_fresh"])

    def test_link_state_flow_when_both_endpoints_have_fresh_non_alert_events(self):
        now_iso = datetime.now().isoformat(timespec="seconds")
        later_iso = (datetime.now() + timedelta(seconds=2)).isoformat(timespec="seconds")
        (self.root / "ids_monitor_log.csv").write_text(
            CSV_HEADER
            + (
                f"{now_iso},benign,Benign,0,router_monitor,Router Observation Point,"
                "0.10,0,0.08,0,0.0,0.88,0.0,Low,4.8,20,80,140,6,0.01,300,500,0.02,0.0004,"
                "14.0,420,router-vm,,,router-vm,router,Router VM,,flow_run_router,eth0,"
                "10.50.0.3->10.60.13.20,1,10,9\n"
            )
            + (
                f"{later_iso},benign,Benign,0,department_service,Department Service Node,"
                "0.11,0,0.09,0,0.0,0.82,0.0,Low,5.2,12,60,120,4,0.01,320,512,0.02,0.0004,"
                "18.0,400,dept-computer-vm,computer,Computer Engineering,dept-computer-vm,"
                "department,Department VM,,flow_run_dept,eth0,10.60.13.20->10.60.13.30,0,12,8\n"
            ),
            encoding="utf-8",
        )

        topology = backend.build_topology(self.root)
        self.assertEqual(topology["links"][0]["state"], "flow")
        self.assertTrue(topology["links"][0]["active"])


if __name__ == "__main__":
    unittest.main()
