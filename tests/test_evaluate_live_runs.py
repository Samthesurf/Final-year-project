import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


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


class EvaluateLiveRunsTests(unittest.TestCase):
    def test_cli_generates_metrics_and_manifest_latency(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "telemetry" / "run_manifests").mkdir(parents=True, exist_ok=True)
            extra_benign_rows = "".join(
                (
                    "2026-04-11T12:00:01,benign,Benign,0,department_service,Department Service Node,"
                    "0.10,0,0.08,0,0.0,0.82,0.0,Low,4.4,10,30,80,3,0.02,220,480,0.01,0.0002,"
                    "12.0,300,dept-computer-vm,computer,Computer Engineering,dept-computer-vm,"
                    f"department,Department VM,,benign_extra_{index:03d},eth0,10.60.13.20->10.60.13.30,0,10,8\n"
                )
                for index in range(510)
            )
            (root / "ids_monitor_log.csv").write_text(
                CSV_HEADER
                + (
                    "2026-04-11T12:00:00,benign,Benign,0,department_service,Department Service Node,"
                    "0.10,0,0.08,0,0.0,0.82,0.0,Low,4.4,10,30,80,3,0.02,220,480,0.01,0.0002,"
                    "12.0,300,dept-computer-vm,computer,Computer Engineering,dept-computer-vm,"
                    "department,Department VM,,benign_01,eth0,10.60.13.20->10.60.13.30,0,10,8\n"
                )
                + extra_benign_rows
                + (
                    "2026-04-11T12:00:05,http_flood,HTTP Flood,1,department_service,Department Service Node,"
                    "0.90,1,0.88,1,0.8,0.82,0.5776,High,6.0,100,400,700,25,0.001,900,600,0.4,0.10,"
                    "500.0,700,dept-computer-vm,computer,Computer Engineering,dept-computer-vm,"
                    "department,Department VM,,http_demo_01,eth0,10.50.0.2->10.60.13.20,4,30,96\n"
                ),
                encoding="utf-8",
            )
            (root / "telemetry" / "run_manifests" / "http_demo_01.json").write_text(
                json.dumps(
                    {
                        "run_id": "http_demo_01",
                        "scenario": "http_flood",
                        "started_at": "2026-04-11T12:00:04",
                        "finished_at": "2026-04-11T12:00:12",
                        "status": "completed",
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            result = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve().parents[1] / "analysis" / "evaluate_live_runs.py"),
                    "--root",
                    str(root),
                ],
                capture_output=True,
                text=True,
                check=True,
            )

            payload = json.loads(result.stdout)
            self.assertEqual(payload["overall"]["event_count"], 512)
            self.assertIn("http_flood", payload["per_scenario"])
            self.assertEqual(payload["random_forest"]["tp"], 1)
            self.assertEqual(payload["random_forest"]["tn"], 511)
            self.assertAlmostEqual(payload["manifests"][0]["mlp_detection_latency_s"], 1.0)


if __name__ == "__main__":
    unittest.main()
