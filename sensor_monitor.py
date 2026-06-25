"""Optional supporting logger for the physical surveillance-node prototype.

This script is useful when you want to demonstrate that the Raspberry Pi node
can collect local motion/light context while the IDS is running, but it is not
part of the core network-IDS threat-detection metrics in the report.
"""

import argparse
import csv
import random
import time
from datetime import datetime
from pathlib import Path

from ids_config import SENSOR_SCRIPT_POSITION


class MockSensor:
    def __init__(self, name):
        self.name = name

    @property
    def value(self):
        return random.choice([0, 1])


def parse_args():
    script_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description=(
            "Log local sensor context for the Raspberry Pi surveillance prototype. "
            "This supports the broader system demo but does not drive IDS accuracy metrics."
        )
    )
    parser.add_argument(
        "--output-file",
        type=Path,
        default=script_dir / "live_sensor_log.csv",
        help="CSV file used to store sensor readings.",
    )
    parser.add_argument(
        "--interval-seconds",
        type=float,
        default=1.0,
        help="Logging interval in seconds.",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Force mock sensors even on a Raspberry Pi.",
    )
    return parser.parse_args()


def build_sensors(use_mock):
    if use_mock:
        return MockSensor("PIR"), MockSensor("Light")

    try:
        from gpiozero import MotionSensor
    except ImportError:
        print("gpiozero is not available. Falling back to mock sensors.")
        return MockSensor("PIR"), MockSensor("Light")

    # Light-sensor wiring varies a lot between prototypes, so this script keeps
    # the interface simple and uses a mock light sensor unless you replace it.
    return MotionSensor(4), MockSensor("Light")


def main():
    args = parse_args()
    use_mock = args.mock
    pir, light_sensor = build_sensors(use_mock)

    args.output_file.parent.mkdir(parents=True, exist_ok=True)

    print(
        "Starting Sensor Monitor "
        f"({SENSOR_SCRIPT_POSITION}). Logging to {args.output_file}"
    )
    print(
        "Note: sensor logs support the surveillance-node prototype story and "
        "should be reported separately from IDS threat-detection accuracy."
    )

    with args.output_file.open("w", newline="", encoding="utf-8") as file_handle:
        writer = csv.writer(file_handle)
        writer.writerow(["ts", "date", "time", "motion_status", "light_status"])

        try:
            while True:
                now = datetime.now()
                ts = int(time.time())
                date_str = now.strftime("%d-%b-%y")
                time_str = now.strftime("%H:%M:%S")
                motion_status = int(bool(pir.value))
                light_status = "on" if int(bool(light_sensor.value)) == 1 else "off"

                writer.writerow([ts, date_str, time_str, motion_status, light_status])
                file_handle.flush()

                print(
                    f"Logged: {date_str} {time_str} | "
                    f"Motion: {motion_status} | Light: {light_status}"
                )
                time.sleep(args.interval_seconds)

        except KeyboardInterrupt:
            print("\nSensor monitoring stopped.")


if __name__ == "__main__":
    main()