"""Pipeline anomaly detector (Lab 4, Task 2).

Compares each pipeline run in a CSV file with a baseline of normal behaviour and prints
an alert, with a severity, for every deviation. An alert is a signal to investigate,
not proof of an attack.

Usage:
    python security/anomaly_detector.py                      # handout defaults
    python security/anomaly_detector.py --baseline 15        # Step 7.5 experiment
    python security/anomaly_detector.py --multiplier 1       # Scenario D
    python security/anomaly_detector.py --fail-on HIGH       # make HIGH alerts fail the job
"""

import argparse
import csv
import ipaddress
import json
import os
import sys

BASELINE_DURATION = 4          # minutes
MAX_DURATION_MULTIPLIER = 2    # alert above 2x baseline
HIGH_DURATION_MULTIPLIER = 3   # challenge: more than 3x baseline is HIGH
MAX_SECRETS = 1
BUSINESS_HOURS = (9, 17)       # 09:00 to 16:59

INTERNAL_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def is_internal(ip):
    address = ipaddress.ip_address(ip)
    return any(address in network for network in INTERNAL_NETWORKS)


def check_build(row, baseline=BASELINE_DURATION, multiplier=MAX_DURATION_MULTIPLIER):
    """Return the alerts for one pipeline run as dicts: build_id, severity, message."""
    build_id = row["build_id"]
    duration = float(row["duration_minutes"])
    secrets = int(row["secrets_read"])
    hour = int(row["time"].split(":")[0])
    source_ip = row["source_ip"]

    alerts = []

    def alert(severity, message):
        alerts.append({"build_id": build_id, "severity": severity, "message": message})

    if duration > baseline * HIGH_DURATION_MULTIPLIER:
        alert("HIGH", f"Unusually long build ({duration:g} min, more than "
                      f"{HIGH_DURATION_MULTIPLIER}x the {baseline:g} min baseline)")
    elif duration > baseline * multiplier:
        alert("MEDIUM", f"Unusually long build ({duration:g} min, more than "
                        f"{multiplier:g}x the {baseline:g} min baseline)")

    if hour < BUSINESS_HOURS[0] or hour >= BUSINESS_HOURS[1]:
        alert("LOW", f"Execution outside normal hours ({row['time']})")

    if not is_internal(source_ip):
        alert("MEDIUM", f"External source IP ({source_ip})")

    if secrets > MAX_SECRETS:
        alert("HIGH", f"Unusual secrets access ({secrets} secrets, normal is 0-{MAX_SECRETS})")

    return alerts


def detect_anomalies(filename, baseline=BASELINE_DURATION, multiplier=MAX_DURATION_MULTIPLIER):
    alerts = []
    with open(filename, newline="") as file:
        for row in csv.DictReader(file):
            alerts.extend(check_build(row, baseline, multiplier))
    return alerts


def main(argv=None):
    parser = argparse.ArgumentParser(description="Detect unusual pipeline runs.")
    parser.add_argument("events", nargs="?", default="data/pipeline_events.csv")
    parser.add_argument("--baseline", type=float, default=BASELINE_DURATION,
                        help="normal build time in minutes (default %(default)s)")
    parser.add_argument("--multiplier", type=float, default=MAX_DURATION_MULTIPLIER,
                        help="alert when a build takes more than this many times the baseline")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                        help="exit 1 if any alert is at or above this severity (default: never)")
    parser.add_argument("--json", help="also write the alerts to this JSON file")
    args = parser.parse_args(argv)

    findings = detect_anomalies(args.events, args.baseline, args.multiplier)

    print("\nSECURITY ANOMALY REPORT\n")
    if not findings:
        print("No anomalies detected")
    for finding in findings:
        print(f"[ALERT] [{finding['severity']}] Build {finding['build_id']}: {finding['message']}")
        if os.environ.get("GITHUB_ACTIONS") == "true":
            # Shows the alert as an annotation on the workflow run.
            print(f"::warning title=Anomaly ({finding['severity']})::"
                  f"Build {finding['build_id']}: {finding['message']}")
    print("\nTotal alerts:", len(findings))

    if args.json:
        os.makedirs(os.path.dirname(args.json) or ".", exist_ok=True)
        with open(args.json, "w") as out:
            json.dump(findings, out, indent=2)

    if args.fail_on:
        limit = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f["severity"]] >= limit for f in findings):
            print(f"\nDecision: FAIL (alerts at or above {args.fail_on})")
            return 1
    print("\nDecision: " + ("INVESTIGATE" if findings else "PASS"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
