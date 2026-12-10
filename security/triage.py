"""Vulnerability prioritisation: severity plus context (Lab 4, Task 3).

The scoring is the handout's, unchanged. It is a teaching model, not an industry formula.

Usage:
    python security/triage.py [findings.json] [--json reports/triage.json]
"""

import argparse
import json
import os


def calculate_priority(finding):
    score = 0

    # Severity
    if finding["cvss"] >= 9.0:
        score += 30
    elif finding["cvss"] >= 7.0:
        score += 20
    elif finding["cvss"] >= 4.0:
        score += 10

    # Exploitation likelihood
    if finding["kev"]:
        score += 25
    if finding["epss"] >= 0.70:
        score += 15
    elif finding["epss"] >= 0.40:
        score += 10

    # Reachability
    if finding["reachable"]:
        score += 10

    # Exposure
    if finding["internet_facing"]:
        score += 10

    # Sensitive data
    if finding["sensitive_data"]:
        score += 10

    # Remediation availability
    if finding["fix_available"]:
        score += 5

    return score


def classify(score):
    if score >= 75:
        return "CRITICAL"
    elif score >= 55:
        return "HIGH"
    elif score >= 35:
        return "MEDIUM"
    return "LOW"


def prioritise(findings):
    results = []
    for finding in findings:
        score = calculate_priority(finding)
        results.append({
            "id": finding["id"],
            "package": finding["package"],
            "score": score,
            "priority": classify(score),
        })
    results.sort(key=lambda x: x["score"], reverse=True)
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description="Prioritise vulnerability findings.")
    parser.add_argument("findings", nargs="?", default="data/findings.json")
    parser.add_argument("--json", help="also write the ranked results to this JSON file")
    args = parser.parse_args(argv)

    with open(args.findings) as file:
        results = prioritise(json.load(file))

    print("\nVULNERABILITY PRIORITIZATION\n")
    for result in results:
        print(result["id"], "|", result["package"], "|", result["priority"],
              "| Score:", result["score"])

    if args.json:
        os.makedirs(os.path.dirname(args.json) or ".", exist_ok=True)
        with open(args.json, "w") as out:
            json.dump(results, out, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
