"""Tests for the anomaly detector and the triage scoring."""

from security.anomaly_detector import check_build, detect_anomalies, main as anomaly_main
from security.triage import calculate_priority, classify, prioritise

NORMAL = {"build_id": "1", "time": "10:00", "source_ip": "10.0.0.10",
          "duration_minutes": "4", "secrets_read": "1"}


def run(**changes):
    return check_build({**NORMAL, **changes})


def test_normal_build_has_no_alerts():
    assert run() == []


def test_sample_data_flags_only_build_105():
    alerts = detect_anomalies("data/pipeline_events.csv")
    assert len(alerts) == 4
    assert {a["build_id"] for a in alerts} == {"105"}


def test_severities_for_build_105():
    alerts = run(time="02:00", source_ip="203.0.113.10", duration_minutes="24", secrets_read="14")
    assert sorted(a["severity"] for a in alerts) == ["HIGH", "HIGH", "LOW", "MEDIUM"]


def test_duration_tiers():
    assert run(duration_minutes="8") == []                       # exactly 2x: not above
    assert run(duration_minutes="9")[0]["severity"] == "MEDIUM"  # above 2x
    assert run(duration_minutes="13")[0]["severity"] == "HIGH"   # above 3x


def test_business_hours_edges():
    assert run(time="09:00") == []
    assert run(time="16:59") == []
    assert run(time="17:00")[0]["message"].startswith("Execution outside normal hours")


def test_private_ranges_are_internal():
    for ip in ["10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1"]:
        assert run(source_ip=ip) == []
    assert run(source_ip="172.32.0.1")[0]["message"].startswith("External source IP")


def test_threshold_experiments():
    # Step 7.5: baseline 15 -> build 105 (24 min) is no longer "long"
    assert len(detect_anomalies("data/pipeline_events.csv", baseline=15)) == 3
    # Scenario D: multiplier 1 -> build 102 (5 min) is flagged too
    alerts = detect_anomalies("data/pipeline_events.csv", multiplier=1)
    assert {a["build_id"] for a in alerts} == {"102", "105"}


def test_fail_on_is_opt_in():
    assert anomaly_main([]) == 0
    assert anomaly_main(["--fail-on", "HIGH"]) == 1


def test_triage_scores_match_the_handout_formula():
    results = {r["id"]: r for r in prioritise(__import__("json").load(open("data/findings.json")))}
    assert (results["CVE-DEMO-001"]["score"], results["CVE-DEMO-001"]["priority"]) == (105, "CRITICAL")
    # The handout's expected output says 75 and 30 (MEDIUM); the formula gives 60 and 25.
    assert (results["CVE-DEMO-003"]["score"], results["CVE-DEMO-003"]["priority"]) == (60, "HIGH")
    assert (results["CVE-DEMO-002"]["score"], results["CVE-DEMO-002"]["priority"]) == (25, "LOW")


def test_classify_boundaries():
    assert [classify(s) for s in (75, 74, 55, 54, 35, 34)] == [
        "CRITICAL", "HIGH", "HIGH", "MEDIUM", "MEDIUM", "LOW"]


def test_context_outranks_cvss_alone():
    low_cvss_exploited = {"cvss": 7.0, "epss": 0.9, "kev": True, "reachable": True,
                          "internet_facing": True, "sensitive_data": True, "fix_available": True}
    high_cvss_unreachable = {"cvss": 9.8, "epss": 0.01, "kev": False, "reachable": False,
                             "internet_facing": False, "sensitive_data": False, "fix_available": True}
    assert calculate_priority(low_cvss_exploited) > calculate_priority(high_cvss_unreachable)
