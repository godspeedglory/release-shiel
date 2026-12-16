"""Tests for Release Shield Guardian."""

import pytest

from security.guardian.guardian import compare_reports


def make_report(vulnerabilities):
    return {
        "Results": [{
            "Target": "test-image",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": cve,
                    "PkgName": "test-package",
                    "Severity": severity,
                }
                for cve, severity in vulnerabilities
            ],
        }]
    }


@pytest.mark.parametrize("severity", ["HIGH", "CRITICAL"])
def test_new_dangerous_vulnerability(severity):
    previous = make_report([])
    current = make_report([("CVE-TEST-001", severity)])

    result = compare_reports(previous, current)

    assert len(result["new_vulnerabilities"]) == 1
    assert result["warning_count"] == 1
    assert result["warnings"][0]["severity"] == severity


def test_severity_increase():
    previous = make_report([("CVE-TEST-002", "MEDIUM")])
    current = make_report([("CVE-TEST-002", "HIGH")])

    result = compare_reports(previous, current)

    assert len(result["severity_changes"]) == 1
    assert result["warning_count"] == 1


def test_unchanged_vulnerability():
    report = make_report([("CVE-TEST-003", "HIGH")])

    result = compare_reports(report, report)

    assert result["warning_count"] == 0
    assert result["new_vulnerabilities"] == []


def test_severity_decrease():
    previous = make_report([("CVE-TEST-004", "HIGH")])
    current = make_report([("CVE-TEST-004", "MEDIUM")])

    result = compare_reports(previous, current)

    assert len(result["severity_changes"]) == 1
    assert result["warning_count"] == 0


def test_invalid_report():
    with pytest.raises(ValueError):
        compare_reports({}, make_report([]))