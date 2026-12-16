"""Tests for Guardian scan history."""
import pytest

from security.guardian.history import record_scan

IMAGE = "registry.example/schk/release-shield@sha256:" + "a" * 64


def report(severity=None):
    vulnerabilities = []
    if severity:
        vulnerabilities.append({
            "VulnerabilityID": "CVE-TEST-001",
            "PkgName": "demo",
            "Severity": severity,
        })
    return {
        "Metadata": {"RepoDigests": [IMAGE]},
        "Results": [{"Target": "demo", "Vulnerabilities": vulnerabilities}],
    }


def test_baseline_then_warning_then_ok(tmp_path):
    state = tmp_path / "state"
    output = tmp_path / "output"
    assert record_scan(IMAGE, report(), state, output, "1")["status"] == "BASELINE"
    result = record_scan(IMAGE, report("CRITICAL"), state, output, "2")
    assert result["status"] == "WARNING"
    assert result["warning_count"] == 1
    assert record_scan(IMAGE, report("CRITICAL"), state, output, "3")["status"] == "OK"
    assert len((output / "history.jsonl").read_text(encoding="utf-8").splitlines()) == 3


def test_digest_mismatch(tmp_path):
    invalid = report()
    invalid["Metadata"]["RepoDigests"] = []
    with pytest.raises(ValueError):
        record_scan(IMAGE, invalid, tmp_path / "state", tmp_path / "output", "1")
