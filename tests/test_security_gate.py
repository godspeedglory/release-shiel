"""Automated tests for RELEASE SHIELD Security Gate."""

import json

import pytest

from security.gate import security_gate as gate


@pytest.fixture(name="reports_dir")
def fixture_reports_dir(tmp_path, monkeypatch):
    """Create an isolated environment for security reports."""

    monkeypatch.setattr(gate, "ROOT", tmp_path)

    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()

    return artifacts


def write_report(directory, filename, data):
    """Write a synthetic JSON report."""

    path = directory / filename

    path.write_text(
        json.dumps(data),
        encoding="utf-8"
    )


def create_reports(
    directory,
    severity=None,
    opa_allow=True
):
    """Create synthetic reports for testing."""

    write_report(
        directory,
        "sbom.json",
        {
            "bomFormat": "CycloneDX",
            "components": [
                {
                    "name": "fastapi",
                    "version": "0.115.11"
                }
            ]
        }
    )

    vulnerabilities = []

    if severity:
        vulnerabilities.append({
            "VulnerabilityID": "TEST-VULNERABILITY",
            "Severity": severity
        })

    write_report(
        directory,
        "trivy-report.json",
        {
            "Results": [
                {
                    "Target": "test-image",
                    "Vulnerabilities": vulnerabilities
                }
            ]
        }
    )

    write_report(
        directory,
        "opa-report.json",
        {
            "allow": opa_allow,
            "violations": [] if opa_allow else [
                "Container runs as root"
            ]
        }
    )


def test_safe_release(reports_dir):
    """Allow a release without security violations."""

    create_reports(reports_dir)

    assert gate.main() == 0


def test_critical_vulnerability(reports_dir):
    """Block critical vulnerabilities."""

    create_reports(reports_dir, severity="CRITICAL")

    assert gate.main() == 1


def test_high_vulnerability(reports_dir):
    """Block high vulnerabilities."""

    create_reports(reports_dir, severity="HIGH")

    assert gate.main() == 1


def test_medium_vulnerability(reports_dir):
    """Allow medium vulnerabilities under current policy."""

    create_reports(reports_dir, severity="MEDIUM")

    assert gate.main() == 0


def test_opa_violation(reports_dir):
    """Block releases rejected by OPA."""

    create_reports(reports_dir, opa_allow=False)

    assert gate.main() == 1


@pytest.mark.usefixtures("reports_dir")
def test_missing_reports():
    """Block releases without mandatory reports."""

    assert gate.main() == 1


def test_invalid_sbom(reports_dir):
    """Block releases with an invalid SBOM."""

    create_reports(reports_dir)

    write_report(
        reports_dir,
        "sbom.json",
        {}
    )

    assert gate.main() == 1


def test_corrupted_json(reports_dir):
    """Block releases with corrupted JSON reports."""

    create_reports(reports_dir)

    path = reports_dir / "trivy-report.json"

    path.write_text(
        "INVALID JSON",
        encoding="utf-8"
    )

    assert gate.main() == 1


def test_invalid_trivy_report(reports_dir):
    """Block releases with an invalid Trivy report."""

    create_reports(reports_dir)

    write_report(
        reports_dir,
        "trivy-report.json",
        {}
    )

    assert gate.main() == 1


def test_invalid_opa_report(reports_dir):
    """Block releases with an invalid OPA report."""

    create_reports(reports_dir)

    write_report(
        reports_dir,
        "opa-report.json",
        {}
    )

    assert gate.main() == 1
