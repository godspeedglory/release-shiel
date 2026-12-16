"""Automated tests for RELEASE SHIELD Security Gate."""

import json

import pytest

from security.gate import security_gate as gate


IMAGE_DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64
IMAGE_NAME = "localhost:5050/schk/release-shield"


@pytest.fixture(name="reports_dir")
def fixture_reports_dir(tmp_path, monkeypatch):
    """Create an isolated environment for security reports."""

    monkeypatch.setattr(gate, "ROOT", tmp_path)

    monkeypatch.setenv("IMAGE_DIGEST", IMAGE_DIGEST)
    monkeypatch.setenv("CI_COMMIT_SHA", "test-commit")
    monkeypatch.setenv("CI_PIPELINE_ID", "100")
    monkeypatch.setenv(
        "DOCKER_IMAGE_PROD",
        f"{IMAGE_NAME}:test-commit"
    )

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


def read_report(directory, filename):
    """Read a synthetic JSON report."""

    return json.loads(
        (directory / filename).read_text(
            encoding="utf-8"
        )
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
            "metadata": {
                "properties": [
                    {
                        "name": "release-shield:image_digest",
                        "value": IMAGE_DIGEST
                    }
                ]
            },
            "components": [
                {
                    "bom-ref": "fastapi",
                    "name": "fastapi",
                    "version": "0.168.0"
                },
                {
                    "bom-ref": "starlette",
                    "name": "starlette",
                    "version": "1.10.0"
                }
            ],
            "dependencies": [
                {
                    "ref": "fastapi",
                    "dependsOn": ["starlette"]
                },
                {
                    "ref": "starlette",
                    "dependsOn": []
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
            "Metadata": {
                "RepoDigests": [
                    f"{IMAGE_NAME}@{IMAGE_DIGEST}"
                ]
            },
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
            "image_digest": IMAGE_DIGEST,
            "allow": opa_allow,
            "violations": [] if opa_allow else [
                "Container runs as root"
            ]
        }
    )


def assert_blocked(reports_dir, expected_code):
    """Verify that the release was blocked for the expected reason."""

    assert gate.main() == 1

    report = read_report(
        reports_dir,
        "gate-decision.json"
    )

    assert report["decision"] == "BLOCKED"
    assert report["deploy_allowed"] is False
    assert report["exit_code"] == 1

    codes = [
        violation["code"]
        for violation in report["violations"]
    ]

    assert expected_code in codes


# ==========================================
# EXISTING SECURITY TESTS
# ==========================================

def test_safe_release(reports_dir):
    """Allow a release without security violations."""

    create_reports(reports_dir)

    assert gate.main() == 0

    report = read_report(
        reports_dir,
        "gate-decision.json"
    )

    assert report["decision"] == "ALLOWED"
    assert report["deploy_allowed"] is True
    assert report["release"]["digest"] == IMAGE_DIGEST
    assert report["summary"]["blocking_reasons"] == 0


def test_critical_vulnerability(reports_dir):
    """Block critical vulnerabilities."""

    create_reports(reports_dir, severity="CRITICAL")

    assert_blocked(reports_dir, "SG-003")


def test_high_vulnerability(reports_dir):
    """Block high vulnerabilities."""

    create_reports(reports_dir, severity="HIGH")

    assert_blocked(reports_dir, "SG-004")


def test_medium_vulnerability(reports_dir):
    """Allow medium vulnerabilities under current policy."""

    create_reports(reports_dir, severity="MEDIUM")

    assert gate.main() == 0


def test_opa_violation(reports_dir):
    """Block releases rejected by OPA."""

    create_reports(reports_dir, opa_allow=False)

    assert_blocked(reports_dir, "SG-006")


def test_missing_reports(reports_dir):
    """Block releases without mandatory reports."""

    assert_blocked(reports_dir, "SG-001")


def test_invalid_sbom(reports_dir):
    """Block releases with an invalid SBOM."""

    create_reports(reports_dir)

    write_report(
        reports_dir,
        "sbom.json",
        {}
    )

    assert_blocked(reports_dir, "SG-007")


def test_corrupted_json(reports_dir):
    """Block releases with corrupted JSON reports."""

    create_reports(reports_dir)

    path = reports_dir / "trivy-report.json"

    path.write_text(
        "INVALID JSON",
        encoding="utf-8"
    )

    assert_blocked(reports_dir, "SG-007")


def test_invalid_trivy_report(reports_dir):
    """Block releases with an invalid Trivy report."""

    create_reports(reports_dir)

    write_report(
        reports_dir,
        "trivy-report.json",
        {}
    )

    assert_blocked(reports_dir, "SG-007")


def test_invalid_opa_report(reports_dir):
    """Block releases with an invalid OPA report."""

    create_reports(reports_dir)

    write_report(
        reports_dir,
        "opa-report.json",
        {}
    )

    assert_blocked(reports_dir, "SG-007")


# ==========================================
# IMAGE DIGEST VALIDATION TESTS
# ==========================================

def test_missing_sbom_digest(reports_dir):
    """Block releases without an SBOM image digest."""

    create_reports(reports_dir)

    report = read_report(reports_dir, "sbom.json")
    report["metadata"]["properties"] = []

    write_report(reports_dir, "sbom.json", report)

    assert_blocked(reports_dir, "SG-008")


def test_missing_trivy_digest(reports_dir):
    """Block releases without a Trivy image digest."""

    create_reports(reports_dir)

    report = read_report(
        reports_dir,
        "trivy-report.json"
    )

    report["Metadata"]["RepoDigests"] = []

    write_report(
        reports_dir,
        "trivy-report.json",
        report
    )

    assert_blocked(reports_dir, "SG-008")


def test_missing_opa_digest(reports_dir):
    """Block releases without an OPA image digest."""

    create_reports(reports_dir)

    report = read_report(
        reports_dir,
        "opa-report.json"
    )

    del report["image_digest"]

    write_report(
        reports_dir,
        "opa-report.json",
        report
    )

    assert_blocked(reports_dir, "SG-008")


def test_report_digest_mismatch(reports_dir):
    """Block reports referring to different images."""

    create_reports(reports_dir)

    report = read_report(
        reports_dir,
        "opa-report.json"
    )

    report["image_digest"] = OTHER_DIGEST

    write_report(
        reports_dir,
        "opa-report.json",
        report
    )

    assert_blocked(reports_dir, "SG-008")


def test_invalid_digest_format(reports_dir):
    """Block invalid SHA-256 image digests."""

    create_reports(reports_dir)

    report = read_report(
        reports_dir,
        "opa-report.json"
    )

    report["image_digest"] = "sha256:invalid"

    write_report(
        reports_dir,
        "opa-report.json",
        report
    )

    assert_blocked(reports_dir, "SG-008")


def test_missing_build_digest(reports_dir, monkeypatch):
    """Block releases without a digest from BUILD."""

    create_reports(reports_dir)

    monkeypatch.delenv(
        "IMAGE_DIGEST",
        raising=False
    )

    assert_blocked(reports_dir, "SG-008")


def test_build_digest_mismatch(reports_dir, monkeypatch):
    """Block reports that do not match the built image."""

    create_reports(reports_dir)

    monkeypatch.setenv(
        "IMAGE_DIGEST",
        OTHER_DIGEST
    )

    assert_blocked(reports_dir, "SG-008")


def test_multiple_trivy_digests(reports_dir):
    """Block ambiguous Trivy image digests."""

    create_reports(reports_dir)

    report = read_report(
        reports_dir,
        "trivy-report.json"
    )

    report["Metadata"]["RepoDigests"].append(
        f"{IMAGE_NAME}@{OTHER_DIGEST}"
    )

    write_report(
        reports_dir,
        "trivy-report.json",
        report
    )

    assert_blocked(reports_dir, "SG-008")


def test_duplicate_sbom_digest(reports_dir):
    """Block ambiguous SBOM image digest properties."""

    create_reports(reports_dir)

    report = read_report(
        reports_dir,
        "sbom.json"
    )

    report["metadata"]["properties"].append({
        "name": "release-shield:image_digest",
        "value": OTHER_DIGEST
    })

    write_report(
        reports_dir,
        "sbom.json",
        report
    )

    assert_blocked(reports_dir, "SG-008")


def test_missing_dependency_graph(reports_dir):
    """Block releases without an SBOM dependency graph."""

    create_reports(reports_dir)

    report = read_report(reports_dir, "sbom.json")
    del report["dependencies"]

    write_report(reports_dir, "sbom.json", report)

    assert_blocked(reports_dir, "SG-009")
@pytest.mark.parametrize(
    "filename",
    [
        "sbom.json",
        "trivy-report.json",
        "opa-report.json",
    ],
)
@pytest.mark.parametrize(
    "invalid_json",
    [
        '{"allow": false, "allow": true}',
        '{"value": NaN}',
        '{"value": Infinity}',
        '{"value": -Infinity}',
    ],
    ids=[
        "duplicate_keys",
        "nan",
        "infinity",
        "negative_infinity",
    ],
)
def test_strict_json_validation(
    reports_dir,
    filename,
    invalid_json,
):
    """Reject malformed security reports."""

    create_reports(reports_dir)

    (reports_dir / filename).write_text(
        invalid_json,
        encoding="utf-8",
    )

    assert gate.main() == 1

    report = read_report(
        reports_dir,
        "gate-decision.json",
    )

    assert report["decision"] == "BLOCKED"
    assert report["deploy_allowed"] is False
    assert report["exit_code"] == 1
@pytest.mark.parametrize(
    "severity",
    [
        [],
        {},
        None,
        123,
        True,
        "INVALID",
    ],
    ids=[
        "list",
        "object",
        "null",
        "number",
        "boolean",
        "unknown_value",
    ],
)
def test_invalid_vulnerability_severity(
    reports_dir,
    severity,
):
    """Reject invalid vulnerability severity values."""

    create_reports(reports_dir)

    report = read_report(
        reports_dir,
        "trivy-report.json",
    )

    report["Results"][0]["Vulnerabilities"] = [
        {
            "VulnerabilityID": "TEST-INVALID",
            "Severity": severity,
        }
    ]

    write_report(
        reports_dir,
        "trivy-report.json",
        report,
    )

    assert_blocked(reports_dir, "SG-007")
