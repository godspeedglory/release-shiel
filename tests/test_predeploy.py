# pylint: disable=missing-function-docstring,redefined-outer-name,unused-argument
"""Tests for pre-deployment security verification."""

import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from security.trust.manifest import create_manifest, save_manifest
from security.trust.predeploy import verify_release


DIGEST = "sha256:" + "a" * 64
IMAGE = f"localhost:5000/release-shield@{DIGEST}"
COMMIT = "b" * 40
PIPELINE = "999001"


@pytest.fixture
def release(tmp_path):
    """Create synthetic release artifacts for unit tests."""
    gate = {
        "release": {
            "image": IMAGE,
            "digest": DIGEST,
            "pipeline_id": PIPELINE,
            "commit_sha": COMMIT,
        },
        "decision": "ALLOWED",
        "deploy_allowed": True,
        "exit_code": 0,
        "violations": [],
        "summary": {
            "critical_vulnerabilities": 0,
            "high_vulnerabilities": 0,
            "opa_violations": 0,
            "blocking_reasons": 0,
        },
    }

    for name in (
        "sbom.json",
        "trivy-report.json",
        "opa-report.json",
    ):
        (tmp_path / name).write_text(
            "{}",
            encoding="utf-8",
        )

    (tmp_path / "gate-decision.json").write_text(
        json.dumps(gate),
        encoding="utf-8",
    )

    manifest = tmp_path / "release-manifest.json"

    save_manifest(
        create_manifest(
            tmp_path,
            DIGEST,
            PIPELINE,
            COMMIT,
        ),
        manifest,
    )

    bundle = tmp_path / "signature.json"
    bundle.write_text("test bundle", encoding="utf-8")

    key = tmp_path / "cosign.pub"
    key.write_text("test key", encoding="utf-8")

    return SimpleNamespace(
        image=IMAGE,
        manifest=manifest,
        bundle=bundle,
        reports_dir=tmp_path,
        public_key=key,
        pipeline_id=PIPELINE,
        commit_sha=COMMIT,
        cosign="cosign",
        allow_http_registry=True,
    )


def update_gate(release, changes):
    """Update synthetic Gate report and regenerate manifest."""
    path = release.reports_dir / "gate-decision.json"
    gate = json.loads(path.read_text(encoding="utf-8"))
    gate.update(changes)

    path.write_text(
        json.dumps(gate),
        encoding="utf-8",
    )

    save_manifest(
        create_manifest(
            release.reports_dir,
            DIGEST,
            PIPELINE,
            COMMIT,
        ),
        release.manifest,
    )


@patch("security.trust.predeploy.run_cosign")
def test_valid_release(mock_cosign, release):
    verify_release(release)
    assert mock_cosign.call_count == 2


@patch("security.trust.predeploy.run_cosign")
def test_blocked_release(mock_cosign, release):
    update_gate(
        release,
        {
            "decision": "BLOCKED",
            "deploy_allowed": False,
            "exit_code": 1,
        },
    )

    with pytest.raises(ValueError, match="Security Gate rejected"):
        verify_release(release)


@patch("security.trust.predeploy.run_cosign")
def test_modified_artifact(mock_cosign, release):
    path = release.reports_dir / "sbom.json"
    path.write_text('{"modified": true}', encoding="utf-8")

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify_release(release)


@patch("security.trust.predeploy.run_cosign")
def test_missing_artifact(mock_cosign, release):
    (release.reports_dir / "sbom.json").unlink()

    with pytest.raises(OSError):
        verify_release(release)


@patch("security.trust.predeploy.run_cosign")
def test_pipeline_mismatch(mock_cosign, release):
    release.pipeline_id = "999002"

    with pytest.raises(ValueError, match="pipeline_id"):
        verify_release(release)


@patch("security.trust.predeploy.run_cosign")
def test_commit_mismatch(mock_cosign, release):
    release.commit_sha = "c" * 40

    with pytest.raises(ValueError, match="commit_sha"):
        verify_release(release)


@patch("security.trust.predeploy.run_cosign")
def test_digest_mismatch(mock_cosign, release):
    release.image = (
        "localhost:5000/release-shield@sha256:" + "d" * 64
    )

    with pytest.raises(ValueError, match="image_digest"):
        verify_release(release)


@patch("security.trust.predeploy.run_cosign")
def test_mutable_image_tag(mock_cosign, release):
    release.image = "localhost:5000/release-shield:latest"

    with pytest.raises(ValueError, match="referenced by digest"):
        verify_release(release)


@patch("security.trust.predeploy.run_cosign")
def test_missing_public_key(mock_cosign, release):
    release.public_key.unlink()

    with pytest.raises(ValueError, match="public key"):
        verify_release(release)


@patch("security.trust.predeploy.run_cosign")
def test_invalid_manifest_signature(mock_cosign, release):
    mock_cosign.side_effect = ValueError(
        "Invalid manifest signature"
    )

    with pytest.raises(ValueError, match="Invalid manifest signature"):
        verify_release(release)


@patch("security.trust.predeploy.run_cosign")
def test_invalid_image_signature(mock_cosign, release):
    mock_cosign.side_effect = [
        None,
        ValueError("Invalid image signature"),
    ]

    with pytest.raises(ValueError, match="Invalid image signature"):
        verify_release(release)


@patch("security.trust.predeploy.run_cosign")
def test_insecure_remote_registry(mock_cosign, release):
    release.image = f"registry.example.com/app@{DIGEST}"

    with pytest.raises(ValueError, match="only for local testing"):
        verify_release(release)


@patch("security.trust.predeploy.run_cosign")
def test_gate_contains_violations(mock_cosign, release):
    update_gate(
        release,
        {"violations": [{"code": "SG-003"}]},
    )

    with pytest.raises(ValueError, match="contains violations"):
        verify_release(release)


@patch("security.trust.predeploy.run_cosign")
def test_gate_invalid_summary(mock_cosign, release):
    update_gate(
        release,
        {
            "summary": {
                "critical_vulnerabilities": 1,
                "high_vulnerabilities": 0,
                "opa_violations": 0,
                "blocking_reasons": 0,
            },
        },
    )

    with pytest.raises(ValueError, match="Invalid Gate summary"):
        verify_release(release)


@patch("security.trust.predeploy.run_cosign")
def test_gate_metadata_mismatch(mock_cosign, release):
    update_gate(
        release,
        {
            "release": {
                "image": IMAGE,
                "digest": DIGEST,
                "pipeline_id": "123",
                "commit_sha": COMMIT,
            },
        },
    )

    with pytest.raises(ValueError, match="Gate metadata mismatch"):
        verify_release(release)
def read_predeploy_report(release):
    """Read the generated predeploy report."""
    path = release.reports_dir / "predeploy-report.json"

    assert path.is_file()

    return json.loads(
        path.read_text(encoding="utf-8")
    )


@patch("security.trust.predeploy.run_cosign")
def test_report_allowed(mock_cosign, release):
    verify_release(release)

    report = read_predeploy_report(release)

    assert report["schema_version"] == "1.0"
    assert report["pipeline_id"] == PIPELINE
    assert report["commit_sha"] == COMMIT
    assert report["image_digest"] == DIGEST
    assert report["security_gate"] == "ALLOWED"
    assert report["predeploy_decision"] == "ALLOWED"
    assert report["deploy_allowed"] is True
    assert report["reasons"] == []

    assert all(
        status == "VERIFIED"
        for status in report["checks"].values()
    )


@patch("security.trust.predeploy.run_cosign")
def test_report_blocked_gate(mock_cosign, release):
    update_gate(
        release,
        {
            "decision": "BLOCKED",
            "deploy_allowed": False,
            "exit_code": 1,
        },
    )

    with pytest.raises(ValueError):
        verify_release(release)

    report = read_predeploy_report(release)

    assert report["security_gate"] == "BLOCKED"
    assert report["predeploy_decision"] == "DENIED"
    assert report["deploy_allowed"] is False

    assert all(
        status == "VERIFIED"
        for status in report["checks"].values()
    )

    assert report["reasons"] == [
        "Security Gate rejected the release"
    ]


@patch("security.trust.predeploy.run_cosign")
def test_report_modified_artifact(mock_cosign, release):
    path = release.reports_dir / "sbom.json"
    path.write_text('{"modified": true}', encoding="utf-8")

    with pytest.raises(ValueError):
        verify_release(release)

    report = read_predeploy_report(release)

    assert report["checks"]["manifest_signature"] == "VERIFIED"
    assert report["checks"]["artifact_integrity"] == "FAILED"
    assert report["checks"]["image_signature"] == "NOT_CHECKED"
    assert report["security_gate"] == "NOT_CHECKED"
    assert report["deploy_allowed"] is False


@patch("security.trust.predeploy.run_cosign")
def test_report_invalid_manifest_signature(mock_cosign, release):
    mock_cosign.side_effect = ValueError(
        "Invalid manifest signature"
    )

    with pytest.raises(ValueError):
        verify_release(release)

    report = read_predeploy_report(release)

    assert report["checks"]["manifest_signature"] == "FAILED"
    assert report["checks"]["artifact_integrity"] == "NOT_CHECKED"
    assert report["checks"]["image_signature"] == "NOT_CHECKED"
    assert report["deploy_allowed"] is False


@patch("security.trust.predeploy.run_cosign")
def test_report_invalid_image_signature(mock_cosign, release):
    mock_cosign.side_effect = [
        None,
        ValueError("Invalid image signature"),
    ]

    with pytest.raises(ValueError):
        verify_release(release)

    report = read_predeploy_report(release)

    assert report["checks"]["manifest_signature"] == "VERIFIED"
    assert report["checks"]["artifact_integrity"] == "VERIFIED"
    assert report["checks"]["image_signature"] == "FAILED"
    assert report["security_gate"] == "NOT_CHECKED"
    assert report["deploy_allowed"] is False


@patch("security.trust.predeploy.run_cosign")
def test_report_pipeline_mismatch(mock_cosign, release):
    release.pipeline_id = "999002"

    with pytest.raises(ValueError):
        verify_release(release)

    report = read_predeploy_report(release)

    assert report["checks"]["pipeline_id"] == "FAILED"
    assert report["checks"]["commit_sha"] == "VERIFIED"
    assert report["checks"]["image_digest"] == "VERIFIED"
    assert report["checks"]["artifact_integrity"] == "VERIFIED"
    assert report["deploy_allowed"] is False


@patch("security.trust.predeploy.run_cosign")
def test_report_commit_mismatch(mock_cosign, release):
    release.commit_sha = "c" * 40

    with pytest.raises(ValueError):
        verify_release(release)

    report = read_predeploy_report(release)

    assert report["checks"]["commit_sha"] == "FAILED"
    assert report["deploy_allowed"] is False


@patch("security.trust.predeploy.run_cosign")
def test_report_digest_mismatch(mock_cosign, release):
    release.image = (
        "localhost:5000/release-shield@sha256:" + "d" * 64
    )

    with pytest.raises(ValueError):
        verify_release(release)

    report = read_predeploy_report(release)

    assert report["checks"]["image_digest"] == "FAILED"
    assert report["deploy_allowed"] is False


@patch("security.trust.predeploy.run_cosign")
def test_report_missing_artifact(mock_cosign, release):
    (release.reports_dir / "sbom.json").unlink()

    with pytest.raises(OSError):
        verify_release(release)

    report = read_predeploy_report(release)

    assert report["checks"]["artifact_integrity"] == "FAILED"
    assert report["predeploy_decision"] == "DENIED"
    assert report["deploy_allowed"] is False
    assert report["reasons"]


@patch("security.trust.predeploy.run_cosign")
def test_report_schema(mock_cosign, release):
    verify_release(release)

    report = read_predeploy_report(release)

    assert set(report) == {
        "schema_version",
        "pipeline_id",
        "commit_sha",
        "image_digest",
        "checks",
        "security_gate",
        "predeploy_decision",
        "deploy_allowed",
        "reasons",
    }

    assert set(report["checks"]) == {
        "image_signature",
        "manifest_signature",
        "artifact_integrity",
        "image_digest",
        "pipeline_id",
        "commit_sha",
    }
