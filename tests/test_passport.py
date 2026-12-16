"""Tests for Release Shield release passport generation."""

import json
import hashlib

import pytest

from passport.generate import build_passport, render_pdf


def write_json(path, data):
    """Write a synthetic JSON report."""
    path.write_text(json.dumps(data), encoding="utf-8")


def create_reports(directory):
    """Create a minimal consistent set of pipeline reports."""
    write_json(
        directory / "gate-decision.json",
        {
            "project": "RELEASE SHIELD",
            "team": "SCHK",
            "version": "1.0.0",
            "release": {
                "pipeline_id": "10",
                "commit_sha": "c" * 40,
                "image": "registry/app:" + "c" * 40,
                "digest": "sha256:" + "a" * 64,
            },
            "timestamp": "2026-12-16T12:00:00+00:00",
            "decision": "BLOCKED",
            "deploy_allowed": False,
            "exit_code": 1,
            "violations": [{"code": "SG-004", "message": "High vulnerabilities"}],
        },
    )
    write_json(
        directory / "sbom.json",
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "components": [
                {"name": "fastapi", "version": "0.168.0", "type": "library"},
                {"name": "starlette", "version": "1.10.0", "type": "library"},
            ],
            "dependencies": [
                {"ref": "fastapi", "dependsOn": ["starlette"]},
            ],
        },
    )
    write_json(
        directory / "trivy-report.json",
        {
            "ArtifactName": "registry/app:1.0",
            "Metadata": {"RepoDigests": ["registry/app@sha256:" + "a" * 64]},
            "Results": [
                {
                    "Target": "Python",
                    "Class": "lang-pkgs",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2025-62727",
                            "PkgName": "starlette",
                            "InstalledVersion": "0.46.2",
                            "FixedVersion": "0.49.1",
                            "Severity": "HIGH",
                            "Title": "starlette issue",
                            "PrimaryURL": "https://example.invalid/cve",
                            "PkgIdentifier": {"PURL": "pkg:pypi/starlette@0.46.2"},
                        }
                    ],
                }
            ],
        },
    )
    write_json(
        directory / "opa-report.json",
        {"allow": True, "violations": [], "warnings": []},
    )
    write_json(
        directory / "predeploy-report.json",
        {
            "schema_version": "1.0",
            "pipeline_id": "10",
            "commit_sha": "c" * 40,
            "image_digest": "sha256:" + "a" * 64,
            "checks": {
                "image_signature": "VERIFIED",
                "manifest_signature": "VERIFIED",
                "artifact_integrity": "FAILED",
                "image_digest": "VERIFIED",
                "pipeline_id": "VERIFIED",
                "commit_sha": "VERIFIED",
            },
            "security_gate": "BLOCKED",
            "predeploy_decision": "DENIED",
            "deploy_allowed": False,
            "reasons": ["Security Gate rejected the release"],
        },
    )


def test_passport_summary(tmp_path):
    """Passport combines gate, SBOM, Trivy, OPA and Trust reports."""
    create_reports(tmp_path)
    passport = build_passport(tmp_path)

    assert passport["project"] == "RELEASE SHIELD"
    assert passport["release"]["pipeline_id"] == "10"
    assert passport["release"]["digest"] == "sha256:" + "a" * 64
    assert passport["decision"]["status"] == "BLOCKED"
    assert passport["sbom"]["components"] == 2
    assert passport["sbom"]["edges"] == 1
    assert passport["trivy"]["by_severity"]["HIGH"] == 1
    assert passport["opa"]["allow"] is True
    assert passport["trust"]["checks"]["image_signature"] == "VERIFIED"
    assert passport["trust"]["predeploy_decision"] == "DENIED"
    assert passport["recommendations"][0]["package"] == "starlette"
    assert any("Security Gate rejected" in item
               for item in passport["decision"]["blocking_reasons"])


def test_passport_has_artifact_checksums(tmp_path):
    """Passport includes SHA-256 for every source report."""
    create_reports(tmp_path)
    passport = build_passport(tmp_path)
    artifacts = {item["name"]: item["sha256"] for item in passport["artifacts"]}
    expected = hashlib.sha256(
        (tmp_path / "sbom.json").read_bytes()
    ).hexdigest()

    assert artifacts["sbom.json"] == expected
    assert "gate-decision.json" in artifacts


def test_passport_requires_gate(tmp_path):
    """Without gate-decision.json the passport cannot be built."""
    with pytest.raises(ValueError, match="gate-decision.json"):
        build_passport(tmp_path)


def test_passport_pdf(tmp_path):
    """PDF passport is generated and starts with a valid PDF header."""
    pytest.importorskip("reportlab")
    create_reports(tmp_path)
    passport = build_passport(tmp_path)
    output = render_pdf(passport, tmp_path / "passport.pdf")

    data = output.read_bytes()
    assert data.startswith(b"%PDF")
    assert len(data) > 3000
