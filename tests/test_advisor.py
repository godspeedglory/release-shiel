"""Tests for Release Shield Advisor recommendations."""

from advisor.recommend import (
    build_report,
    max_version,
    parse_version,
    plural,
)


def sample_trivy_report():
    """Build a synthetic Trivy report with fixed and unfixed findings."""
    return {
        "ArtifactName": "registry/app:1.0",
        "Metadata": {
            "RepoDigests": ["registry/app@sha256:" + "a" * 64],
            "OS": {"Name": "debian 12.15"},
        },
        "Results": [
            {
                "Target": "registry/app:1.0 (debian 12.15)",
                "Class": "os-pkgs",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-0001",
                        "PkgName": "libc6",
                        "InstalledVersion": "2.36-1",
                        "FixedVersion": "2.36-2",
                        "Severity": "HIGH",
                        "Title": "glibc issue",
                        "PrimaryURL": "https://example.invalid/cve-1",
                        "PkgIdentifier": {"PURL": "pkg:deb/debian/libc6@2.36-1"},
                    }
                ],
            },
            {
                "Target": "Python",
                "Class": "lang-pkgs",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2025-0002",
                        "PkgName": "starlette",
                        "InstalledVersion": "0.46.2",
                        "FixedVersion": "0.49.1",
                        "Severity": "HIGH",
                        "Title": "starlette issue",
                        "PrimaryURL": "https://example.invalid/cve-2",
                        "PkgIdentifier": {"PURL": "pkg:pypi/starlette@0.46.2"},
                    },
                    {
                        "VulnerabilityID": "CVE-2025-0003",
                        "PkgName": "starlette",
                        "InstalledVersion": "0.46.2",
                        "FixedVersion": "1.3.1",
                        "Severity": "HIGH",
                        "Title": "starlette second issue",
                        "PrimaryURL": "https://example.invalid/cve-3",
                        "PkgIdentifier": {"PURL": "pkg:pypi/starlette@0.46.2"},
                    },
                    {
                        "VulnerabilityID": "CVE-2025-0004",
                        "PkgName": "legacy",
                        "InstalledVersion": "1.0.0",
                        "FixedVersion": "",
                        "Severity": "MEDIUM",
                        "Title": "no fix available",
                        "PrimaryURL": "https://example.invalid/cve-4",
                        "PkgIdentifier": {"PURL": "pkg:pypi/legacy@1.0.0"},
                    },
                ],
            },
        ],
    }


def test_summary_and_grouping():
    """Advisor counts findings and groups them by package."""
    report = build_report(sample_trivy_report())

    assert report["summary"]["total_vulnerabilities"] == 4
    assert report["summary"]["packages"] == 3
    assert report["summary"]["by_severity"]["HIGH"] == 3
    assert report["summary"]["by_severity"]["MEDIUM"] == 1
    assert report["summary"]["vulnerabilities_with_fix"] == 3
    assert report["summary"]["vulnerabilities_without_fix"] == 1


def test_package_recommendations():
    """Advisor picks the highest fixed version and the right ecosystem."""
    report = build_report(sample_trivy_report())
    packages = {rec["package"]: rec for rec in report["recommendations"]}

    assert packages["libc6"]["fixed_version"] == "2.36-2"
    assert packages["libc6"]["ecosystem"] == "debian"
    assert packages["libc6"]["action"] == "upgrade"

    assert packages["starlette"]["fixed_version"] == "1.3.1"
    assert packages["starlette"]["ecosystem"] == "python"
    assert packages["starlette"]["has_fix"] is True


def test_unfixed_package_gets_mitigation():
    """A package without a fixed version gets mitigation advice."""
    report = build_report(sample_trivy_report())
    packages = {rec["package"]: rec for rec in report["recommendations"]}
    legacy = packages["legacy"]

    assert legacy["has_fix"] is False
    assert legacy["action"] == "mitigate"
    assert legacy["unfixable_vulnerabilities"] == ["CVE-2025-0004"]
    assert "исправленной версии" in legacy["recommendation"]


def test_vulnerability_views_have_required_fields():
    """Each vulnerability exposes fields required by the dashboard."""
    report = build_report(sample_trivy_report())
    required = {
        "vulnerability",
        "package",
        "severity",
        "installed_version",
        "fixed_version",
        "has_fix",
        "recommendation",
    }

    for item in report["vulnerabilities"]:
        assert required.issubset(item)


def test_version_helpers():
    """Version comparison handles multi-digit components."""
    assert parse_version("1.10.0") > parse_version("1.9.0")
    assert max_version(["0.49.1", "1.3.1", "0.46.2"]) == "1.3.1"
    assert plural(1, ("a", "b", "c")) == "a"
    assert plural(2, ("a", "b", "c")) == "b"
    assert plural(5, ("a", "b", "c")) == "c"


def test_report_has_disclaimer():
    """Advisor never promises safety of an update without retesting."""
    report = build_report(sample_trivy_report())
    assert "не гарантируют" in report["disclaimer"]
