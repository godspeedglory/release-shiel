"""RELEASE SHIELD — Security Gate."""

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = Path(__file__).with_name("config.json")


def load_json(path):
    """Load a JSON report."""
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def add_violation(violations, code, message):
    """Register a security violation."""
    violations.append({
        "code": code,
        "message": message
    })


def check_sbom(report, violations):
    """Validate the CycloneDX SBOM structure."""
    if (
        not isinstance(report, dict)
        or report.get("bomFormat") != "CycloneDX"
        or not isinstance(report.get("components"), list)
        or not report["components"]
    ):
        add_violation(
            violations,
            "SG-007",
            "Invalid or empty CycloneDX SBOM"
        )


def check_trivy(report, config, violations):
    """Check container vulnerabilities."""
    critical = 0
    high = 0

    if (
        not isinstance(report, dict)
        or not isinstance(report.get("Results"), list)
        or not report["Results"]
    ):
        add_violation(
            violations,
            "SG-007",
            "Invalid Trivy report"
        )
        return critical, high

    for result in report["Results"]:
        if not isinstance(result, dict):
            add_violation(
                violations, "SG-007",
                "Invalid Trivy result"
            )
            continue

        vulnerabilities = result.get("Vulnerabilities")

        if vulnerabilities is None:
            continue

        if not isinstance(vulnerabilities, list):
            add_violation(
                violations, "SG-007",
                "Invalid vulnerability list"
            )
            continue

        for vulnerability in vulnerabilities:
            if (
                not isinstance(vulnerability, dict)
                or vulnerability.get("Severity") not in {
                    "UNKNOWN", "LOW", "MEDIUM",
                    "HIGH", "CRITICAL"
                }
            ):
                add_violation(
                    violations, "SG-007",
                    "Invalid vulnerability record"
                )
                continue

            severity = vulnerability["Severity"]

            if severity == "CRITICAL":
                critical += 1
            elif severity == "HIGH":
                high += 1

    policy = config["vulnerability_policy"]

    if critical > policy["max_critical"]:
        add_violation(
            violations,
            "SG-003",
            f"Critical vulnerabilities detected: {critical}"
        )

    if high > policy["max_high"]:
        add_violation(
            violations,
            "SG-004",
            f"High vulnerabilities detected: {high}"
        )

    return critical, high


def check_opa(report, config, violations):
    """Check normalized OPA policy results."""
    if (
        not isinstance(report, dict)
        or not isinstance(report.get("violations"), list)
        or not isinstance(report.get("allow"), bool)
    ):
        add_violation(
            violations,
            "SG-007",
            "Invalid OPA report"
        )
        return None

    policy_violations = report["violations"]
    limit = config["opa_policy"]["max_violations"]

    if not report["allow"] or len(policy_violations) > limit:
        add_violation(
            violations,
            "SG-006",
            "OPA policy rejected the release"
        )

    return len(policy_violations)


def main():
    """Evaluate the release admission decision."""
    config = load_json(CONFIG_PATH)

    violations = []
    reports = {}

    missing_codes = {
        "sbom": "SG-001",
        "trivy": "SG-002",
        "opa": "SG-005"
    }

    print("=" * 55)
    print("              RELEASE SHIELD")
    print("              SECURITY GATE")
    print("                 SCHK")
    print("=" * 55)

    for name in ("sbom", "trivy", "opa"):
        relative_path = config["required_reports"][name]
        path = ROOT / relative_path

        if not path.is_file():
            add_violation(
                violations,
                missing_codes[name],
                f"Required report missing: {relative_path}"
            )
            print(f"[FAIL] {name.upper()}: report missing")
            continue

        try:
            reports[name] = load_json(path)
            print(f"[OK] {name.upper()}: report loaded")

        except (OSError, ValueError):
            add_violation(
                violations,
                "SG-007",
                f"Unable to read report: {relative_path}"
            )
            print(f"[FAIL] {name.upper()}: invalid report")

    critical = None
    high = None
    opa_violations = None

    if "sbom" in reports:
        check_sbom(reports["sbom"], violations)

    if "trivy" in reports:
        critical, high = check_trivy(
            reports["trivy"], config, violations
        )

    if "opa" in reports:
        opa_violations = check_opa(
            reports["opa"], config, violations
        )

    allowed = not violations

    decision = {
        "project": config["project"],
        "team": config["team"],
        "version": config["version"],
        "release": {
            "commit_sha": os.getenv("CI_COMMIT_SHA"),
            "pipeline_id": os.getenv("CI_PIPELINE_ID"),
            "image": os.getenv("DOCKER_IMAGE_PROD")
        },
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "decision": "ALLOWED" if allowed else "BLOCKED",
        "deploy_allowed": allowed,
        "summary": {
            "critical_vulnerabilities": critical,
            "high_vulnerabilities": high,
            "opa_violations": opa_violations,
            "blocking_reasons": len(violations)
        },
        "violations": violations,
        "exit_code": 0 if allowed else 1
    }

    output_path = ROOT / config["output"]
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(decision, file, indent=4, ensure_ascii=False)

    print("-" * 55)

    if allowed:
        print("[PASS] RELEASE ALLOWED")
        print("Deployment permitted by security policy.")
    else:
        print("[FAIL] RELEASE BLOCKED")

        for violation in violations:
            print(
                f"  {violation['code']}: "
                f"{violation['message']}"
            )

        print("Deployment is prohibited.")

    print(f"Decision report: {output_path}")
    print("=" * 55)

    return decision["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
