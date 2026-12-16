"""Release Shield Guardian — post-release vulnerability monitoring."""

SEVERITY_LEVELS = {
    "UNKNOWN": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def extract_vulnerabilities(report):
    """Extract vulnerabilities from a Trivy JSON report."""
    if not isinstance(report, dict):
        raise ValueError("Invalid Trivy report")

    results = report.get("Results")
    if not isinstance(results, list):
        raise ValueError("Invalid Trivy Results")

    vulnerabilities = {}

    for result in results:
        target = result.get("Target", "")
        for vuln in result.get("Vulnerabilities") or []:
            cve = vuln.get("VulnerabilityID")
            package = vuln.get("PkgName")

            if not cve or not package:
                raise ValueError("Missing vulnerability identity")

            severity = vuln.get("Severity", "UNKNOWN")
            if severity not in SEVERITY_LEVELS:
                raise ValueError("Invalid severity")

            key = (target, package, cve)
            previous = vulnerabilities.get(key)

            if previous is None or (
                SEVERITY_LEVELS[severity] > SEVERITY_LEVELS[previous]
            ):
                vulnerabilities[key] = severity

    return vulnerabilities


def compare_reports(previous_report, current_report):
    """Find new vulnerabilities and changes in severity."""
    previous = extract_vulnerabilities(previous_report)
    current = extract_vulnerabilities(current_report)

    new = []
    changes = []
    warnings = []

    for key, severity in sorted(current.items()):
        target, package, cve = key
        entry = {
            "target": target,
            "package": package,
            "cve": cve,
            "severity": severity,
        }

        old_severity = previous.get(key)

        if old_severity is None:
            new.append(entry)
        elif old_severity != severity:
            changes.append({
                **entry,
                "previous_severity": old_severity,
            })

        dangerous = severity in {"HIGH", "CRITICAL"}
        escalated = (
            old_severity is not None
            and SEVERITY_LEVELS[severity] > SEVERITY_LEVELS[old_severity]
        )

        if dangerous and (old_severity is None or escalated):
            warnings.append(entry)

    return {
        "new_vulnerabilities": new,
        "severity_changes": changes,
        "warnings": warnings,
        "warning_count": len(warnings),
    }