"""Release Shield pre-deployment security verification."""

import argparse
import json
import re
import subprocess
import tempfile
import shutil
from pathlib import Path

from security.trust.manifest import REQUIRED_ARTIFACTS
from security.trust.verify import (
    verify_manifest,
    reject_duplicate_keys,
)


def create_report(args):
    """Create the initial predeploy report."""
    return {
        "schema_version": "1.0",
        "pipeline_id": str(args.pipeline_id),
        "commit_sha": args.commit_sha,
        "image_digest": None,
        "checks": {
            "image_signature": "NOT_CHECKED",
            "manifest_signature": "NOT_CHECKED",
            "artifact_integrity": "NOT_CHECKED",
            "image_digest": "NOT_CHECKED",
            "pipeline_id": "NOT_CHECKED",
            "commit_sha": "NOT_CHECKED",
        },
        "security_gate": "NOT_CHECKED",
        "predeploy_decision": "DENIED",
        "deploy_allowed": False,
        "reasons": [],
    }


def save_report(report, reports_dir):
    """Save the machine-readable predeploy report."""
    directory = Path(reports_dir)
    directory.mkdir(parents=True, exist_ok=True)

    path = directory / "predeploy-report.json"

    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=directory,
        prefix=".predeploy-",
        suffix=".tmp",
        delete=False,
    ) as file:
        temporary_path = Path(file.name)

        try:
            json.dump(
                report,
                file,
                ensure_ascii=False,
                indent=2,
            )
            file.write("\n")
        except Exception:
            file.close()
            temporary_path.unlink(missing_ok=True)
            raise

    try:
        temporary_path.replace(path)
    finally:
        temporary_path.unlink(missing_ok=True)

    print(f"[INFO] Predeploy report saved: {path}")


def run_cosign(executable, arguments):
    """Execute Cosign and reject unsuccessful verification."""
    result = subprocess.run(
        [str(executable), *arguments],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
    )

    if result.returncode != 0:
        raise ValueError(
            f"Cosign verification failed: {result.stderr.strip()}"
        )


def reject_constant(value):
    """Reject invalid JSON constants."""
    raise ValueError(f"Invalid JSON constant: {value}")


def verify_gate(path, image_ref, digest, pipeline_id, commit_sha):
    """Check release identity and Security Gate decision."""
    with Path(path).open("r", encoding="utf-8") as file:
        gate = json.load(
            file,
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
        )

    if not isinstance(gate, dict):
        raise ValueError("Invalid Security Gate report")

    release = gate.get("release")

    if not isinstance(release, dict):
        raise ValueError("Missing release metadata")

    expected = {
        "image": image_ref,
        "digest": digest,
        "pipeline_id": str(pipeline_id),
        "commit_sha": commit_sha,
    }

    for field, value in expected.items():
        if release.get(field) != value:
            raise ValueError(f"Gate metadata mismatch: {field}")

    if (
        gate.get("decision") != "ALLOWED"
        or gate.get("deploy_allowed") is not True
        or type(gate.get("exit_code")) is not int
        or gate["exit_code"] != 0
    ):
        raise ValueError("Security Gate rejected the release")

    if gate.get("violations") != []:
        raise ValueError("Security Gate contains violations")

    summary = gate.get("summary")

    if not isinstance(summary, dict):
        raise ValueError("Missing Security Gate summary")

    for field in (
        "critical_vulnerabilities",
        "high_vulnerabilities",
        "opa_violations",
        "blocking_reasons",
    ):
        value = summary.get(field)

        if type(value) is not int or value != 0:
            raise ValueError(f"Invalid Gate summary: {field}")


def update_manifest_checks(report, errors):
    """Map manifest verification errors to individual checks."""
    identity_fields = (
        "image_digest",
        "pipeline_id",
        "commit_sha",
    )

    identity_errors = {
        f"Mismatch: {field}"
        for field in identity_fields
    }

    structure_invalid = any(
        error in (
            "Mismatch: schema_version",
            "Unexpected manifest structure",
        )
        for error in errors
    )

    for field in identity_fields:
        if f"Mismatch: {field}" in errors:
            report["checks"][field] = "FAILED"
        elif not structure_invalid:
            report["checks"][field] = "VERIFIED"

    artifact_errors = [
        error
        for error in errors
        if error not in identity_errors
    ]

    report["checks"]["artifact_integrity"] = (
        "FAILED" if artifact_errors else "VERIFIED"
    )


def perform_verification(args, report):
    """Perform all mandatory pre-deployment checks."""
    checks = report["checks"]

    if not re.fullmatch(
        r"[^@\s]+@sha256:[a-f0-9]{64}",
        args.image,
    ):
        checks["image_digest"] = "FAILED"
        raise ValueError("Image must be referenced by digest")

    if args.image.startswith("-"):
        checks["image_digest"] = "FAILED"
        raise ValueError("Invalid image reference")

    digest = args.image.rsplit("@", 1)[1]
    report["image_digest"] = digest

    if args.allow_http_registry:
        if not re.match(
            r"^(localhost|127\.0\.0\.1):[0-9]+/",
            args.image,
        ):
            raise ValueError(
                "HTTP registry is permitted only for local testing"
            )

    public_key = Path(args.public_key).resolve()

    if not public_key.is_file():
        raise ValueError("Trusted public key not found")

    with tempfile.TemporaryDirectory(
        prefix="release-shield-verify-"
    ) as directory:
        snapshot = Path(directory)

        manifest = snapshot / "release-manifest.json"
        bundle = snapshot / "release-manifest.sigstore.json"

        checks["manifest_signature"] = "FAILED"

        shutil.copyfile(args.manifest, manifest)
        shutil.copyfile(args.bundle, bundle)

        run_cosign(
            args.cosign,
            [
                "verify-blob",
                "--key", str(public_key),
                "--bundle", str(bundle),
                str(manifest),
            ],
        )

        checks["manifest_signature"] = "VERIFIED"
        print("[OK] Manifest signature verified")

        checks["artifact_integrity"] = "FAILED"

        for filename in REQUIRED_ARTIFACTS:
            shutil.copyfile(
                Path(args.reports_dir) / filename,
                snapshot / filename,
            )

        errors = verify_manifest(
            manifest_path=manifest,
            reports_dir=snapshot,
            image_digest=digest,
            pipeline_id=args.pipeline_id,
            commit_sha=args.commit_sha,
        )

        update_manifest_checks(report, errors)

        if errors:
            raise ValueError("; ".join(errors))

        print("[OK] Release artifact integrity verified")
        print("[OK] Image digest verified")
        print("[OK] Pipeline ID verified")
        print("[OK] Commit SHA verified")

        command = [
            "verify",
            "--key", str(public_key),
        ]

        if args.allow_http_registry:
            command.append("--allow-http-registry")

        command.append(args.image)

        checks["image_signature"] = "FAILED"

        run_cosign(args.cosign, command)

        checks["image_signature"] = "VERIFIED"
        print("[OK] Docker image signature verified")

        report["security_gate"] = "BLOCKED"

        verify_gate(
            snapshot / "gate-decision.json",
            args.image,
            digest,
            args.pipeline_id,
            args.commit_sha,
        )

        report["security_gate"] = "ALLOWED"

        print("[OK] Security Gate approved the release")


def verify_release(args):
    """Verify release and save the report on success or failure."""
    report = create_report(args)

    try:
        perform_verification(args, report)

        report["predeploy_decision"] = "ALLOWED"
        report["deploy_allowed"] = True

    except Exception as error:
        report["reasons"].append(str(error))
        raise

    finally:
        save_report(report, args.reports_dir)

    return report


def main():
    """Command-line interface."""
    parser = argparse.ArgumentParser(
        description="Release Shield pre-deployment verification"
    )

    parser.add_argument("--image", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--reports-dir", required=True)
    parser.add_argument("--public-key", required=True)
    parser.add_argument("--pipeline-id", required=True)
    parser.add_argument("--commit-sha", required=True)
    parser.add_argument("--cosign", default="cosign")

    parser.add_argument(
        "--allow-http-registry",
        action="store_true",
    )

    args = parser.parse_args()

    print("=" * 55)
    print("RELEASE SHIELD - PRE-DEPLOYMENT VERIFICATION")
    print("=" * 55)

    try:
        verify_release(args)

    except Exception as error:
        print(f"[FAIL] {error}")
        print("DEPLOYMENT DENIED")
        return 1

    print("DEPLOYMENT ALLOWED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
