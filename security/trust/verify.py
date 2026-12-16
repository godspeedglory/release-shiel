"""Release manifest integrity verification."""

import argparse
import hmac
import json
from pathlib import Path

from security.trust.manifest import create_manifest


def reject_duplicate_keys(pairs):
    """Reject duplicate JSON keys."""
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")

        result[key] = value

    return result


def load_manifest(manifest_path):
    """Load a release manifest."""
    with Path(manifest_path).open(
        "r", encoding="utf-8"
    ) as file:
        manifest = json.load(
            file,
            object_pairs_hook=reject_duplicate_keys,
        )

    if not isinstance(manifest, dict):
        raise ValueError("Invalid manifest structure")

    return manifest


def verify_manifest(
    manifest_path,
    reports_dir,
    image_digest,
    pipeline_id,
    commit_sha,
):
    """Verify release identity and artifact integrity."""
    manifest = load_manifest(manifest_path)

    expected = create_manifest(
        reports_dir=reports_dir,
        image_digest=image_digest,
        pipeline_id=pipeline_id,
        commit_sha=commit_sha,
    )

    errors = []

    for field in (
        "schema_version",
        "pipeline_id",
        "commit_sha",
        "image_digest",
    ):
        if manifest.get(field) != expected[field]:
            errors.append(f"Mismatch: {field}")

    if set(manifest) != set(expected):
        errors.append("Unexpected manifest structure")

    artifacts = manifest.get("artifacts")

    if not isinstance(artifacts, dict):
        errors.append("Invalid artifacts structure")
        return errors

    if set(artifacts) != set(expected["artifacts"]):
        errors.append("Artifact list mismatch")

    for filename, expected_data in expected["artifacts"].items():
        actual_data = artifacts.get(filename)

        if not isinstance(actual_data, dict):
            errors.append(f"Missing artifact: {filename}")
            continue

        if set(actual_data) != set(expected_data):
            errors.append(
                f"Invalid artifact metadata: {filename}"
            )

        actual_hash = actual_data.get("sha256")

        if (
            not isinstance(actual_hash, str)
            or not actual_hash.isascii()
            or not hmac.compare_digest(
                actual_hash,
                expected_data["sha256"],
            )
        ):
            errors.append(f"SHA-256 mismatch: {filename}")

        actual_size = actual_data.get("size_bytes")

        if (
            type(actual_size) is not int
            or actual_size != expected_data["size_bytes"]
        ):
            errors.append(f"File size mismatch: {filename}")

    return errors


def main():
    """Command-line interface."""
    parser = argparse.ArgumentParser(
        description="Verify Release Shield manifest"
    )

    parser.add_argument("--manifest", required=True)
    parser.add_argument("--reports-dir", required=True)
    parser.add_argument("--image-digest", required=True)
    parser.add_argument("--pipeline-id", required=True)
    parser.add_argument("--commit-sha", required=True)

    args = parser.parse_args()

    try:
        errors = verify_manifest(
            manifest_path=args.manifest,
            reports_dir=args.reports_dir,
            image_digest=args.image_digest,
            pipeline_id=args.pipeline_id,
            commit_sha=args.commit_sha,
        )

    except (OSError, ValueError) as error:
        parser.exit(
            1,
            f"Verification error: {error}\n",
        )

    if errors:
        print("Release integrity: FAILED")

        for error in errors:
            print(f"- {error}")

        raise SystemExit(1)

    print("Release integrity: VERIFIED")


if __name__ == "__main__":
    main()
