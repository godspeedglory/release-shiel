"""Release manifest generation."""

import argparse
import hashlib
import json
import re
from pathlib import Path


SCHEMA_VERSION = "1.0"

REQUIRED_ARTIFACTS = (
    "sbom.json",
    "trivy-report.json",
    "opa-report.json",
    "gate-decision.json",
)

DIGEST_PATTERN = re.compile(r"sha256:[a-f0-9]{64}")


def calculate_sha256(file_path):
    """Calculate SHA-256 hash of a file."""
    sha256 = hashlib.sha256()

    with Path(file_path).open("rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def create_manifest(
    reports_dir,
    image_digest,
    pipeline_id,
    commit_sha,
):
    """Create a manifest for release artifacts."""
    reports_dir = Path(reports_dir)

    if not DIGEST_PATTERN.fullmatch(image_digest):
        raise ValueError("Invalid image digest")

    if not re.fullmatch(r"[1-9][0-9]*", str(pipeline_id)):
        raise ValueError("Invalid pipeline ID")

    if not re.fullmatch(r"[a-f0-9]{40}", commit_sha):
        raise ValueError("Invalid commit SHA")

    artifacts = {}

    for filename in REQUIRED_ARTIFACTS:
        file_path = reports_dir / filename

        if not file_path.is_file():
            raise FileNotFoundError(
                f"Required artifact not found: {filename}"
            )

        if file_path.stat().st_size == 0:
            raise ValueError(f"Empty artifact: {filename}")

        artifacts[filename] = {
            "sha256": calculate_sha256(file_path),
            "size_bytes": file_path.stat().st_size,
        }

    return {
        "schema_version": SCHEMA_VERSION,
        "pipeline_id": str(pipeline_id),
        "commit_sha": commit_sha,
        "image_digest": image_digest,
        "artifacts": artifacts,
    }


def save_manifest(manifest, output_path):
    """Save release manifest as JSON."""
    output_path = Path(output_path)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    output_path.write_text(
        json.dumps(
            manifest,
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        ) + "\n",
        encoding="utf-8",
    )


def main():
    """Command-line interface."""
    parser = argparse.ArgumentParser(
        description="Generate Release Shield manifest"
    )

    parser.add_argument("--reports-dir", required=True)
    parser.add_argument("--image-digest", required=True)
    parser.add_argument("--pipeline-id", required=True)
    parser.add_argument("--commit-sha", required=True)

    parser.add_argument(
        "--output",
        default="release-manifest.json",
    )

    args = parser.parse_args()

    try:
        manifest = create_manifest(
            reports_dir=args.reports_dir,
            image_digest=args.image_digest,
            pipeline_id=args.pipeline_id,
            commit_sha=args.commit_sha,
        )

        save_manifest(manifest, args.output)

    except (OSError, ValueError) as error:
        parser.exit(1, f"Manifest error: {error}\n")

    print(f"Release manifest created: {args.output}")


if __name__ == "__main__":
    main()
