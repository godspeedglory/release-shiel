"""Automated Release Shield signing."""

import argparse
import os
import re
import subprocess
from pathlib import Path

from security.trust.verify import verify_manifest
from security.trust.predeploy import run_cosign


def run_signing(executable, arguments):
    """Execute Cosign signing command."""
    subprocess.run(
        [str(executable), *arguments],
        timeout=300,
        check=True,
    )


def sign_release(args):
    """Sign release artifacts and verify signatures."""
    if not re.fullmatch(
        r"[^@\s]+@sha256:[a-f0-9]{64}",
        args.image,
    ) or args.image.startswith("-"):
        raise ValueError("Image must be referenced by digest")

    digest = args.image.rsplit("@", 1)[1]

    if args.allow_http_registry:
        if not re.match(
            r"^(localhost|127\.0\.0\.1):[0-9]+/",
            args.image,
        ):
            raise ValueError(
                "HTTP registry is permitted only for local testing"
            )

    private_key = Path(args.private_key).resolve()
    public_key = Path(args.public_key).resolve()
    manifest = Path(args.manifest).resolve()
    bundle = Path(args.bundle).resolve()

    if not private_key.is_file():
        raise ValueError("Private key not found")

    if not public_key.is_file():
        raise ValueError("Public key not found")

    if private_key == public_key:
        raise ValueError("Signing keys must be different files")

    protected = {
        private_key,
        public_key,
        manifest,
    }

    if bundle in protected:
        raise ValueError("Invalid bundle output path")

    if bundle.exists():
        raise ValueError("Signature bundle already exists")

    reports_dir = Path(args.reports_dir).resolve()

    if bundle.parent == reports_dir:
        if bundle.name != "release-manifest.sigstore.json":
            raise ValueError("Invalid bundle filename")

    errors = verify_manifest(
        manifest_path=manifest,
        reports_dir=reports_dir,
        image_digest=digest,
        pipeline_id=args.pipeline_id,
        commit_sha=args.commit_sha,
    )

    if errors:
        raise ValueError("; ".join(errors))

    print("[OK] Release integrity verified", flush=True)

    image_command = [
        "sign", "--yes",
        "--key", str(private_key),
    ]

    verify_command = [
        "verify",
        "--key", str(public_key),
    ]

    if args.allow_http_registry:
        image_command.append("--allow-http-registry")
        verify_command.append("--allow-http-registry")

    image_command.append(args.image)
    verify_command.append(args.image)

    run_signing(args.cosign, image_command)
    print("[OK] Docker image signed", flush=True)

    run_cosign(args.cosign, verify_command)
    print("[OK] Docker image signature verified", flush=True)

    bundle.parent.mkdir(parents=True, exist_ok=True)

    run_signing(
        args.cosign,
        [
            "sign-blob", "--yes",
            "--key", str(private_key),
            "--bundle", str(bundle),
            str(manifest),
        ],
    )

    print("[OK] Release manifest signed", flush=True)

    run_cosign(
        args.cosign,
        [
            "verify-blob",
            "--key", str(public_key),
            "--bundle", str(bundle),
            str(manifest),
        ],
    )

    print("[OK] Manifest signature verified", flush=True)

    errors = verify_manifest(
        manifest_path=manifest,
        reports_dir=reports_dir,
        image_digest=digest,
        pipeline_id=args.pipeline_id,
        commit_sha=args.commit_sha,
    )

    if errors:
        raise ValueError("; ".join(errors))

    print("[OK] Final artifact integrity verified")


def main():
    """Command-line interface."""
    parser = argparse.ArgumentParser(
        description="Release Shield automated signing"
    )

    parser.add_argument("--image", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--reports-dir", required=True)
    parser.add_argument("--private-key", required=True)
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
    print("RELEASE SHIELD - AUTOMATED SIGNING")
    print("=" * 55)

    try:
        sign_release(args)

    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"[FAIL] {error}")
        print("RELEASE SIGNING FAILED")
        return 1

    print("RELEASE SIGNING COMPLETED")
    print("Deployment requires separate predeploy approval")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())