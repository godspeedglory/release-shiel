# pylint: disable=missing-function-docstring,redefined-outer-name,unused-argument
"""Tests for automated release signing."""

import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from security.trust.manifest import create_manifest, save_manifest
from security.trust.sign import sign_release


DIGEST = "sha256:" + "a" * 64
IMAGE = f"localhost:5000/release-shield@{DIGEST}"
COMMIT = "b" * 40
PIPELINE = "999001"


@pytest.fixture
def release(tmp_path):
    """Create synthetic artifacts for signing tests."""
    for name in (
        "sbom.json",
        "trivy-report.json",
        "opa-report.json",
        "gate-decision.json",
    ):
        (tmp_path / name).write_text(
            "{}",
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

    private_key = tmp_path / "cosign.key"
    public_key = tmp_path / "cosign.pub"

    private_key.write_text("test private key", encoding="utf-8")
    public_key.write_text("test public key", encoding="utf-8")

    return SimpleNamespace(
        image=IMAGE,
        manifest=manifest,
        bundle=tmp_path / "release-manifest.sigstore.json",
        reports_dir=tmp_path,
        private_key=private_key,
        public_key=public_key,
        pipeline_id=PIPELINE,
        commit_sha=COMMIT,
        cosign="cosign",
        allow_http_registry=True,
    )


@patch("security.trust.sign.run_cosign")
@patch("security.trust.sign.run_signing")
def test_valid_signing(mock_sign, mock_verify, release):
    sign_release(release)

    assert mock_sign.call_count == 2
    assert mock_verify.call_count == 2


@patch("security.trust.sign.run_signing")
def test_mutable_image_rejected(mock_sign, release):
    release.image = "localhost:5000/app:latest"

    with pytest.raises(ValueError, match="referenced by digest"):
        sign_release(release)

    mock_sign.assert_not_called()


@patch("security.trust.sign.run_signing")
def test_missing_private_key(mock_sign, release):
    release.private_key.unlink()

    with pytest.raises(ValueError, match="Private key"):
        sign_release(release)

    mock_sign.assert_not_called()


@patch("security.trust.sign.run_signing")
def test_missing_public_key(mock_sign, release):
    release.public_key.unlink()

    with pytest.raises(ValueError, match="Public key"):
        sign_release(release)

    mock_sign.assert_not_called()


@patch("security.trust.sign.run_signing")
def test_modified_artifact(mock_sign, release):
    path = release.reports_dir / "sbom.json"
    path.write_text('{"modified": true}', encoding="utf-8")

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        sign_release(release)

    mock_sign.assert_not_called()


@patch("security.trust.sign.run_signing")
def test_pipeline_mismatch(mock_sign, release):
    release.pipeline_id = "999002"

    with pytest.raises(ValueError, match="pipeline_id"):
        sign_release(release)

    mock_sign.assert_not_called()


@patch("security.trust.sign.run_signing")
def test_commit_mismatch(mock_sign, release):
    release.commit_sha = "c" * 40

    with pytest.raises(ValueError, match="commit_sha"):
        sign_release(release)

    mock_sign.assert_not_called()


@patch("security.trust.sign.run_signing")
def test_digest_mismatch(mock_sign, release):
    release.image = "localhost:5000/app@sha256:" + "d" * 64

    with pytest.raises(ValueError, match="image_digest"):
        sign_release(release)

    mock_sign.assert_not_called()


@patch("security.trust.sign.run_signing")
def test_remote_http_registry_rejected(mock_sign, release):
    release.image = f"registry.example.com/app@{DIGEST}"

    with pytest.raises(ValueError, match="only for local testing"):
        sign_release(release)

    mock_sign.assert_not_called()


@patch("security.trust.sign.run_signing")
def test_existing_bundle_rejected(mock_sign, release):
    release.bundle.write_text("existing", encoding="utf-8")

    with pytest.raises(ValueError, match="already exists"):
        sign_release(release)

    mock_sign.assert_not_called()


@patch("security.trust.sign.run_signing")
def test_signing_failure(mock_sign, release):
    mock_sign.side_effect = subprocess.CalledProcessError(
        1, ["cosign"]
    )

    with pytest.raises(subprocess.CalledProcessError):
        sign_release(release)


@patch("security.trust.sign.run_cosign")
@patch("security.trust.sign.run_signing")
def test_signature_verification_failure(
    mock_sign, mock_verify, release
):
    mock_verify.side_effect = ValueError(
        "Invalid signature"
    )

    with pytest.raises(ValueError, match="Invalid signature"):
        sign_release(release)


@patch("security.trust.sign.run_signing")
def test_bundle_cannot_overwrite_key(mock_sign, release):
    release.bundle = release.private_key

    with pytest.raises(ValueError, match="Invalid bundle"):
        sign_release(release)

    mock_sign.assert_not_called()
