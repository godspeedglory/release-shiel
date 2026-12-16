# pylint: disable=missing-function-docstring,redefined-outer-name,unused-argument
"""Tests for Release Shield Trust."""

import json

import pytest

from security.trust.manifest import (
    REQUIRED_ARTIFACTS,
    create_manifest,
    save_manifest,
)
from security.trust.verify import verify_manifest


IMAGE_DIGEST = "sha256:" + "a" * 64
PIPELINE_ID = "100"
COMMIT_SHA = "b" * 40


@pytest.fixture
def release(tmp_path):
    """Create test release artifacts."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()

    for filename in REQUIRED_ARTIFACTS:
        content = {"artifact": filename, "status": "test"}

        (reports_dir / filename).write_text(
            json.dumps(content),
            encoding="utf-8",
        )

    manifest = create_manifest(
        reports_dir,
        IMAGE_DIGEST,
        PIPELINE_ID,
        COMMIT_SHA,
    )

    manifest_path = tmp_path / "release-manifest.json"
    save_manifest(manifest, manifest_path)

    return reports_dir, manifest_path


def verify_release(
    release,
    image_digest=IMAGE_DIGEST,
    pipeline_id=PIPELINE_ID,
    commit_sha=COMMIT_SHA,
):
    """Verify test release."""
    reports_dir, manifest_path = release

    return verify_manifest(
        manifest_path,
        reports_dir,
        image_digest,
        pipeline_id,
        commit_sha,
    )


def test_valid_release(release):
    assert verify_release(release) == []


@pytest.mark.parametrize("filename", REQUIRED_ARTIFACTS)
def test_modified_artifact(release, filename):
    reports_dir, _ = release

    (reports_dir / filename).write_text(
        '{"modified": true}',
        encoding="utf-8",
    )

    errors = verify_release(release)

    assert f"SHA-256 mismatch: {filename}" in errors


def test_missing_artifact(release):
    reports_dir, _ = release
    (reports_dir / "sbom.json").unlink()

    with pytest.raises(FileNotFoundError):
        verify_release(release)


def test_empty_artifact(release):
    reports_dir, _ = release
    (reports_dir / "sbom.json").write_text(
        "",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Empty artifact"):
        verify_release(release)


def test_pipeline_mismatch(release):
    errors = verify_release(
        release,
        pipeline_id="101",
    )

    assert "Mismatch: pipeline_id" in errors


def test_commit_mismatch(release):
    errors = verify_release(
        release,
        commit_sha="c" * 40,
    )

    assert "Mismatch: commit_sha" in errors


def test_image_digest_mismatch(release):
    errors = verify_release(
        release,
        image_digest="sha256:" + "d" * 64,
    )

    assert "Mismatch: image_digest" in errors


def test_invalid_image_digest(release):
    with pytest.raises(ValueError, match="Invalid image digest"):
        verify_release(
            release,
            image_digest="invalid",
        )


def test_corrupted_manifest(release):
    _, manifest_path = release

    manifest_path.write_text(
        "{invalid json",
        encoding="utf-8",
    )

    with pytest.raises(ValueError):
        verify_release(release)


def test_duplicate_json_keys(release):
    _, manifest_path = release

    manifest_path.write_text(
        '{"pipeline_id":"100","pipeline_id":"101"}',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Duplicate JSON key"):
        verify_release(release)


def test_removed_manifest_artifact(release):
    _, manifest_path = release

    manifest = json.loads(
        manifest_path.read_text(encoding="utf-8")
    )

    del manifest["artifacts"]["sbom.json"]

    save_manifest(manifest, manifest_path)

    errors = verify_release(release)

    assert "Artifact list mismatch" in errors
    assert "Missing artifact: sbom.json" in errors


def test_modified_manifest_hash(release):
    _, manifest_path = release

    manifest = json.loads(
        manifest_path.read_text(encoding="utf-8")
    )

    manifest["artifacts"]["sbom.json"]["sha256"] = "0" * 64

    save_manifest(manifest, manifest_path)

    errors = verify_release(release)

    assert "SHA-256 mismatch: sbom.json" in errors


def test_modified_manifest_size(release):
    _, manifest_path = release

    manifest = json.loads(
        manifest_path.read_text(encoding="utf-8")
    )

    manifest["artifacts"]["sbom.json"]["size_bytes"] = 1

    save_manifest(manifest, manifest_path)

    errors = verify_release(release)

    assert "File size mismatch: sbom.json" in errors


def test_invalid_schema_version(release):
    _, manifest_path = release

    manifest = json.loads(
        manifest_path.read_text(encoding="utf-8")
    )

    manifest["schema_version"] = "999"

    save_manifest(manifest, manifest_path)

    errors = verify_release(release)

    assert "Mismatch: schema_version" in errors
