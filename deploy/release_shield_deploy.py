"""Release Shield 2.0 — secure deployment and automatic rollback."""

import base64
import fcntl
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid

from datetime import datetime, timezone
from pathlib import Path


DOCKER = "/usr/bin/docker"
COSIGN = "/usr/local/bin/cosign"

CONTAINER = "release-shield-app"
BACKUP = "release-shield-app-backup"
REGISTRY = "localhost:5050/schk/release-shield"

STATE_DIR = Path("/var/lib/release-shield")
STATE_FILE = STATE_DIR / "last-good.json"
LOCK_FILE = STATE_DIR / "deployment.lock"

TRUST_DIR = Path("/opt/release-shield/trusted")
PUBLIC_KEY = Path("/etc/release-shield/cosign.pub")

HEALTH_URL = "http://127.0.0.1:8000/"
HEALTH_TIMEOUT = 60

MAX_INPUT_SIZE = 64 * 1024 * 1024

REQUIRED_FILES = (
    "sbom.json",
    "trivy-report.json",
    "opa-report.json",
    "gate-decision.json",
    "release-manifest.json",
    "release-manifest.sigstore.json",
)


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def run(command, timeout=180):
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Command failed: {command[0]}, "
            f"exit code {result.returncode}"
        )

    return result.stdout.strip()


def validate_image(image):
    pattern = re.escape(REGISTRY) + r"@sha256:[a-f0-9]{64}"

    if not isinstance(image, str) or not re.fullmatch(pattern, image):
        raise ValueError("Invalid image reference")

    return image


def write_json(path, data):
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=path.parent,
        delete=False,
    ) as temporary:
        temporary_path = Path(temporary.name)

        try:
            json.dump(data, temporary, indent=2)
            temporary.write("\n")
            temporary.flush()
            os.fsync(temporary.fileno())
        except Exception:
            temporary_path.unlink(missing_ok=True)
            raise

    try:
        os.replace(temporary_path, path)
    finally:
        temporary_path.unlink(missing_ok=True)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def load_release():
    raw = sys.stdin.buffer.read(MAX_INPUT_SIZE + 1)

    if len(raw) > MAX_INPUT_SIZE:
        raise ValueError("Release package is too large")

    package = json.loads(raw)

    image = validate_image(package["image"])
    pipeline_id = str(package["pipeline_id"])
    commit_sha = package["commit_sha"]

    if not re.fullmatch(r"[1-9][0-9]*", pipeline_id):
        raise ValueError("Invalid pipeline ID")

    if not re.fullmatch(r"[a-f0-9]{40}", commit_sha):
        raise ValueError("Invalid commit SHA")

    files = package["files"]

    if set(files) != set(REQUIRED_FILES):
        raise ValueError("Unexpected release package contents")

    snapshot = Path(
        tempfile.mkdtemp(
            prefix="release-",
            dir=STATE_DIR,
        )
    )

    for filename in REQUIRED_FILES:
        content = base64.b64decode(
            files[filename],
            validate=True,
        )

        if not content:
            raise ValueError(f"Empty artifact: {filename}")

        (snapshot / filename).write_bytes(content)

    return {
        "image": image,
        "pipeline_id": pipeline_id,
        "commit_sha": commit_sha,
        "snapshot": str(snapshot),
    }


def verify_release(release):
    image = validate_image(release["image"])
    snapshot = Path(release["snapshot"])

    if snapshot.parent != STATE_DIR:
        raise ValueError("Invalid release snapshot")

    if not PUBLIC_KEY.is_file():
        raise RuntimeError("Trusted Cosign public key is missing")

    if not Path(COSIGN).is_file():
        raise RuntimeError("Cosign is not installed")

    command = [
        "/usr/bin/python3",
        "-E",
        "-s",
        "-m",
        "security.trust.predeploy",
        "--image", image,
        "--manifest", str(snapshot / "release-manifest.json"),
        "--bundle", str(snapshot / "release-manifest.sigstore.json"),
        "--reports-dir", str(snapshot),
        "--public-key", str(PUBLIC_KEY),
        "--pipeline-id", release["pipeline_id"],
        "--commit-sha", release["commit_sha"],
        "--cosign", COSIGN,
    ]

    result = subprocess.run(
        command,
        cwd=TRUST_DIR,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
        env={
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": "/root",
            "DOCKER_CONFIG": "/root/.docker",
            "LANG": "C.UTF-8",
        },
    )

    if result.returncode != 0:
        raise RuntimeError("Predeploy verification denied the release")

    report = read_json(snapshot / "predeploy-report.json")

    if report.get("deploy_allowed") is not True:
        raise RuntimeError("Release deployment is not allowed")

    if report.get("predeploy_decision") != "ALLOWED":
        raise RuntimeError("Invalid predeploy decision")

    if report.get("security_gate") != "ALLOWED":
        raise RuntimeError("Security Gate rejected the release")

    expected = {
        "image_digest": image.rsplit("@", 1)[1],
        "pipeline_id": release["pipeline_id"],
        "commit_sha": release["commit_sha"],
    }

    for key, value in expected.items():
        if report.get(key) != value:
            raise RuntimeError(f"Release identity mismatch: {key}")

    checks = report.get("checks", {})

    required_checks = (
        "image_signature",
        "manifest_signature",
        "artifact_integrity",
        "image_digest",
        "pipeline_id",
        "commit_sha",
    )

    for check in required_checks:
        if checks.get(check) != "VERIFIED":
            raise RuntimeError(f"Verification failed: {check}")


def load_previous_release():
    if not STATE_FILE.exists():
        return None

    return read_json(STATE_FILE)


def container_exists(name):
    output = run([
        DOCKER,
        "container",
        "ls",
        "-a",
        "--filter",
        f"name=^/{name}$",
        "--format",
        "{{.Names}}",
    ])

    return name in output.splitlines()


def remove_container(name):
    if container_exists(name):
        run([DOCKER, "rm", "-f", name])


def pull_image(image):
    run(
        [DOCKER, "pull", validate_image(image)],
        timeout=300,
    )


def start_container(image, name=CONTAINER, port="8000"):
    run([
        DOCKER,
        "run",
        "-d",
        "--name", name,
        "--restart", "unless-stopped",
        "--user", "10001:10001",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "-p", f"127.0.0.1:{port}:8000",
        validate_image(image),
    ])

    # Validate the actual runtime container configuration.
    run([
        "/usr/bin/python3",
        "-I",
        str(TRUST_DIR / "security/policies/check_container.py"),
        name,
    ], timeout=240)


def wait_for_health(name=CONTAINER, url=HEALTH_URL):
    deadline = time.monotonic() + HEALTH_TIMEOUT

    while time.monotonic() < deadline:
        try:
            status = run([
                DOCKER,
                "inspect",
                "--format",
                "{{.State.Status}} "
                "{{if .State.Health}}"
                "{{.State.Health.Status}}"
                "{{else}}none{{end}}",
                name,
            ], timeout=10)

            if status.startswith(("exited", "dead")):
                return False

            if status == "running healthy":
                with urllib.request.urlopen(
                    url,
                    timeout=3,
                ) as response:
                    data = json.load(response)

                    if (
                        response.status == 200
                        and data.get("status") == "ok"
                    ):
                        return True

        except Exception:
            pass

        time.sleep(2)

    return False


def preflight(image):
    name = f"release-shield-probe-{uuid.uuid4().hex[:12]}"

    try:
        start_container(
            image,
            name=name,
            port="",
        )

        address = run([
            DOCKER,
            "port",
            name,
            "8000/tcp",
        ])

        port = address.rsplit(":", 1)[1]
        url = f"http://127.0.0.1:{port}/"

        if not wait_for_health(name, url):
            raise RuntimeError("Initial deployment preflight failed")

    finally:
        remove_container(name)


def restore_previous(previous, report):
    report["rollback_attempted"] = True

    try:
        verify_release(previous)
        pull_image(previous["image"])

        remove_container(CONTAINER)
        start_container(previous["image"])

        if not wait_for_health():
            raise RuntimeError("Restored release failed health check")

        report["rollback_success"] = True
        report["rollback_health_check"] = "PASSED"
        report["active_image"] = previous["image"]
        report["status"] = "ROLLED_BACK"

    except Exception as error:
        report["rollback_success"] = False
        report["rollback_health_check"] = "FAILED"
        report["status"] = "ROLLBACK_FAILED"
        report["rollback_error"] = str(error)


def deploy(report):
    previous = None
    cutover_started = False
    candidate_attempted = False
    legacy_id = None

    try:
        release = load_release()

        report["pipeline_id"] = release["pipeline_id"]
        report["commit_sha"] = release["commit_sha"]
        report["attempted_image"] = release["image"]

        # Verify the new release before modifying production.
        verify_release(release)
        report["predeploy_verification"] = "PASSED"

        previous = load_previous_release()

        if previous:
            report["previous_image"] = previous["image"]

            # Verify that a trusted rollback target is available.
            verify_release(previous)
            pull_image(previous["image"])

            if container_exists(CONTAINER):
                active_image = run([
                    DOCKER,
                    "inspect",
                    "--format",
                    "{{.Config.Image}}",
                    CONTAINER,
                ])

                if active_image != previous["image"]:
                    raise RuntimeError(
                        "Active container differs from trusted state"
                    )

        pull_image(release["image"])

        if container_exists(BACKUP):
            raise RuntimeError(
                "Existing backup requires administrator review"
            )

        # The first trusted deployment is tested before replacing v1.
        if previous is None:
            preflight(release["image"])

            if container_exists(CONTAINER):
                legacy_id = run([
                    DOCKER, "inspect", "--format",
                    "{{.Id}}", CONTAINER,
                ])

                if not re.fullmatch(r"[a-f0-9]{64}", legacy_id):
                    raise RuntimeError("Invalid legacy container ID")

                if not wait_for_health():
                    raise RuntimeError("Legacy container is not healthy")

        cutover_started = True

        if container_exists(CONTAINER):
            run([DOCKER, "stop", CONTAINER])
            run([DOCKER, "rename", CONTAINER, BACKUP])

        candidate_attempted = True
        start_container(release["image"])

        if not wait_for_health():
            report["health_check"] = "FAILED"
            raise RuntimeError("New release failed health check")

        report["health_check"] = "PASSED"

        release["deployed_at"] = timestamp()

        # Only a verified and healthy release becomes last known good.
        write_json(STATE_FILE, release)

        report["status"] = "DEPLOYED"
        report["deployment_success"] = True
        report["active_image"] = release["image"]

    except Exception as error:
        report["error"] = str(error)

        if candidate_attempted:
            try:
                remove_container(CONTAINER)
                report["failed_candidate_removed"] = True
            except Exception as cleanup_error:
                report["failed_candidate_removed"] = False
                report["cleanup_error"] = str(cleanup_error)
                report["status"] = "CLEANUP_FAILED"
                return

        if cutover_started and previous:
            restore_previous(previous, report)

        elif cutover_started:
            report["status"] = "DEPLOYMENT_FAILED"
            report["rollback_reason"] = (
                "No previously verified Release Shield 2.0 release"
            )

            report["legacy_backup_preserved"] = (
                container_exists(BACKUP)
            )

            if legacy_id:
                report["legacy_recovery_attempted"] = True

                try:
                    current_name = run([
                        DOCKER, "inspect", "--format",
                        "{{.Name}}", legacy_id,
                    ])

                    if current_name == f"/{BACKUP}":
                        run([DOCKER, "rename", legacy_id, CONTAINER])
                    elif current_name != f"/{CONTAINER}":
                        raise RuntimeError("Unexpected legacy container name")

                    run([DOCKER, "start", legacy_id])

                    if not wait_for_health():
                        raise RuntimeError("Legacy recovery health check failed")

                    report["legacy_recovery_success"] = True
                    report["legacy_backup_preserved"] = False
                    report["status"] = "LEGACY_RECOVERED"

                except Exception as recovery_error:
                    report["legacy_recovery_success"] = False
                    report["legacy_recovery_error"] = str(recovery_error)
                    report["status"] = "LEGACY_RECOVERY_FAILED"

        else:
            report["status"] = "REJECTED"

    if report["status"] in ("DEPLOYED", "ROLLED_BACK"):
        try:
            remove_container(BACKUP)
        except Exception:
            report["warning"] = "Backup cleanup requires review"


def main():
    os.umask(0o077)

    report = {
        "schema_version": "1.0",
        "started_at": timestamp(),
        "pipeline_id": None,
        "commit_sha": None,
        "attempted_image": None,
        "previous_image": None,
        "active_image": None,
        "predeploy_verification": "NOT_PASSED",
        "health_check": "NOT_CHECKED",
        "deployment_success": False,
        "rollback_attempted": False,
        "rollback_success": False,
        "rollback_health_check": "NOT_CHECKED",
        "status": "REJECTED",
        "error": None,
    }

    try:
        STATE_DIR.mkdir(
            mode=0o700,
            parents=True,
            exist_ok=True,
        )

        with LOCK_FILE.open("a") as lock:
            fcntl.flock(
                lock.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )

            deploy(report)

    except Exception as error:
        report["error"] = str(error)

    finally:
        report["finished_at"] = timestamp()

        # Standard output is collected by GitLab as a JSON artifact.
        print(json.dumps(report, indent=2))

    return 0 if report["deployment_success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
