"""Record scheduled Guardian scans. CI cache is a best-effort baseline."""
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from security.guardian.guardian import compare_reports


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def record_scan(image, report, state_dir, output_dir, pipeline_id):
    """Compare scans of the same pinned image and save the next baseline."""
    if not re.fullmatch(r"[^@\s]+@sha256:[a-f0-9]{64}", image):
        raise ValueError("GUARDIAN_IMAGE must be a digest-pinned image")
    digest = image.rsplit("@", 1)[1]
    repo_digests = (report.get("Metadata") or {}).get("RepoDigests") or []
    if not any(isinstance(item, str) and item.endswith("@" + digest)
               for item in repo_digests):
        raise ValueError("Trivy report does not identify the requested digest")

    key = hashlib.sha256(image.encode("utf-8")).hexdigest()
    state_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    state_path = state_dir / (key + ".json")
    state = read_json(state_path) if state_path.exists() else None
    if state is not None and state.get("image") != image:
        raise ValueError("Guardian state image mismatch")

    # Validate the current report even when establishing a baseline.
    compare_reports(report, report)
    if state is None:
        result = {
            "new_vulnerabilities": [], "severity_changes": [],
            "warnings": [], "warning_count": 0, "status": "BASELINE",
        }
        history = []
    else:
        result = compare_reports(state["trivy_report"], report)
        result["status"] = "WARNING" if result["warning_count"] else "OK"
        history = state["history"]

    result.update(image_digest=digest, image=image, pipeline_id=pipeline_id,
                  checked_at=datetime.now(timezone.utc).isoformat())
    history.append(result)
    (output_dir / "guardian-report.json").write_text(
        json.dumps(result, indent=2), encoding="utf-8")
    (output_dir / "history.jsonl").write_text(
        "".join(json.dumps(item) + "\n" for item in history), encoding="utf-8")
    temporary = state_path.with_suffix(".tmp")
    temporary.write_text(json.dumps({
        "image": image, "trivy_report": report, "history": history,
    }), encoding="utf-8")
    temporary.replace(state_path)
    return result


def main():
    """Run after a successful Trivy scan."""
    output = Path("artifacts/guardian")
    result = record_scan(os.environ["GUARDIAN_IMAGE"],
                         read_json(output / "trivy-report.json"),
                         Path(".guardian-state"), output,
                         os.getenv("CI_PIPELINE_ID", "local"))
    print("Guardian:", result["status"], "warnings:", result["warning_count"])


if __name__ == "__main__":
    main()
