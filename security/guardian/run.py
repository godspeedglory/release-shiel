"""Run Guardian against two Trivy reports."""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from security.guardian.guardian import compare_reports


def main():
    parser = argparse.ArgumentParser(description="Release Shield Guardian")
    parser.add_argument("--previous", required=True)
    parser.add_argument("--current", required=True)
    parser.add_argument("--digest", required=True)
    parser.add_argument("--output", default="artifacts/guardian-report.json")
    args = parser.parse_args()

    try:
        previous = json.loads(Path(args.previous).read_text(encoding="utf-8"))
        current = json.loads(Path(args.current).read_text(encoding="utf-8"))
        result = compare_reports(previous, current)

        result["image_digest"] = args.digest
        result["checked_at"] = datetime.now(timezone.utc).isoformat()
        result["status"] = "WARNING" if result["warning_count"] else "OK"

        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(result, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
    except (OSError, ValueError, TypeError, AttributeError) as error:
        print(f"Guardian scan error: {error}")
        return 1

    print(f"Guardian status: {result['status']}")
    print(f"Warnings: {result['warning_count']}")
    print(f"Report: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())