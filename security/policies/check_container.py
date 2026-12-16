"""Evaluate actual Docker container configuration with OPA; fail closed."""
import argparse
import json
from pathlib import Path
import subprocess
import sys


def run(args, payload=None):
    return subprocess.run(args, input=payload, text=True, encoding="utf-8",
                          capture_output=True, check=True, timeout=180).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("container")
    args = parser.parse_args()
    try:
        inspected = json.loads(run(["docker", "inspect", "--type", "container", "--", args.container]))
        if not isinstance(inspected, list) or len(inspected) != 1:
            raise ValueError("Expected exactly one container")
        item = inspected[0]
        # Do not send environment variables or other unrelated inspect data to OPA.
        host = item["HostConfig"]
        payload = {"HostConfig": {k: host[k] for k in (
            "Privileged", "ReadonlyRootfs", "CapDrop", "CapAdd", "SecurityOpt")},
            "Config": {"User": item["Config"]["User"]},
            "Mounts": [{"Source": m["Source"], "Destination": m["Destination"]} for m in item["Mounts"]]}
        policy = Path(__file__).resolve().with_name("container_policy.rego")
        output = run(["docker", "run", "--rm", "-i", "--network", "none", "-v",
                      f"{policy.parent}:/policies:ro", "openpolicyagent/opa:1.4.2",
                      "eval", "--format=json", "--stdin-input", "--data",
                      "/policies/container_policy.rego", "data.release_shield_container.decision"],
                     json.dumps(payload))
        decision = json.loads(output)["result"][0]["expressions"][0]["value"]
        violations = decision["violations"]
        if not isinstance(violations, list) or not all(isinstance(v, str) for v in violations):
            raise ValueError("Invalid OPA violations")
        allowed = decision["allow"]
        if type(allowed) is not bool or allowed != (len(violations) == 0):
            raise ValueError("Invalid OPA decision")
        print(f"Container: {args.container}")
        print(f"Container security: {'ALLOWED' if allowed else 'BLOCKED'}")
        print(f"Violations: {len(violations)}")
        for violation in violations:
            print(f"- {violation}")
        return 0 if allowed else 1
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, IndexError, TypeError) as exc:
        print(f"Container security: BLOCKED (verification error: {exc})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
