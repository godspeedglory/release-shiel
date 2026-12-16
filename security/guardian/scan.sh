#!/usr/bin/env bash
set -euo pipefail

GUARDIAN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$GUARDIAN_DIR/../common/lib.sh"

IMAGE="${GUARDIAN_IMAGE:?Set GUARDIAN_IMAGE}"
DIGEST="${IMAGE##*@}"

if [[ "$IMAGE" != *@* || ! "$DIGEST" =~ ^sha256:[a-f0-9]{64}$ ]]; then
    echo "ERROR: Image must be pinned by SHA-256 digest"
    exit 1
fi

TRIVY="$(rs_tool trivy)"
ARTIFACTS="$(rs_artifacts)"

mkdir -p "$ARTIFACTS/guardian"

export TRIVY_CACHE_DIR="${TRIVY_CACHE_DIR:-$RS_TOOLS_DIR/cache/trivy}"

if [[ -n "${CI_REGISTRY_USER:-}" ]]; then
    export TRIVY_USERNAME="$CI_REGISTRY_USER"
    export TRIVY_PASSWORD="${CI_REGISTRY_PASSWORD:?Missing registry password}"
fi

ARGS=(
    image
    --image-src remote
    --scanners vuln
    --format json
    --output "$ARTIFACTS/guardian/trivy-report.json"
    --exit-code 0
)

if [[ "${SECURITY_INSECURE_REGISTRY:-false}" == "true" ]]; then
    ARGS+=(--insecure)
fi

echo "Guardian scanning: $IMAGE"

"$TRIVY" "${ARGS[@]}" "$IMAGE"

test -s "$ARTIFACTS/guardian/trivy-report.json"
echo "Guardian scan complete"