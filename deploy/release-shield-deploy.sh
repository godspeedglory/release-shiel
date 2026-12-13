
#!/bin/bash

set -euo pipefail

IMAGE="${1:-}"

if [[ ! "$IMAGE" =~ ^localhost:5050/schk/release-shield@sha256:[a-f0-9]{64}$ ]]; then
    echo "ERROR: Invalid image reference"
    exit 1
fi

/usr/bin/docker pull "$IMAGE"

/usr/bin/docker stop release-shield-app || true
/usr/bin/docker rm release-shield-app || true

/usr/bin/docker run -d \
    --name release-shield-app \
    --restart unless-stopped \
    --user 10001:10001 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=64m \
    -p 127.0.0.1:8000:8000 \
    "$IMAGE"

echo "RELEASE SHIELD: Deployment complete"
