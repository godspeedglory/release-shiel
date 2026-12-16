#!/bin/bash

set -euo pipefail

if [[ "$#" -ne 0 ]]; then
    echo "ERROR: Unexpected deployment arguments" >&2
    exit 1
fi

exec /usr/bin/python3 -I \
    /usr/local/lib/release-shield/release_shield_deploy.py
