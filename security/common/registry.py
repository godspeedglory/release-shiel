#!/usr/bin/env python3
"""Получение SHA256-дайджеста образа через Docker Registry API.

Нужен там, где нет Docker CLI (например, в задании CI со сканированием по
registry). Поддерживает basic-auth и bearer-токен, HTTPS с откатом на HTTP
для локального registry.

Использование:
    registry.py <image-ref>
Выводит дайджест sha256:... в stdout. При неудаче выходит с ненулевым кодом.
"""

import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

ACCEPT = ", ".join(
    [
        "application/vnd.docker.distribution.manifest.v2+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.oci.image.index.v1+json",
    ]
)


def split_reference(ref):
    """Делит ссылку на registry, репозиторий и тег/дайджест."""
    digest = ""
    if "@" in ref:
        ref, digest = ref.split("@", 1)

    registry = "registry-1.docker.io"
    remainder = ref
    if "/" in ref:
        head, tail = ref.split("/", 1)
        if "." in head or ":" in head or head == "localhost":
            registry = head
            remainder = tail

    # Docker Hub хранит официальные образы в пространстве library/.
    if registry in ("registry-1.docker.io", "docker.io", "index.docker.io") and "/" not in remainder:
        remainder = "library/" + remainder

    if digest:
        return registry, remainder, digest

    tag = "latest"
    last = remainder.rsplit("/", 1)[-1]
    if ":" in last:
        remainder, tag = remainder.rsplit(":", 1)
    return registry, remainder, tag


def basic_auth_header():
    user = os.environ.get("CI_REGISTRY_USER") or os.environ.get("REGISTRY_USER")
    password = os.environ.get("CI_REGISTRY_PASSWORD") or os.environ.get("REGISTRY_PASSWORD")
    if user and password:
        import base64

        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        return {"Authorization": f"Basic {token}"}
    return {}


def request(url, headers, timeout=30):
    req = urllib.request.Request(url, headers=headers, method="GET")
    return urllib.request.urlopen(req, timeout=timeout)


def bearer_token(header_value, repository):
    """Проходит token-флоу по WWW-Authenticate: Bearer."""
    params = dict(re.findall(r'(\w+)="([^"]*)"', header_value))
    realm = params.get("realm")
    if not realm:
        return None

    query = []
    if params.get("service"):
        query.append("service=" + urllib.parse.quote(params["service"]))
    scope = params.get("scope") or f"repository:{repository}:pull"
    query.append("scope=" + urllib.parse.quote(scope))
    url = realm + ("&" if "?" in realm else "?") + "&".join(query)

    with request(url, basic_auth_header()) as response:
        payload = json.load(response)
    return payload.get("token") or payload.get("access_token")


def manifest_digest(registry, repository, reference, scheme):
    url = f"{scheme}://{registry}/v2/{repository}/manifests/{reference}"
    headers = {"Accept": ACCEPT}
    headers.update(basic_auth_header())

    try:
        with request(url, headers) as response:
            digest = response.headers.get("Docker-Content-Digest")
            if digest:
                return digest
            body = response.read()
            return "sha256:" + hashlib.sha256(body).hexdigest()
    except urllib.error.HTTPError as error:
        if error.code != 401:
            raise
        challenge = error.headers.get("WWW-Authenticate", "")
        if not challenge.lower().startswith("bearer"):
            raise
        token = bearer_token(challenge, repository)
        if not token:
            raise
        headers["Authorization"] = f"Bearer {token}"
        with request(url, headers) as response:
            digest = response.headers.get("Docker-Content-Digest")
            if digest:
                return digest
            body = response.read()
            return "sha256:" + hashlib.sha256(body).hexdigest()


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2

    registry, repository, reference = split_reference(argv[1])
    last_error = None

    for scheme in ("https", "http"):
        try:
            print(manifest_digest(registry, repository, reference, scheme))
            return 0
        except Exception as error:  # noqa: BLE001
            last_error = error

    print(f"registry.py: не удалось получить дайджест: {last_error}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
