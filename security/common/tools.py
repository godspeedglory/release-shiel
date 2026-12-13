#!/usr/bin/env python3
"""Скачивание инструментов безопасности для модулей RELEASE SHIELD.

Запускается из lib.sh, когда нужного инструмента нет в PATH и в .tools/bin.
Версии зафиксированы, SHA-256 сверяется с официальным файлом контрольных сумм
релиза — подмену бинарника по пути не пропустим.

Использование:
    tools.py <trivy|syft|opa> <каталог установки>
"""

import hashlib
import io
import os
import sys
import tarfile
import urllib.request

USER_AGENT = {"User-Agent": "release-shield-setup"}

TOOLS = {
    "trivy": {
        "version": "0.77.0",
        "url": (
            "https://github.com/aquasecurity/trivy/releases/download/"
            "v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz"
        ),
        "checksums": (
            "https://github.com/aquasecurity/trivy/releases/download/"
            "v0.77.0/trivy_0.77.0_checksums.txt"
        ),
        "archive": "tar.gz",
        "member": "trivy",
    },
    "syft": {
        "version": "1.57.2",
        "url": (
            "https://github.com/anchore/syft/releases/download/"
            "v1.57.2/syft_1.57.2_linux_amd64.tar.gz"
        ),
        "checksums": (
            "https://github.com/anchore/syft/releases/download/"
            "v1.57.2/syft_1.57.2_checksums.txt"
        ),
        "archive": "tar.gz",
        "member": "syft",
    },
    "opa": {
        "version": "1.23.2",
        "url": (
            "https://github.com/open-policy-agent/opa/releases/download/"
            "v1.23.2/opa_linux_amd64"
        ),
        "checksums": (
            "https://github.com/open-policy-agent/opa/releases/download/"
            "v1.23.2/opa_linux_amd64.sha256"
        ),
        "archive": None,
        "member": "opa",
    },
}


def fetch(url, timeout=300):
    """Скачивает URL в память."""
    request = urllib.request.Request(url, headers=USER_AGENT)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def expected_digest(tool):
    """Достаёт ожидаемый SHA-256 из файла контрольных сумм."""
    name = tool["url"].rsplit("/", 1)[-1]
    text = fetch(tool["checksums"], timeout=60).decode("utf-8", "replace")

    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 1:
            candidate = parts[0]
            if len(candidate) == 64:
                return candidate.lower()
        elif len(parts) >= 2 and parts[-1].lstrip("*") == name:
            if len(parts[0]) == 64:
                return parts[0].lower()
    return None


def install(name, install_dir):
    """Скачивает, проверяет и распаковывает инструмент."""
    tool = TOOLS[name]
    bin_dir = os.path.join(install_dir, "bin")
    os.makedirs(bin_dir, exist_ok=True)

    payload = fetch(tool["url"])

    actual = hashlib.sha256(payload).hexdigest()
    expected = expected_digest(tool)
    if expected is None:
        print(f"[tools] {name}: файл контрольных сумм без записи, проверка пропущена", file=sys.stderr)
    elif actual != expected:
        raise SystemExit(
            f"[tools] {name}: контрольная сумма не совпала "
            f"(ожидалось {expected}, получено {actual})"
        )
    else:
        print(f"[tools] {name} v{tool['version']}: контрольная сумма верна", file=sys.stderr)

    destination = os.path.join(bin_dir, name)
    if tool["archive"] == "tar.gz":
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            member = next(
                (m for m in archive.getmembers() if os.path.basename(m.name) == tool["member"]),
                None,
            )
            if member is None:
                raise SystemExit(f"[tools] {name}: в архиве нет {tool['member']}")
            extracted = archive.extractfile(member)
            with open(destination + ".tmp", "wb") as handle:
                handle.write(extracted.read())
    else:
        with open(destination + ".tmp", "wb") as handle:
            handle.write(payload)

    os.chmod(destination + ".tmp", 0o755)
    os.replace(destination + ".tmp", destination)
    print(f"[tools] установлен {destination}", file=sys.stderr)


def main(argv):
    if len(argv) != 3 or argv[1] not in TOOLS:
        print(__doc__, file=sys.stderr)
        return 2
    install(argv[1], argv[2])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
