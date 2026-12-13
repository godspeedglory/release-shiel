#!/usr/bin/env bash
# RELEASE SHIELD — проверка политик допуска (OPA).
#
# Выход: artifacts/opa-report.json
#   {"allow": false, "violations": [...], "warnings": [...], "image_digest": "..."}
# Код возврата: 0 — отчёт сформирован (даже при нарушениях),
#               ненулевой — техническая ошибка.
#
# Запуск:
#   security/policies/check_policy.sh          # сформировать отчёт
#   security/policies/check_policy.sh --test   # прогнать тесты политик
#
# Переменные окружения:
#   DOCKER_IMAGE_PROD  образ релиза
#   IMAGE_DIGEST       готовый дайджест (иначе определяется автоматически)

set -euo pipefail

SECURITY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
. "$SECURITY_DIR/common/lib.sh"

POLICY_DIR="$SECURITY_DIR/policies"
OPA="$(rs_tool opa)"

# --- режим тестирования политик -------------------------------------------------

if [ "${1:-}" = "--test" ]; then
	rs_log "запуск тестов политик"
	"$OPA" test "$POLICY_DIR" -v
	exit 0
fi

# --- сборка входа для политик ---------------------------------------------------

ARTIFACTS="$(rs_artifacts)"
IMAGE="$(rs_image)"
DIGEST="$(rs_image_digest "$IMAGE")"
INPUT="$ARTIFACTS/opa-input.json"
REPORT="$ARTIFACTS/opa-report.json"
RAW="$ARTIFACTS/opa-raw.json"

rs_log "подготовка входа для OPA"
"$(rs_python)" - "$RS_ROOT" "$ARTIFACTS" "$INPUT" "$IMAGE" "$DIGEST" <<'PY'
"""Собирает входные данные политик из Dockerfile и уже готовых отчётов."""
import json
import os
import sys

root, artifacts, target, image_ref, digest = sys.argv[1:6]


def read_text(path):
    """Читает файл, если он есть."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def parse_dockerfile(path):
    """Достаёт базовый образ, USER и наличие HEALTHCHECK."""
    text = read_text(path)
    if not text:
        return {"present": False, "user": "", "base_image": "", "healthcheck": False}

    base_image = ""
    user = ""
    healthcheck = False

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        keyword = line.split(None, 1)[0].upper()
        rest = line[len(keyword):].strip()

        if keyword == "FROM" and not base_image:
            base_image = rest.split()[0] if rest else ""
        elif keyword == "USER":
            user = rest
        elif keyword == "HEALTHCHECK":
            healthcheck = True

    return {
        "present": True,
        "user": user,
        "base_image": base_image,
        "healthcheck": healthcheck,
    }


def image_tag(ref):
    """Извлекает тег из ссылки на образ."""
    if not ref:
        return ""
    if "@" in ref:
        ref = ref.split("@", 1)[0]
    last = ref.rsplit("/", 1)[-1]
    return last.split(":", 1)[1] if ":" in last else ""


def trivy_counts(path):
    """Считает уязвимости по критичности из отчёта Trivy."""
    text = read_text(path)
    if not text:
        return {"available": False, "critical": 0, "high": 0, "total": 0}

    try:
        report = json.loads(text)
    except ValueError:
        return {"available": False, "critical": 0, "high": 0, "total": 0}

    counts = {"CRITICAL": 0, "HIGH": 0}
    total = 0
    for result in report.get("Results") or []:
        for vulnerability in result.get("Vulnerabilities") or []:
            severity = vulnerability.get("Severity")
            total += 1
            if severity in counts:
                counts[severity] += 1

    return {
        "available": True,
        "critical": counts["CRITICAL"],
        "high": counts["HIGH"],
        "total": total,
    }


def sbom_info(path):
    """Берёт количество компонентов из SBOM."""
    text = read_text(path)
    if not text:
        return {"available": False, "components": 0}

    try:
        document = json.loads(text)
    except ValueError:
        return {"available": False, "components": 0}

    return {
        "available": True,
        "components": len(document.get("components") or []),
    }


payload = {
    "image": {
        "ref": image_ref,
        "tag": image_tag(image_ref),
        "digest": digest,
    },
    "dockerfile": parse_dockerfile(os.path.join(root, "Dockerfile")),
    "trivy": trivy_counts(os.path.join(artifacts, "trivy-report.json")),
    "sbom": sbom_info(os.path.join(artifacts, "sbom.json")),
}

with open(target, "w", encoding="utf-8") as handle:
    json.dump(payload, handle, ensure_ascii=False, indent=2)
    handle.write("\n")

print(
    "вход: "
    f"user={payload['dockerfile']['user'] or '<нет>'}, "
    f"base={payload['dockerfile']['base_image'] or '<нет>'}, "
    f"trivy={payload['trivy']['critical']}C/{payload['trivy']['high']}H, "
    f"sbom={payload['sbom']['components']} компонентов"
)
PY

# --- вычисление политик ---------------------------------------------------------

rs_log "применение политик"
if ! "$OPA" eval --format json --data "$POLICY_DIR" --input "$INPUT" "data.release_shield" > "$RAW"; then
	rs_die "opa не смог применить политики"
fi

"$(rs_python)" - "$RAW" "$REPORT" "$DIGEST" <<'PY'
"""Преобразует ответ OPA в отчёт согласованного формата."""
import json
import sys

raw_path, report_path, digest = sys.argv[1:4]

with open(raw_path, "r", encoding="utf-8") as handle:
    raw = json.load(handle)

try:
    verdict = raw["result"][0]["expressions"][0]["value"]
except (KeyError, IndexError):
    raise SystemExit("opa вернул неожиданный ответ: нет result[0].expressions[0].value")

violations = verdict.get("violations") or []
warnings = verdict.get("warnings") or []

report = {
    "allow": bool(verdict.get("allow")),
    "violations": violations,
    "warnings": warnings,
    "image_digest": digest,
}

with open(report_path, "w", encoding="utf-8") as handle:
    json.dump(report, handle, ensure_ascii=False, indent=2)
    handle.write("\n")

print(f"Политики: allow={report['allow']}, нарушений={len(violations)}, замечаний={len(warnings)}")
for violation in violations:
    print(f"  [{violation.get('code')}] {violation.get('message')}")
for warning in warnings:
    print(f"  [{warning.get('code')}] (замечание) {warning.get('message')}")
PY

rs_log "готово: $REPORT"
