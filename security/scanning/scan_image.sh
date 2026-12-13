#!/usr/bin/env bash
# RELEASE SHIELD — сканирование контейнера на уязвимости.
#
# Выход: artifacts/trivy-report.json (стандартный JSON-отчёт Trivy)
# Код возврата: 0 — отчёт сформирован (даже при найденных уязвимостях),
#               ненулевой — техническая ошибка.
#
# Переменные окружения:
#   DOCKER_IMAGE_PROD      образ релиза
#   TRIVY_IGNORE_UNFIXED   1 (по умолчанию) — только исправимые уязвимости,
#                          0 — полный отчёт, включая те, для которых нет фикса
#   SECURITY_INSECURE_REGISTRY  true — registry по HTTP без проверки TLS
#
# Источник образа: локальный Docker, если он доступен (локальный запуск),
# иначе registry по сети (задание CI, где Docker нет).

set -euo pipefail

SECURITY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
. "$SECURITY_DIR/common/lib.sh"

ARTIFACTS="$(rs_artifacts)"
IMAGE="$(rs_image)"
TRIVY="$(rs_tool trivy)"
REPORT="$ARTIFACTS/trivy-report.json"

[ -n "$IMAGE" ] || rs_die "переменная DOCKER_IMAGE_PROD не задана"

# База уязвимостей Trivy весит около 2 ГБ. Держим её в .tools, чтобы она
# переиспользовалась между запусками и могла кэшироваться в CI.
export TRIVY_CACHE_DIR="${TRIVY_CACHE_DIR:-$RS_TOOLS_DIR/cache/trivy}"
mkdir -p "$TRIVY_CACHE_DIR"

TRIVY_ARGS=(image --quiet --scanners vuln --format json --output "$REPORT")

if [ "${TRIVY_IGNORE_UNFIXED:-1}" = "1" ]; then
	TRIVY_ARGS+=(--ignore-unfixed)
	rs_log "учитываются только исправимые уязвимости (TRIVY_IGNORE_UNFIXED=0 — полный отчёт)"
fi

if rs_docker_available; then
	rs_log "источник образа: локальный Docker"
	TRIVY_ARGS+=("$IMAGE")
else
	rs_log "источник образа: registry (локального Docker нет)"
	TRIVY_ARGS+=(--image-src remote)

	if [ -n "${CI_REGISTRY_USER:-}" ]; then
		TRIVY_ARGS+=(--username "$CI_REGISTRY_USER" --password "${CI_REGISTRY_PASSWORD:-}")
	fi

	if [ "${SECURITY_INSECURE_REGISTRY:-auto}" = "true" ] || rs_is_local_registry "$IMAGE"; then
		rs_log "registry считается недоверенным по TLS — включаю --insecure"
		TRIVY_ARGS+=(--insecure)
	fi

	TRIVY_ARGS+=("$IMAGE")
fi

rs_log "сканирование: $IMAGE"
if ! "$TRIVY" "${TRIVY_ARGS[@]}"; then
	rs_die "trivy завершился с ошибкой (образ недоступен или registry не отвечает)"
fi

[ -s "$REPORT" ] || rs_die "trivy не создал artifacts/trivy-report.json"

# Проверка, что скан действительно что-то нашёл: пустой отчёт — это не «чисто».
"$(rs_python)" - "$REPORT" <<'PY'
"""Проверяет отчёт Trivy и печатает сводку по критичности."""
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    report = json.load(handle)

results = report.get("Results") or []
if not results:
    raise SystemExit(
        "Trivy не нашёл в образе пакетов: скан не состоялся, отчёт нельзя считать достоверным"
    )

counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
for result in results:
    for vulnerability in result.get("Vulnerabilities") or []:
        severity = vulnerability.get("Severity", "UNKNOWN")
        counts[severity] = counts.get(severity, 0) + 1

print(
    "Trivy: "
    + ", ".join(f"{name}={value}" for name, value in counts.items())
    + f"; всего={sum(counts.values())}"
)
for result in results:
    print(f"  {result.get('Target')}: {len(result.get('Vulnerabilities') or [])}")
PY

rs_log "готово: $REPORT"
