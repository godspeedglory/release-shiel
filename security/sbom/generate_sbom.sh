#!/usr/bin/env bash
# RELEASE SHIELD — генерация SBOM приложения в формате CycloneDX JSON.
#
# Выход: artifacts/sbom.json
# Код возврата: 0 — отчёт сформирован, ненулевой — техническая ошибка.
#
# Кейс требует «дерево зависимостей приложения», поэтому по умолчанию SBOM
# строится по собранному образу: только там видны транзитивные пакеты
# (fastapi → starlette → anyio) и связи между ними (поле dependencies CycloneDX).
# Скан исходников даёт плоский список прямых зависимостей и графа не содержит.
#
# Переменные окружения:
#   DOCKER_IMAGE_PROD  образ релиза (источник SBOM и привязка дайджеста)
#   SBOM_SOURCE        auto (по умолчанию) | image | project
#   IMAGE_DIGEST       готовый дайджест, если его нельзя определить на месте
#   SECURITY_INSECURE_REGISTRY  true — registry по HTTP без проверки TLS

set -euo pipefail

SECURITY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
. "$SECURITY_DIR/common/lib.sh"

ARTIFACTS="$(rs_artifacts)"
IMAGE="$(rs_image)"
DIGEST="$(rs_image_digest "$IMAGE")"
SYFT="$(rs_tool syft)"
SOURCE="${SBOM_SOURCE:-auto}"
REPORT="$ARTIFACTS/sbom.json"

# --- выбор источника ------------------------------------------------------------

if [ "$SOURCE" = "auto" ]; then
	if [ -n "$IMAGE" ]; then SOURCE="image"; else SOURCE="project"; fi
fi

case "$SOURCE" in
	image)
		[ -n "$IMAGE" ] || rs_die "для SBOM_SOURCE=image нужен DOCKER_IMAGE_PROD"
		TARGET="registry:$IMAGE"
		HOST="${IMAGE%%/*}"
		case "$HOST" in
			*.*|*:*|localhost) ;;
			*) HOST="docker.io" ;;
		esac

		# Авторизация в registry: syft читает эти переменные сам.
		if [ -n "${CI_REGISTRY_USER:-}" ]; then
			export SYFT_REGISTRY_AUTH_AUTHORITY="$HOST"
			export SYFT_REGISTRY_AUTH_USERNAME="$CI_REGISTRY_USER"
			export SYFT_REGISTRY_AUTH_PASSWORD="${CI_REGISTRY_PASSWORD:-}"
			rs_log "registry $HOST: используется авторизация CI"
		fi

		if [ "${SECURITY_INSECURE_REGISTRY:-false}" = "true" ]; then
			# Для HTTP-registry недостаточно отключить проверку TLS — нужно явно
			# разрешить работу по http, иначе syft стучится по https и получает отказ.
			export SYFT_REGISTRY_INSECURE_SKIP_TLS_VERIFY=true
			export SYFT_REGISTRY_INSECURE_USE_HTTP=true
			rs_log "registry $HOST: работа по HTTP, TLS-проверка отключена (локальная инфраструктура)"
		fi
		;;
	project)
		TARGET="dir:$RS_ROOT"
		;;
	*)
		rs_die "неизвестный SBOM_SOURCE=$SOURCE (допустимо: auto, image, project)"
		;;
esac

# --- генерация ------------------------------------------------------------------

rs_log "генерация SBOM: цель $TARGET"

# Каталогер file добавляет тысячи записей о файлах образа, которые не являются
# пакетами и только раздувают SBOM. Для дерева зависимостей нужны только пакеты.
CATALOGERS=(--select-catalogers "-file")

if ! "$SYFT" "$TARGET" -q "${CATALOGERS[@]}" -o "cyclonedx-json=$REPORT"; then
        if [ "${CI:-false}" = "true" ]; then
                rs_die "CI: image SBOM generation failed"
        fi

	if [ "$SOURCE" = "image" ]; then
		rs_log "не удалось просканировать образ — откатываюсь на анализ исходников (без графа зависимостей)"
		SOURCE="project"
		TARGET="dir:$RS_ROOT"
		"$SYFT" "$TARGET" -q "${CATALOGERS[@]}" \
			--exclude "./.tools/**" \
			--exclude "./artifacts/**" \
			--exclude "./.git/**" \
			--exclude "./**/__pycache__/**" \
			-o "cyclonedx-json=$REPORT" || rs_die "syft не смог построить SBOM"
	else
		rs_die "syft не смог построить SBOM"
	fi
fi

[ -s "$REPORT" ] || rs_die "syft не создал artifacts/sbom.json"

# --- проверка и привязка к релизу -----------------------------------------------

"$(rs_python)" - "$REPORT" "$IMAGE" "$DIGEST" "$SOURCE" <<'PY'
"""Проверяет состав SBOM, наличие графа зависимостей и привязывает к релизу."""
import json
import sys

path, image, digest, source = sys.argv[1:5]

with open(path, "r", encoding="utf-8") as handle:
    document = json.load(handle)

components = document.get("components") or []
if not components:
    raise SystemExit("SBOM пуст: ни одного компонента не найдено")

dependencies = document.get("dependencies") or []
edges = sum(len(entry.get("dependsOn") or []) for entry in dependencies)

metadata = document.setdefault("metadata", {})
properties = metadata.setdefault("properties", [])
for name, value in (
    ("release-shield:image", image),
    ("release-shield:image_digest", digest),
    ("release-shield:sbom_source", source),
    ("release-shield:has_dependency_graph", "true" if edges else "false"),
):
    if value:
        properties.append({"name": name, "value": value})

with open(path, "w", encoding="utf-8") as handle:
    json.dump(document, handle, ensure_ascii=False, indent=2)
    handle.write("\n")

transitive = sum(1 for c in components if c.get("type") == "library")
print(
    f"SBOM: {len(components)} компонентов ({transitive} библиотек), "
    f"спецификация {document.get('specVersion')}, "
    f"связей в графе: {edges}"
)
print(f"Образ: {image or 'не задан'}, дайджест: {digest}")

if not edges:
    print(
        "ВНИМАНИЕ: граф зависимостей пуст — кейс требует дерево зависимостей. "
        "Соберите SBOM по образу (SBOM_SOURCE=image).",
        file=sys.stderr,
    )
PY

rs_log "готово: $REPORT"
