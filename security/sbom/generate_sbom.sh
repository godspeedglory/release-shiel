#!/usr/bin/env bash
# RELEASE SHIELD — генерация SBOM приложения в формате CycloneDX JSON.
#
# Выход: artifacts/sbom.json
# Код возврата: 0 — отчёт сформирован, ненулевой — техническая ошибка.
#
# Переменные окружения:
#   DOCKER_IMAGE_PROD  образ релиза (для привязки SBOM к дайджесту)
#   SBOM_SOURCE        project (по умолчанию) | image
#   IMAGE_DIGEST       готовый дайджест, если его нельзя определить на месте
#   SBOM_FORMAT        json (по умолчанию) — оставлено для совместимости

set -euo pipefail

SECURITY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
. "$SECURITY_DIR/common/lib.sh"

ARTIFACTS="$(rs_artifacts)"
IMAGE="$(rs_image)"
DIGEST="$(rs_image_digest "$IMAGE")"
SYFT="$(rs_tool syft)"
SOURCE="${SBOM_SOURCE:-project}"

case "$SOURCE" in
	project)
		TARGET="dir:$RS_ROOT"
		;;
	image)
		[ -n "$IMAGE" ] || rs_die "для SBOM_SOURCE=image нужен DOCKER_IMAGE_PROD"
		rs_docker_available || rs_die "SBOM_SOURCE=image требует локальный Docker (в CI используйте project)"
		TARGET="docker:$IMAGE"
		;;
	*)
		rs_die "неизвестный SBOM_SOURCE=$SOURCE (допустимо: project, image)"
		;;
esac

rs_log "генерация SBOM: цель $TARGET"

# Служебные каталоги не описывают приложение и только засоряют SBOM.
# Syft принимает только относительные шаблоны (./, */, **/).
EXCLUDES=()
if [ "$SOURCE" = "project" ]; then
	EXCLUDES=(
		--exclude "./.tools/**"
		--exclude "./artifacts/**"
		--exclude "./.git/**"
		--exclude "./**/__pycache__/**"
	)
fi

if ! "$SYFT" "$TARGET" -q "${EXCLUDES[@]}" -o "cyclonedx-json=$ARTIFACTS/sbom.json"; then
	rs_die "syft не смог построить SBOM"
fi

[ -s "$ARTIFACTS/sbom.json" ] || rs_die "syft не создал artifacts/sbom.json"

# Привязка к дайджесту образа + проверка, что SBOM не пустой.
"$(rs_python)" - "$ARTIFACTS/sbom.json" "$IMAGE" "$DIGEST" <<'PY'
"""Дополняет SBOM свойствами релиза и проверяет состав."""
import json
import sys

path, image, digest = sys.argv[1], sys.argv[2], sys.argv[3]

with open(path, "r", encoding="utf-8") as handle:
    document = json.load(handle)

components = document.get("components") or []
if not components:
    raise SystemExit("SBOM пуст: ни одного компонента не найдено")

metadata = document.setdefault("metadata", {})
properties = metadata.setdefault("properties", [])
for name, value in (
    ("release-shield:image", image),
    ("release-shield:image_digest", digest),
):
    if value:
        properties.append({"name": name, "value": value})

with open(path, "w", encoding="utf-8") as handle:
    json.dump(document, handle, ensure_ascii=False, indent=2)
    handle.write("\n")

print(f"SBOM: {len(components)} компонентов, спецификация {document.get('specVersion')}")
print(f"Образ: {image or 'не задан'}, дайджест: {digest}")
PY

rs_log "готово: $ARTIFACTS/sbom.json"
