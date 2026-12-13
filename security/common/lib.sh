#!/usr/bin/env bash
# Общие функции модулей безопасности RELEASE SHIELD.
#
# Подключение:
#   . "$(cd "$(dirname "${BASH_SOURCE[0]}")/../common" && pwd)/lib.sh"
#
# Все пути считаются от корня репозитория, поэтому скрипты можно запускать
# из любого каталога.

RS_SECURITY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RS_ROOT="$(cd "$RS_SECURITY_DIR/.." && pwd)"
RS_TOOLS_DIR="${RS_TOOLS_DIR:-$RS_ROOT/.tools}"

rs_log() {
	printf '[security] %s\n' "$*" >&2
}

rs_die() {
	printf '[security] ОШИБКА: %s\n' "$*" >&2
	exit 1
}

rs_python() {
	if command -v python3 >/dev/null 2>&1; then
		printf 'python3'
	elif command -v python >/dev/null 2>&1; then
		printf 'python'
	else
		rs_die "не найден python3 (он обязателен для скачивания инструментов)"
	fi
}

rs_artifacts() {
	mkdir -p "$RS_ROOT/artifacts"
	printf '%s' "$RS_ROOT/artifacts"
}

# rs_tool <имя> — путь к инструменту; при отсутствии скачивает в .tools/bin.
rs_tool() {
	local name="$1"

	if command -v "$name" >/dev/null 2>&1; then
		command -v "$name"
		return 0
	fi

	if [ -x "$RS_TOOLS_DIR/bin/$name" ]; then
		printf '%s' "$RS_TOOLS_DIR/bin/$name"
		return 0
	fi

	rs_log "инструмент $name не найден — скачиваю в $RS_TOOLS_DIR"
	mkdir -p "$RS_TOOLS_DIR/bin"
	# Сам себя исключаем из git: бинарники не должны попасть в репозиторий.
	[ -f "$RS_TOOLS_DIR/.gitignore" ] || printf '*\n' > "$RS_TOOLS_DIR/.gitignore"
	if ! "$(rs_python)" "$RS_SECURITY_DIR/common/tools.py" "$name" "$RS_TOOLS_DIR" >&2; then
		rs_die "не удалось установить $name"
	fi

	[ -x "$RS_TOOLS_DIR/bin/$name" ] || rs_die "после установки не найден $RS_TOOLS_DIR/bin/$name"
	printf '%s' "$RS_TOOLS_DIR/bin/$name"
}

rs_image() {
	printf '%s' "${DOCKER_IMAGE_PROD:-}"
}

rs_docker_available() {
	command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1
}

# rs_is_local_registry — registry в CI поднят локально по HTTP.
rs_is_local_registry() {
	local image="$1"
	case "$image" in
		localhost*|127.0.0.1*|0.0.0.0*) return 0 ;;
		*) return 1 ;;
	esac
}

# rs_image_digest [image] — SHA256-дайджест образа.
# Порядок: IMAGE_DIGEST из окружения, локальный Docker, Docker Registry API.
rs_image_digest() {
	local image="${1:-$(rs_image)}"
	local digest

	if [ -n "${IMAGE_DIGEST:-}" ]; then
		printf '%s' "$IMAGE_DIGEST"
		return 0
	fi

	[ -n "$image" ] || { printf 'unknown'; return 0; }

	if rs_docker_available; then
		digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$image" 2>/dev/null || true)"
		if [ -n "$digest" ]; then
			printf '%s' "${digest#*@}"
			return 0
		fi
		digest="$(docker image inspect --format '{{.Id}}' "$image" 2>/dev/null || true)"
		if [ -n "$digest" ]; then
			printf '%s' "$digest"
			return 0
		fi
	fi

	digest="$("$(rs_python)" "$RS_SECURITY_DIR/common/registry.py" "$image" 2>/dev/null || true)"
	if [ -n "$digest" ] && [ "$digest" != "None" ]; then
		printf '%s' "$digest"
		return 0
	fi

	rs_log "дайджест образа $image не определён (укажите IMAGE_DIGEST при интеграции)"
	printf 'unknown'
}
