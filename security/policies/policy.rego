# RELEASE SHIELD — политики допуска релиза к развёртыванию.
#
# Вход формирует security/policies/check_policy.sh:
#   image       — ссылка, тег, дайджест
#   dockerfile  — базовый образ, USER, наличие HEALTHCHECK
#   trivy       — счётчики уязвимостей (если отчёт уже собран)
#   sbom        — состав (если отчёт уже собран)
#
# Выход: allow (bool), violations (блокирующие причины), warnings (замечания).
# Каждое нарушение имеет стабильный код: он попадает в отчёт и в презентацию.

package release_shield

import rego.v1

# ---------- разбор входных данных ----------

image := object.get(input, "image", {})
image_tag := object.get(image, "tag", "")

dockerfile := object.get(input, "dockerfile", {})
image_user := object.get(dockerfile, "user", "")
base_image := lower(object.get(dockerfile, "base_image", ""))
has_healthcheck := object.get(dockerfile, "healthcheck", false)

trivy := object.get(input, "trivy", {})
trivy_available := object.get(trivy, "available", false)
critical := object.get(trivy, "critical", 0)
high := object.get(trivy, "high", 0)

sbom := object.get(input, "sbom", {})
sbom_available := object.get(sbom, "available", false)
sbom_components := object.get(sbom, "components", 0)

# Базовые образы, снятые с поддержки: обновления безопасности не приходят.
eol_bases := [
	"debian:8", "debian:9", "debian:10",
	"ubuntu:16.04", "ubuntu:18.04",
	"centos:7", "centos:8",
	"python:3.6", "python:3.7", "python:3.8",
]

# ---------- вспомогательные правила ----------

# Пустой USER в Dockerfile означает запуск от root.
runs_as_root if image_user == ""
runs_as_root if lower(image_user) == "root"
runs_as_root if image_user == "0"
runs_as_root if startswith(image_user, "0:")

# A digest-pinned reference is immutable.
digest_pinned if {
    ref := object.get(image, "ref", "")
    digest := object.get(image, "digest", "")
    regex.match("^[^@\\s]+@sha256:[a-f0-9]{64}$", ref)
    endswith(ref, sprintf("@%s", [digest]))
}

tag_is_mutable if {
    image_tag == "latest"
    not digest_pinned
}

tag_is_mutable if {
    image_tag == ""
    not digest_pinned
}

uses_eol_base if {
	some base in eol_bases
	contains(base_image, base)
}

# ---------- блокирующие нарушения ----------

violations contains violation if {
	runs_as_root
	violation := {
		"code": "OPA-001",
		"severity": "high",
		"title": "Контейнер запускается от root",
		"message": sprintf("USER в Dockerfile: %q — процесс получит права root внутри контейнера", [image_user]),
		"remediation": "Добавить в Dockerfile отдельного пользователя и директиву USER (например, USER 10001:10001).",
	}
}

violations contains violation if {
	tag_is_mutable
	violation := {
		"code": "OPA-002",
		"severity": "medium",
		"title": "Изменяемый тег образа",
		"message": sprintf("Образ %q не имеет неизменяемого тега: релиз нельзя однозначно сопоставить с коммитом", [object.get(image, "ref", "")]),
		"remediation": "Тегировать образ по CI_COMMIT_SHA и деплоить по дайджесту.",
	}
}

violations contains violation if {
	trivy_available
	critical > 0
	violation := {
		"code": "OPA-003",
		"severity": "critical",
		"title": "Критические уязвимости в образе",
		"message": sprintf("Обнаружено CRITICAL-уязвимостей: %d", [critical]),
		"remediation": "Обновить затронутые пакеты до версий с исправлением и пересобрать образ.",
	}
}

violations contains violation if {
	trivy_available
	high > 0
	violation := {
		"code": "OPA-004",
		"severity": "high",
		"title": "Уязвимости высокой критичности в образе",
		"message": sprintf("Обнаружено HIGH-уязвимостей: %d", [high]),
		"remediation": "Обновить затронутые пакеты или зафиксировать обоснованное исключение.",
	}
}

# ---------- замечания (не блокируют релиз) ----------

warnings contains warning if {
	uses_eol_base
	warning := {
		"code": "OPA-005",
		"severity": "medium",
		"title": "Базовый образ снят с поддержки",
		"message": sprintf("Базовый образ %q не получает обновлений безопасности", [base_image]),
		"remediation": "Перейти на поддерживаемую базу (Astra Linux, Debian 12, python:3.12-slim).",
	}
}

warnings contains warning if {
	not has_healthcheck
	warning := {
		"code": "OPA-006",
		"severity": "low",
		"title": "Нет HEALTHCHECK",
		"message": "Dockerfile не содержит HEALTHCHECK: платформа не увидит деградацию контейнера",
		"remediation": "Добавить HEALTHCHECK в Dockerfile.",
	}
}

warnings contains warning if {
	sbom_available
	sbom_components == 0
	warning := {
		"code": "OPA-007",
		"severity": "medium",
		"title": "Пустой SBOM",
		"message": "В SBOM нет ни одного компонента",
		"remediation": "Зафиксировать версии зависимостей, чтобы Syft смог построить состав.",
	}
}

# ---------- вердикт ----------

# Значение по умолчанию обязательно: иначе при нарушениях allow был бы
# undefined, а Security Gate ожидает строго bool.
default allow := false

allow if count(violations) == 0

summary := {
	"violations": count(violations),
	"warnings": count(warnings),
}

# ---------- дополнительные проверки ----------

violations contains v if {
    not base_image in {"python:3.11-slim-bookworm", "python:3.11-alpine3.22"}
    v := {"code": "OPA-010", "severity": "high", "title": "Базовый образ вне списка разрешённых", "message": "Базовый образ вне списка разрешённых", "remediation": "Использовать согласованный базовый образ."}
}

violations contains v if {
    not regex.match("^sha256:[a-f0-9]{64}$", object.get(image, "digest", ""))
    v := {"code": "OPA-011", "severity": "high", "title": "Некорректный digest", "message": "Некорректный digest", "remediation": "Передать SHA-256 digest образа."}
}
