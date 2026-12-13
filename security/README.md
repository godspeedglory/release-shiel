# Модули безопасности RELEASE SHIELD

Реализация блока участника №2: SBOM, сканирование образа, политики допуска.
Модули встраиваются в существующий Security Gate и не меняют его логику.

## Что реализовано

| Скрипт | Выход | Формат |
|---|---|---|
| `security/sbom/generate_sbom.sh` | `artifacts/sbom.json` | CycloneDX JSON |
| `security/scanning/scan_image.sh` | `artifacts/trivy-report.json` | стандартный JSON Trivy |
| `security/policies/check_policy.sh` | `artifacts/opa-report.json` | `{"allow": bool, "violations": [...]}` |
| `security/policies/policy.rego` | — | правила допуска |
| `security/common/*` | — | общие функции, загрузка инструментов, дайджест |

Все три скрипта возвращают `0`, если отчёт сформирован (даже при найденных
нарушениях), и ненулевой код при технической ошибке — как и требовалось.

## Запуск

Локально (нужен только `python3` и Docker, если образ локальный):

```bash
export DOCKER_IMAGE_PROD=release-shield:1.0
bash security/sbom/generate_sbom.sh
bash security/scanning/scan_image.sh
bash security/policies/check_policy.sh
python security/gate/security_gate.py
```

В CI (Docker нет — скрипты идут в registry сами):

```bash
export DOCKER_IMAGE_PROD="$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA"
export SECURITY_INSECURE_REGISTRY=true   # локальный GitLab по HTTP
bash security/scanning/scan_image.sh
```

Тесты политик:

```bash
bash security/policies/check_policy.sh --test    # 11/11 PASS
```

## Инструменты

В заданиях CI образ `python:3.11-slim-bookworm`, где нет ни trivy, ни syft, ни opa,
и нет Docker. Поэтому скрипты **скачивают инструменты сами** в `.tools/bin`
(`security/common/tools.py`), сверяя SHA-256 с официальным файлом релиза:

| Инструмент | Версия | Размер |
|---|---|---|
| Trivy | 0.77.0 | ~53 МБ |
| Syft | 1.57.2 | ~31 МБ |
| OPA | 1.23.2 | ~65 МБ |

`.tools/` самоисключается из git (создаётся `.tools/.gitignore`).
Если инструмент уже есть в `PATH`, он используется и ничего не скачивается.

## Переменные окружения

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `DOCKER_IMAGE_PROD` | — | проверяемый образ |
| `IMAGE_DIGEST` | автопределение | готовый sha256, если определить на месте нельзя |
| `TRIVY_IGNORE_UNFIXED` | `1` | только исправимые уязвимости; `0` — все |
| `SECURITY_INSECURE_REGISTRY` | авто | registry по HTTP (`--insecure`) |
| `SBOM_SOURCE` | `project` | `project` — по репозиторию, `image` — по образу (нужен Docker) |
| `TRIVY_CACHE_DIR` | `.tools/cache/trivy` | база уязвимостей (~2 ГБ), переиспользуется между запусками |
| `RS_TOOLS_DIR` | `.tools` | куда ставить инструменты |

## Отчёты

`artifacts/opa-report.json` — ровно тот формат, что ожидает gate, плюс два поля:

```json
{
  "allow": false,
  "violations": [
    {
      "code": "OPA-004",
      "severity": "high",
      "title": "Уязвимости высокой критичности в образе",
      "message": "Обнаружено HIGH-уязвимостей: 21",
      "remediation": "Обновить затронутые пакеты или зафиксировать обоснованное исключение."
    }
  ],
  "warnings": [],
  "image_digest": "sha256:ad4733…"
}
```

`warnings` — замечания, которые не блокируют релиз (EOL-база, нет HEALTHCHECK).
`image_digest` — привязка отчёта к дайджесту образа; это и есть согласуемый формат.
Дайджест также попадает в `sbom.json` как свойство `release-shield:image_digest`
и в отчёт Trivy (поле `Metadata.RepoDigests`).

Примеры реальных отчётов: `security/examples/passed/` и `security/examples/blocked/`
(полные наборы из четырёх файлов, включая `gate-decision.json`).

## Правила политик

| Код | Проверка | Блокирует |
|---|---|---|
| OPA-001 | контейнер от root | да |
| OPA-002 | изменяемый тег (`latest`) | да |
| OPA-003 | CRITICAL в образе | да |
| OPA-004 | HIGH в образе | да |
| OPA-005 | база снята с поддержки | нет |
| OPA-006 | нет `HEALTHCHECK` | нет |
| OPA-007 | пустой SBOM | нет |

## Результаты тестирования

Прогон в контейнере `python:3.11-slim-bookworm` (точная копия окружения CI),
образ публиковался в локальный registry, сканирование шло по сети.

| Образ | Находки Trivy | OPA | Gate |
|---|---|---|---|
| Исходный (`RELEASE_SHIELD_v2` как есть) | 21 HIGH | `allow=false` | **BLOCKED** (SG-004, SG-006) |
| + `apt-get upgrade` + удаление pip/setuptools/wheel | 3 HIGH | `allow=false` | **BLOCKED** (SG-004, SG-006) |
| + обновление `fastapi`/`uvicorn` | 0 | `allow=true` | **ALLOWED** |

Тесты политик: `11/11 PASS`. Синтаксис скриптов проверен `bash -n`.

## Важно для интеграции: порог `max_high: 0` сейчас недостижим

Текущий образ стабильно блокируется, и это не ошибка модулей. Разбор 21 HIGH:

| Источник | Кол-во | Как закрыть |
|---|---|---|
| Пакеты ОС (debian 12.15) | 16 | `apt-get update && apt-get upgrade -y` в Dockerfile |
| `wheel`, `jaraco.context` из базового образа | 2 | удалить `pip`/`setuptools`/`wheel` из runtime-слоя |
| `starlette 0.46.2` (приходит с `fastapi 0.115.11`) | 3 | обновить `fastapi`/`uvicorn` в `requirements.txt` |

Если применить все три правки, gate выдаёт `RELEASE ALLOWED` — проверено.

Альтернатива правкам: изменить политику — например, блокировать только CRITICAL,
а HIGH учитывать отдельным порогом. Это решение участника №1 (владелец gate),
модули поддержат любой вариант через `security/gate/config.json`.

## Особенности работы в CI

Проверено на реальном пайплайне №3 (см. `security/verification-pipeline-3.md`).

- **Три задания идут параллельно и не видят отчётов друг друга.** `opa-job` не
  получает `trivy-report.json`, поэтому правила OPA-003/OPA-004 (уязвимости) в CI
  молчат, а блокировку по уязвимостям делает gate кодом SG-004. Вердикт верный.
  Если нужно, чтобы политика тоже видела уязвимости, добавьте в `opa-job`:
  `dependencies: [trivy-job, sbom-job]`.
- **Кэшируйте `.tools/cache/trivy`.** База уязвимостей (~2 ГБ) скачивается при
  первом запуске; без кэша каждое задание тратит на это время.
- **Дайджест** лежит в трёх местах и совпадает: `image_digest` в `opa-report.json`,
  `release-shield:image_digest` в `sbom.json`, `Metadata.RepoDigests` в отчёте
  Trivy. В `gate-decision.json` дайджеста нет — это файл gate.

## Ограничения

- `trivy` по умолчанию считает только исправимые уязвимости (`TRIVY_IGNORE_UNFIXED=1`).
  Иначе порог `0 HIGH` невыполним ни на одном базовом образе: часть находок
  закрывается только обновлением дистрибутива.
- Проверяется образ, а не работающий контейнер: `--cap-drop`, `--read-only`,
  `no-new-privileges` из `deploy-job` политикой не проверяются (это runtime-настройки).
- В режиме `SBOM_SOURCE=project` SBOM описывает прямые зависимости из
  `requirements.txt`; транзитивные видны в отчёте Trivy.
- База Trivy (~2 ГБ) скачивается при первом запуске. В CI её стоит кэшировать
  каталогом `.tools/cache/trivy`, иначе задание будет тратить время на загрузку.
