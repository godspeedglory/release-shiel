> Исторический материал этапа подготовки. Итоговое состояние, включая деплой по дайджесту в № 7, отражено в [README](../README.md) и [результатах](pipelines.md).

# Release Shield

Прототип автоматизированного контроля безопасности релизов FastAPI в GitLab CI/CD. Команда SCHK, кейс №3.

## Возможности
- Syft: SBOM CycloneDX JSON с зависимостями.
- Trivy: анализ уязвимостей образа.
- OPA: проверка политик допуска.
- Security Gate: ALLOWED/BLOCKED, причины отказа и JSON-артефакты.

## Локальный запуск (Python 3.11, Docker; Bash для security-скриптов)
```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m uvicorn src.app:app --port 8000
```
GET http://localhost:8000/ возвращает `{"status":"ok"}`. Для Windows команды Python доступны в PowerShell; security-скрипты запускайте в Bash/WSL с доступом к Docker.

```bash
export DOCKER_IMAGE_PROD=release-shield:1.0
docker build -t "$DOCKER_IMAGE_PROD" .
bash security/sbom/generate_sbom.sh
bash security/scanning/scan_image.sh
bash security/policies/check_policy.sh
python security/gate/security_gate.py
```
Инструменты загружаются при первом запуске. Для CI необходим настроенный GitLab Runner, registry и параметры окружения деплоя; секреты не публикуются.

## Результаты
В `demo/` сохранены прогоны №3 (BLOCKED, 21 HIGH) и №4 (ALLOWED, 0 HIGH). Решение находится в `gate-decision.json`. В исходном снимке Dockerfile и requirements.txt относятся к состоянию №3; для воспроизведения №4 нужны изменения участника 1.

## Документация
`docs/PROJECT-OVERVIEW.md`, `security/README.md`, `docs/test-cases.md`, `docs/test-report.md`, `docs/efficiency-metrics.md`, `docs/demo-scenario.md`.

## Ограничения
Проверяется образ, не runtime-конфигурация контейнера. Нулевые находки не гарантируют отсутствие уязвимостей. Прототип не является подтверждением аттестации ФСТЭК. Дашборд, паспорт и нормативный отчёт необходимо описать после интеграции.
