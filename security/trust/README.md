# Release Shield — Release Trust

Модуль криптографической защиты релизов.
Разработан командой SCHK, РТУ МИРЭА.

## Возможности

- Формирование Release Manifest.
- Контроль целостности артефактов через SHA-256.
- Привязка отчётов к digest образа, Pipeline ID и Commit SHA.
- Подписание Docker-образов через Cosign.
- Подписание манифеста релиза.
- Проверка цифровых подписей.
- Комплексная проверка перед развёртыванием.
- Запрет развёртывания небезопасного релиза.

## Модули

| Файл | Назначение |
|---|---|
| manifest.py | Формирование манифеста |
| verify.py | Проверка целостности |
| sign.py | Автоматическое подписание |
| predeploy.py | Проверка допуска к развёртыванию |

## Защищаемые артефакты

- sbom.json
- trivy-report.json
- opa-report.json
- gate-decision.json

## Последовательность проверок

1. Формирование отчётов безопасности.
2. Получение решения Security Gate.
3. Формирование Release Manifest.
4. Подписание образа и манифеста.
5. Проверка цифровых подписей.
6. Проверка целостности артефактов.
7. Проверка идентификаторов релиза.
8. Проверка решения Security Gate.
9. Допуск или запрет развёртывания.

## Результаты тестирования

- Python: 84 успешно пройденных теста.
- OPA: 28 успешно пройденных тестов.
- Всего: 112 тестов.
- Добавлено в рамках доработки: 80 тестов.
- Реализовано 16 политик OPA.

## Результаты локальной демонстрации

- Компонентов SBOM: 122.
- Записей графа зависимостей: 104.
- Обнаружено уязвимостей: 377.
- CRITICAL: 2.
- HIGH: 69.
- Подпись образа: действительна.
- Подпись манифеста: действительна.
- Целостность отчётов: подтверждена.
- Решение Security Gate: BLOCKED.
- Итоговое решение: DEPLOYMENT DENIED.
- Код возврата: 1.

## Требования безопасности

Закрытые ключи и пароли не должны храниться
в репозитории.

Доверенный публичный ключ должен поступать
из защищённой конфигурации.

HTTP Registry разрешён только для локального
тестирования.

Развёртывание должно выполняться строго
по проверенному digest.

Наличие цифровой подписи не является
разрешением на развёртывание.

## Ограничения

Сквозной негативный сценарий подтверждён локально.
Позитивный сценарий проверен модульными тестами
с имитацией Cosign.

Интеграция в GitLab CI/CD и реальный позитивный
сценарий требуют дополнительной проверки.

Проверка конфигурации контейнеров реализована
отдельным модулем и требует подключения к CI/CD.

Подписание должно выполняться в изолированном
доверенном окружении.
## Predeploy machine-readable report

Predeploy generates predeploy-report.json in --reports-dir.

Schema version: 1.0.

Check statuses:
- VERIFIED
- FAILED
- NOT_CHECKED

Security Gate statuses:
- ALLOWED
- BLOCKED
- NOT_CHECKED

Predeploy decisions:
- ALLOWED
- DENIED

The report is saved on successful and failed verification.
Deployment is denied if verification or report generation fails.

GitLab CI must publish predeploy-report.json using artifacts:when:always.


## Approved Alpine base image

The OPA-010 allowlist supports:
- python:3.11-slim-bookworm
- python:3.11-alpine3.22

All existing Security Gate thresholds and Release Trust
verification requirements remain unchanged.

Trivy vulnerability detection for Alpine OS packages depends
on Alpine security advisories and available vulnerability data.
Unfixed or unpublished vulnerabilities may not be reported.

Zero HIGH and CRITICAL findings do not guarantee the absence
of vulnerabilities.

All existing security and cryptographic verification
requirements remain mandatory.

