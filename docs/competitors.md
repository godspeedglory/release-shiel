# Анализ аналогов Release Shield

Цель — сравнить подходы к контролю безопасности релиза, а не доказать превосходство над корпоративными платформами. Обзор предварительный: актуальные тарифы и документация в рамках этой проверки не перепроверялись.

| Решение | Основной профиль | SBOM | Контейнеры | Контроль допуска |
|---|---|---|---|---|
| GitLab Ultimate | Безопасность внутри CI/CD | Поддержка | Сканирование | Политики CI/CD |
| Snyk | Анализ кода и зависимостей | Поддержка | Snyk Container | Интеграция с CI |
| Aqua Security | Безопасность облачных приложений | Поддержка | Сканирование | Политики платформы |
| Anchore Enterprise | Анализ состава и образов | Поддержка | Сканирование | Политики платформы |
| OWASP Dependency-Track | Анализ компонентов по SBOM | Импорт и анализ | Не заменяет сканер образов | Через интеграцию |
| Release Shield | Специализированный GitLab-конвейер | CycloneDX | Trivy | OPA и Security Gate |

Коммерческие платформы могут требовать платных лицензий на отдельные функции. Dependency-Track — открытая платформа, но для полного конвейера нужны дополнительные инструменты. Release Shield объединяет открытые компоненты; лицензии всего проекта и стоимость эксплуатации отдельно не оценивались.

## Источники для проверки перед защитой
- https://docs.gitlab.com/user/application_security/
- https://snyk.io/
- https://www.aquasec.com/
- https://anchore.com/
- https://dependencytrack.org/

Не утверждаем отсутствие поддержки ФСТЭК или Astra Linux у конкурентов без отдельной проверки.

## Уточнение по официальной документации (13.12.2026)
- GitLab: сканирование контейнеров доступно на нескольких тарифах; нельзя считать весь функционал платным. https://docs.gitlab.com/user/application_security/container_scanning/
- Snyk: команда container sbom поддерживает CycloneDX и SPDX; документация указывает Enterprise и Early Access. https://docs.snyk.io/developer-tools/snyk-cli/commands/container-sbom
- Anchore: подтверждены SBOM, политики допуска, экспорт и сравнение SBOM. https://docs.anchore.com/current/docs/overview/capabilities/ и https://docs.anchore.com/current/docs/overview/concepts/policy/policies/
- Aqua и Dependency-Track: строки предварительные, детальная проверка документации ещё нужна.
