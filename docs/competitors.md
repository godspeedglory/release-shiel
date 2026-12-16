# Анализ аналогов Release Shield 2.0

**Дата сверки: 16.12.2026.** Цель — сравнить подходы к контролю безопасности
релиза, а не доказать превосходство над корпоративными платформами. Сравнение
выполнено по публичной документации и не заменяет собственного испытания
конкурентов. Тарифы и состав функций меняются: перед защитой ссылки стоит
перепроверить.

## 1. Матрица по критериям задания

Обозначения: **да** — штатная возможность; **частично** — есть только в составе
другого продукта/тарифа или не покрывает весь сценарий; **нет** — не заявлено;
**н/д** — не удалось подтвердить по публичным источникам.

| Критерий | Release Shield 2.0 | GitLab | Snyk | Anchore | Aqua Security | Dependency-Track |
|---|---|---|---|---|---|---|
| Генерация SBOM | Да: CycloneDX 1.7 с графом (Syft, по образу) | Да: CycloneDX в container scanning; SBOM доступен на Free/Premium/Ultimate | Да: SBOM контейнера (CycloneDX/SPDX), улучшенное тестирование SBOM в Early Access | Да: Syft (open source) и Enterprise | Да: Trivy (open source) и платформа | Частично: сам SBOM не строит, импортирует и анализирует |
| Сканирование уязвимостей | Да: Trivy (ОС + Python), пороги в Gate | Да: container scanning (tier зависит от функции), vulnerability management | Да: Snyk Container и Snyk Open Source | Да: Grype и policy engine Enterprise с EPSS/KEV | Да: Trivy + CNAPP | Частично: анализ уязвимостей компонентов по SBOM, без сканирования ОС образа |
| Политики безопасности | Да: OPA/Rego (16 правил), Policy as Code | Да: security policies в YAML; MR approval policies — Ultimate | Да: правила/политики организации, .snyk | Да: JSON-политики (gates/triggers), не Rego | Да: проприетарные assurance-политики | Да: с 5.0 политики на CEL |
| Автоматическая блокировка релиза | Да: Security Gate блокирует deploy; подтверждено на Pipeline № 3 | Частично: MR approval policies (Ultimate), правила CI; контейнер-сканирование чаще отчётное | Да: через exit code CLI/PR-проверки в CI | Да: policy verdict, CI и admission controller | Да: admission controller в Kubernetes | Частично: алерты и API, нативной блокировки нет |
| Криптографические подписи | Да: Cosign (образ + манифест), verify перед деплоем — модуль Trust; полный позитивный прогон в CI не подтверждён | Частично: подпись Cosign возможна через CI-жобы и хранится в Artifact Registry; встроенного принуждения к проверке не заявлено | Нет: не основной профиль | Частично: anchorectl умеет verify по cosign-ключу | Да: подпись и проверка в admission controller (совместно с Cosign) | Нет |
| Контроль безопасности после выпуска | Частично: Guardian реализуется; повторное сканирование по расписанию ещё не в CI | Да: Container Scanning for Registry (Ultimate) и Continuous Vulnerability Scanning | Да: `snyk container monitor` (периодичность по умолчанию — ежедневно) | Да: периодическая переоценка образов в Enterprise | Да: runtime protection, детект дрейфа | Да: непрерывный мониторинг компонентов по SBOM |
| Рекомендации по устранению | Да: Advisor — фиксированная версия, действие, команда; для CVE без фикса — компенсирующие меры | Да: remediation advice в отчётах уязвимостей | Да: советы по обновлению, upgrade-PR | Да: рекомендации в policy remediation | Да: рекомендации по исправлению | Частично: данные CVE и версии; автоматических рекомендаций мало |
| Формирование отчётных документов | Да: автоматический PDF-паспорт релиза + JSON | Да: security dashboard, vulnerability/compliance reports (часть — Ultimate) | Да: отчёты и API | Да: отчёты и экспорт SBOM | Да: отчёты/комплаенс-отчёты | Да: отчёты по BOM/портфелю, API |
| Возможность локального развёртывания | Да: self-hosted GitLab CE, все инструменты бесплатны | Да: self-managed; но часть security-функций — платные тарифы | Частично: в основном SaaS; есть Snyk Broker и Local Engine для Enterprise | Да: Syft/Grype локально, Enterprise — self-hosted | Да: платформа on-prem/cloud | Да: self-hosted |
| Необходимость коммерческих лицензий | Нет: OSS-стек (GitLab CE, Trivy, Syft, OPA, Cosign) | Частично: CE бесплатен, security policies — Ultimate | Да для команд: free tier ограничен | Частично: Syft/Grype OSS, Enterprise — платный | Да: платформа коммерческая; Trivy OSS бесплатен | Нет: Apache 2.0 |

## 2. Краткие выводы

- **GitLab** — самая близкая платформа по модели «безопасность внутри CI/CD».
  Контейнер-сканирование и SBOM доступны шире, чем только Ultimate, но ключевые
  средства принуждения (MR approval policies) — Ultimate. Готовой связки
  «OPA + блокировка деплоя + подпись манифеста» из коробки нет, она собирается
  из компонентов.
- **Snyk** — сильный коммерческий SaaS для разработчиков: хорошие рекомендации,
  upgrade-PR, ежедневный мониторинг образа. Но это внешний сервис: подписи и
  полностью локальный контур — не его профиль.
- **Anchore** — ближе всего по идеологии: Syft/Grype, SBOM-центричность,
  политики и admission controller. Политики описаны JSON, а не Rego.
- **Aqua Security** — самая широкая CNAPP-платформа: подписи, runtime-защита,
  admission control. Коммерческая и избыточная для небольшой команды.
- **OWASP Dependency-Track** — бесплатный self-hosted анализ SBOM и мониторинг
  компонентов. Не сканирует образы ОС и не является «турникетом» релиза.
- **Release Shield 2.0** — не конкурирует по ширине с CNAPP. Его ниша —
  компактный, бесплатный и проверяемый контур для GitLab: OPA-политики как код,
  один Security Gate, криптографическая целостность артефактов и автоматический
  паспорт релиза, пригодный для доказательной базы.

## 3. Честные ограничения сравнения

- Возможности конкурентов проверялись по документации, а не испытаниями на стенде.
- Сравнение не учитывает стоимость внедрения, трудозатраты и зрелость поддержки.
- Release Shield — прототип: Guardian, Rollback и HTTPS Registry ещё не доведены
  до подтверждённого состояния (см. `limitations.md`).
- Не заявляем отсутствие поддержки ФСТЭК или Astra Linux у конкурентов — это не
  проверялось.

## 4. Источники

- GitLab: [container scanning](https://docs.gitlab.com/user/application_security/container_scanning/),
  [plantier container scanning](https://about.gitlab.com/pt-br/blog/complete-guide-to-gitlab-container-scanning/),
  [merge request approval policies](https://gitlab.com/gitlab-org/gitlab/-/raw/master/doc/user/application_security/policies/merge_request_approval_policies.md),
  [подпись и проверка образов в Artifact Registry](https://gitlab.com/gitlab-org/ops/artifact-registry/-/merge_requests/3836/diffs),
  [примеры Sigstore/Cosign в CI](https://docs.gitlab.cn/docs/jh/ci/yaml/signing_examples/).
- Snyk: [container sbom](https://docs.snyk.io/developer-tools/snyk-cli/commands/container-sbom),
  [container monitor](https://docs.snyk.io/developer-tools/snyk-cli/commands/container-monitor),
  [Snyk Broker](https://docs.snyk.io/platform-administration/snyk-broker/snyk-broker),
  [Snyk Code Local Engine](https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-code/snyk-code-local-engine).
- Anchore: [policy](https://docs.anchore.com/6.2/_print/docs/overview/concepts/policy/),
  [архитектура](https://docs.anchore.com/current/docs/overview/architecture/),
  [Kubernetes admission controller](https://docs.anchore.com/5.0/docs/configuration/integration/kubernetes/_print/).
- Aqua: [security review blog](https://safeguard.sh/resources/blog/container-image-signing).
- OWASP Dependency-Track: [5.0 GA](https://owasp.org/news/owasp-dependency-track-5-0-is-now-generally-available).
