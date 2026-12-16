# Advisor и PDF-паспорт: интеграция

Два новых модуля Release Shield 2.0, реализованных участником №5.

| Модуль | Команда | Выход |
|---|---|---|
| Advisor | `python -m advisor.recommend --report artifacts/trivy-report.json --output artifacts/advisor-report.json` | `advisor-report.json` |
| PDF-паспорт | `python -m passport.generate --reports-dir artifacts --output artifacts/release-passport.pdf` | `release-passport.pdf` (+ JSON через `--data-output`) |

Зависимость для PDF: `pip install -r requirements-docs.txt` (reportlab 5.1.3).

## Advisor

Вход — стандартный JSON Trivy (`artifacts/trivy-report.json`). Выход — JSON с
полями для дашборда:

- `recommendations[]` — по пакетам: `package`, `ecosystem`, `installed_version`,
  `fixed_version`, `severity`, `priority`, `has_fix`, `fully_fixable`, `action`
  (`upgrade` / `upgrade_and_mitigate` / `mitigate`), `recommendation`, `actions[]`,
  `vulnerabilities[]`, `unfixable_vulnerabilities[]`;
- `vulnerabilities[]` — по каждой уязвимости: `vulnerability` (CVE), `package`,
  `severity`, `installed_version`, `fixed_version`, `has_fix`, `action`,
  `recommendation`, `reference`;
- `summary` — всего уязвимостей, разбивка по уровням, число пакетов и исправимых;
- `disclaimer` — предупреждение о необходимости повторных тестов и сканирования.

Если `FixedVersion` пустой, `has_fix=false`, `action=mitigate`, рекомендация
предлагает удалить/заменить пакет, ограничить влияние и отслеживать обновление.

## PDF-паспорт

Читает каталог отчётов (`gate-decision.json` обязателен; `sbom.json`,
`trivy-report.json`, `opa-report.json`, `predeploy-report.json`, `image-digest.txt`
— по наличию). Секции: идентификация релиза, результаты проверок, Release Shield
Trust, причины блокировки, рекомендации Advisor, контрольные суммы исходных
артефактов, оговорка. Отсутствие Trust-отчёта отражается явно («не предоставлен»).

## Как встроить в CI (задача участника №1)

```yaml
advisor-job:
  stage: security-gate
  image: python:3.11-slim-bookworm
  needs:
    - job: security-gate-job
      artifacts: true
    - job: trivy-job
      artifacts: true
  script:
    - python -m advisor.recommend --report artifacts/trivy-report.json --output artifacts/advisor-report.json
  artifacts:
    when: always
    paths:
      - artifacts/advisor-report.json

passport-job:
  stage: security-gate
  image: python:3.11-slim-bookworm
  needs:
    - job: security-gate-job
      artifacts: true
    - job: advisor-job
      artifacts: true
  before_script:
    - pip install -r requirements-docs.txt
  script:
    - python -m passport.generate --reports-dir artifacts --output artifacts/release-passport.pdf
  artifacts:
    when: always
    paths:
      - artifacts/release-passport.pdf
```

Замечания: паспорт стоит формировать даже при BLOCKED — оставлять
`when: always`. Если CI ещё не отдаёт `predeploy-report.json` в артефактах,
раздел Trust будет с пометкой «не предоставлен» (это честно, не ошибка).

## Дашборд (участник №3)

- Advisor: отрисовать `advisor-report.json` или отдельные `recommendations` /
  `vulnerabilities` — для каждой уязвимости доступны пакет, CVE, уровень,
  установленная и исправленная версия, признак отсутствия фикса и рекомендация.
- Паспорт: кнопка «Скачать PDF» может открывать `release-passport.pdf`, который
  генерирует `passport-job` (или дашборд вызывает команду сам).
