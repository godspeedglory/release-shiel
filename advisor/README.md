# Release Shield Advisor

Модуль автоматически формирует рекомендации по устранению уязвимостей на основе
отчёта Trivy. Он не использует платные API и нейросети: все выводы строятся по
данным отчёта (имя пакета, установленная версия, версия с исправлением, уровень
опасности).

## Запуск

```bash
python -m advisor.recommend \
    --report artifacts/trivy-report.json \
    --output artifacts/advisor-report.json
```

Параметры:

| Параметр | По умолчанию | Назначение |
|---|---|---|
| `--report` | `artifacts/trivy-report.json` | входной JSON-отчёт Trivy |
| `--output` | `artifacts/advisor-report.json` | файл с рекомендациями |
| `--quiet` | — | не печатать сводку в консоль |

Код возврата 0 — отчёт сформирован, ненулевой — ошибка чтения/записи.

## Что формируется

```jsonc
{
  "schema_version": "1.0",
  "tool": "release-shield-advisor",
  "generated_at": "2026-12-16T12:00:00+00:00",
  "source": {
    "report": "trivy-report.json",
    "image": "registry/app:abc123",
    "image_digest": "sha256:…",
    "scan_created_at": "…",
    "os": "debian 12.15"
  },
  "summary": {
    "total_vulnerabilities": 21,
    "by_severity": {"CRITICAL": 0, "HIGH": 21, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
    "packages": 10,
    "packages_with_fix": 10,
    "packages_without_fix": 0,
    "vulnerabilities_with_fix": 21,
    "vulnerabilities_without_fix": 0
  },
  "recommendations": [
    {
      "package": "starlette",
      "ecosystem": "python",
      "installed_version": "0.46.2",
      "fixed_version": "1.3.1",
      "has_fix": true,
      "fully_fixable": true,
      "severity": "HIGH",
      "priority": 2,
      "action": "upgrade",
      "recommendation": "Обновить starlette с 0.46.2 до 1.3.1 или новее (3 уязвимости).",
      "actions": [
        "Обновить зависимость: pip install \"starlette>=1.3.1\"",
        "Зафиксировать новую версию в requirements.txt.",
        "Пересобрать образ, повторить тесты и сканирование Trivy."
      ],
      "vulnerabilities": ["CVE-2025-62727", "CVE-2026-48818", "CVE-2026-54283"],
      "unfixable_vulnerabilities": []
    }
  ],
  "vulnerabilities": [
    {
      "vulnerability": "CVE-2025-62727",
      "package": "starlette",
      "ecosystem": "python",
      "severity": "HIGH",
      "priority": 2,
      "title": "…",
      "installed_version": "0.46.2",
      "fixed_version": "0.49.1",
      "has_fix": true,
      "action": "upgrade",
      "recommendation": "Обновить starlette до 0.49.1 или новее.",
      "reference": "…",
      "target": "Python"
    }
  ],
  "disclaimer": "…"
}
```

## Правила

- **Группировка.** Рекомендации группируются по пакету и установленной версии;
  одна запись `recommendations` может закрывать несколько CVE одним обновлением.
- **Целевая версия.** Если у CVE пакета разные версии исправления, выбирается
  старшая — она закрывает все уязвимости группы.
- **Приоритет.** `CRITICAL=1`, `HIGH=2`, `MEDIUM=3`, `LOW=4`, `UNKNOWN=5`;
  список отсортирован по приоритету, затем по имени пакета.
- **Без исправления.** Если у всех CVE пакета `FixedVersion` пустой, `has_fix` =
  `false`, `action` = `mitigate`: проверить использование пакета, удалить или
  заменить, ограничить влияние, принять остаточный риск, отслеживать обновление.
- **Смешанный случай.** Если часть CVE исправима, а часть нет — `action` =
  `upgrade_and_mitigate`, в отчёте отдельно перечислены `unfixable_vulnerabilities`.
- **Честность.** Модуль не гарантирует безопасность обновления: в каждом отчёте
  есть `disclaimer` и шаг «пересобрать образ, повторить тесты и сканирование».

## Интеграция с дашбордом

Дашборд может читать `advisor-report.json` как есть: для каждой уязвимости есть
`package`, `vulnerability` (CVE), `severity`, `installed_version`,
`fixed_version`, `has_fix`, `action`, `recommendation`. Поля `recommendations`
удобны для сводного списка «что обновить».

## Ограничения

- Данные ограничены тем, что сообщил Trivy: модуль не проверяет совместимость
  версий и не запускает обновление.
- Для ОС-пакетов рекомендуется обновление базового образа, для Python — pip.
- Версии сравниваются эвристически (числовые части), для нестандартных схем
  версий возможна неточная сортировка `fixed_version`.

## Тесты

`tests/test_advisor.py` — 6 проверок: подсчёт, группировка, выбор версии,
рекомендация без исправления, обязательные поля, сравнение версий.
