"""Release Shield Advisor: рекомендации по устранению уязвимостей.

Модуль разбирает стандартный JSON-отчёт Trivy и формирует машиночитаемый
отчёт с рекомендациями: что обновить, до какой версии и что делать с
уязвимостями, для которых доступного исправления нет.

Запуск:
    python -m advisor.recommend --report artifacts/trivy-report.json \
        --output artifacts/advisor-report.json
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = "1.0"
TOOL_NAME = "release-shield-advisor"

SEVERITY_RANK = {
    "CRITICAL": 1,
    "HIGH": 2,
    "MEDIUM": 3,
    "LOW": 4,
    "UNKNOWN": 5,
}

VULNERABILITY_FORMS = ("уязвимость", "уязвимости", "уязвимостей")

ECOSYSTEM_HINTS = {
    "pypi": "python",
    "deb": "debian",
    "rpm": "rpm",
    "apk": "alpine",
}

DISCLAIMER = (
    "Рекомендации сформированы автоматически по данным отчёта Trivy и не "
    "гарантируют безопасность обновления. После любых изменений необходимо "
    "пересобрать образ, повторить тесты и сканирование."
)


def plural(count, forms):
    """Выбирает правильную форму слова для числа."""
    if count % 10 == 1 and count % 100 != 11:
        index = 0
    elif 2 <= count % 10 <= 4 and not 12 <= count % 100 <= 14:
        index = 1
    else:
        index = 2
    return forms[index]


def parse_version(value):
    """Строит ключ сравнения версий: числа важнее буквенных частей."""
    parts = re.findall(r"\d+|[A-Za-z]+", value or "")
    if not parts:
        return ((0, 0, value or ""),)
    return tuple(
        (1, int(part), "") if part.isdigit() else (0, 0, part.lower())
        for part in parts
    )


def max_version(versions):
    """Возвращает старшую версию из непустого списка."""
    return max(versions, key=parse_version)


def ecosystem_from(vulnerability, result_class):
    """Определяет экосистему пакета по PURL, а при его отсутствии — по классу."""
    identifier = vulnerability.get("PkgIdentifier") or {}
    purl = identifier.get("PURL") or ""
    if purl.startswith("pkg:"):
        kind = purl[4:].split("/", 1)[0]
        return ECOSYSTEM_HINTS.get(kind, kind)
    if result_class == "lang-pkgs":
        return "python"
    if result_class == "os-pkgs":
        return "os"
    return "unknown"


def iter_vulnerabilities(report):
    """Нормализует уязвимости из отчёта Trivy."""
    for result in report.get("Results") or []:
        result_class = result.get("Class") or ""
        for vulnerability in result.get("Vulnerabilities") or []:
            fixed = (vulnerability.get("FixedVersion") or "").strip()
            yield {
                "id": vulnerability.get("VulnerabilityID") or "",
                "package": vulnerability.get("PkgName") or "",
                "installed_version": vulnerability.get("InstalledVersion") or "",
                "fixed_version": fixed,
                "severity": (vulnerability.get("Severity") or "UNKNOWN").upper(),
                "title": (vulnerability.get("Title") or "").strip(),
                "reference": vulnerability.get("PrimaryURL") or "",
                "ecosystem": ecosystem_from(vulnerability, result_class),
                "target": result.get("Target") or "",
            }


def group_vulnerabilities(items):
    """Группирует уязвимости по экосистеме, пакету и установленной версии."""
    groups = {}
    for item in items:
        key = (item["ecosystem"], item["package"], item["installed_version"])
        groups.setdefault(key, []).append(item)
    return groups


def update_actions(ecosystem, package, target):
    """Формирует действия по обновлению пакета."""
    if ecosystem == "python":
        return [
            f'Обновить зависимость: pip install "{package}>={target}"',
            "Зафиксировать новую версию в requirements.txt.",
        ]
    if ecosystem == "debian":
        return [
            "Обновить пакеты ОС в образе: apt-get update && apt-get upgrade -y",
            f"Проверить, что {package} обновился до версии {target} или новее.",
        ]
    return [f"Обновить пакет {package} до версии {target} или новее."]


def mitigate_actions():
    """Формирует действия для уязвимостей без доступного исправления."""
    return [
        "Проверить, используется ли пакет в приложении; при возможности "
        "удалить его или заменить.",
        "Если удалить нельзя — ограничить доступ и влияние пакета, "
        "зафиксировать принятие остаточного риска.",
        "Отслеживать выпуск исправленной версии и повторять сканирование.",
    ]


def build_package_recommendation(ecosystem, package, installed, vulnerabilities):
    """Собирает рекомендацию для одного пакета."""
    fixable = [v for v in vulnerabilities if v["fixed_version"]]
    unfixable = [v for v in vulnerabilities if not v["fixed_version"]]
    severity = min(
        (v["severity"] for v in vulnerabilities),
        key=lambda value: SEVERITY_RANK.get(value, 5),
    )
    target = max_version([v["fixed_version"] for v in fixable]) if fixable else None

    if fixable and not unfixable:
        text = (
            f"Обновить {package} с {installed} до {target} или новее "
            f"({len(fixable)} {plural(len(fixable), VULNERABILITY_FORMS)})."
        )
        action = "upgrade"
    elif fixable and unfixable:
        text = (
            f"Обновить {package} до {target} или новее: это закрывает "
            f"{len(fixable)} из {len(vulnerabilities)} "
            f"{plural(len(vulnerabilities), VULNERABILITY_FORMS)}. Для "
            f"{len(unfixable)} исправленной версии в отчёте нет — нужны "
            "компенсирующие меры."
        )
        action = "upgrade_and_mitigate"
    else:
        text = (
            f"Для {package} {installed} исправленной версии в отчёте нет — "
            "нужны компенсирующие меры."
        )
        action = "mitigate"

    actions = []
    if fixable:
        actions.extend(update_actions(ecosystem, package, target))
    if unfixable:
        actions.extend(mitigate_actions())
    actions.append("Пересобрать образ, повторить тесты и сканирование Trivy.")

    return {
        "package": package,
        "ecosystem": ecosystem,
        "installed_version": installed,
        "fixed_version": target,
        "has_fix": bool(fixable),
        "fully_fixable": not unfixable,
        "severity": severity,
        "priority": SEVERITY_RANK.get(severity, 5),
        "action": action,
        "recommendation": text,
        "actions": actions,
        "vulnerabilities": [v["id"] for v in fixable] + [v["id"] for v in unfixable],
        "unfixable_vulnerabilities": [v["id"] for v in unfixable],
    }


def build_vulnerability_view(item):
    """Собирает запись для каждой отдельной уязвимости."""
    if item["fixed_version"]:
        action = "upgrade"
        recommendation = (
            f"Обновить {item['package']} до {item['fixed_version']} или новее."
        )
    else:
        action = "mitigate"
        recommendation = (
            "Исправленная версия не указана: оценить возможность удаления "
            "или замены пакета, ограничить воздействие, принять остаточный "
            "риск и отслеживать обновления."
        )
    return {
        "vulnerability": item["id"],
        "package": item["package"],
        "ecosystem": item["ecosystem"],
        "severity": item["severity"],
        "priority": SEVERITY_RANK.get(item["severity"], 5),
        "title": item["title"],
        "installed_version": item["installed_version"],
        "fixed_version": item["fixed_version"] or None,
        "has_fix": bool(item["fixed_version"]),
        "action": action,
        "recommendation": recommendation,
        "reference": item["reference"],
        "target": item["target"],
    }


def extract_digest(report):
    """Извлекает дайджест образа из метаданных отчёта Trivy."""
    metadata = report.get("Metadata") or {}
    for value in metadata.get("RepoDigests") or []:
        if "@" in value:
            return value.split("@", 1)[1]
    return None


def build_report(report, report_name="trivy-report.json"):
    """Формирует отчёт Advisor по данным отчёта Trivy."""
    items = list(iter_vulnerabilities(report))
    groups = group_vulnerabilities(items)

    recommendations = [
        build_package_recommendation(*key, value)
        for key, value in groups.items()
    ]
    recommendations.sort(key=lambda rec: (rec["priority"], rec["package"]))

    vulnerabilities = [build_vulnerability_view(item) for item in items]
    vulnerabilities.sort(
        key=lambda view: (
            view["priority"],
            view["package"],
            view["vulnerability"],
        )
    )

    by_severity = {name: 0 for name in SEVERITY_RANK}
    for item in items:
        by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1

    fixable_count = sum(1 for item in items if item["fixed_version"])
    summary = {
        "total_vulnerabilities": len(items),
        "by_severity": by_severity,
        "packages": len(groups),
        "packages_with_fix": sum(1 for rec in recommendations if rec["has_fix"]),
        "packages_without_fix": sum(
            1 for rec in recommendations if not rec["has_fix"]
        ),
        "vulnerabilities_with_fix": fixable_count,
        "vulnerabilities_without_fix": len(items) - fixable_count,
    }

    metadata = report.get("Metadata") or {}
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": {
            "report": report_name,
            "image": report.get("ArtifactName"),
            "image_digest": extract_digest(report),
            "scan_created_at": report.get("CreatedAt"),
            "os": (metadata.get("OS") or {}).get("Name"),
        },
        "summary": summary,
        "recommendations": recommendations,
        "vulnerabilities": vulnerabilities,
        "disclaimer": DISCLAIMER,
    }


def print_summary(advisor):
    """Печатает краткую сводку в консоль."""
    summary = advisor["summary"]
    severity = ", ".join(
        f"{name}={count}" for name, count in summary["by_severity"].items()
    )
    print(
        f"Advisor: уязвимостей {summary['total_vulnerabilities']} ({severity}); "
        f"пакетов {summary['packages']}, "
        f"исправимых {summary['vulnerabilities_with_fix']}, "
        f"без исправления {summary['vulnerabilities_without_fix']}"
    )
    for rec in advisor["recommendations"]:
        print(
            f"  [{rec['severity']}] {rec['package']} "
            f"{rec['installed_version']} -> {rec['fixed_version'] or 'нет фикса'}"
        )


def main(argv=None):
    """Точка входа CLI."""
    parser = argparse.ArgumentParser(
        description="Release Shield Advisor: рекомендации по уязвимостям"
    )
    parser.add_argument(
        "--report",
        default="artifacts/trivy-report.json",
        help="путь к JSON-отчёту Trivy",
    )
    parser.add_argument(
        "--output",
        default="artifacts/advisor-report.json",
        help="куда сохранить отчёт Advisor",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="не печатать сводку",
    )
    args = parser.parse_args(argv)

    with Path(args.report).open("r", encoding="utf-8") as handle:
        report = json.load(handle)

    advisor = build_report(report, Path(args.report).name)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8") as handle:
        json.dump(advisor, handle, ensure_ascii=False, indent=2)
        handle.write("\n")

    if not args.quiet:
        print_summary(advisor)
    print(f"Advisor: отчёт сохранён в {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
