"""Release Shield: автоматическая генерация PDF-паспорта релиза.

Паспорт собирается из JSON-отчётов конвейера (Security Gate, SBOM, Trivy,
OPA, Release Trust) и рекомендаций Advisor. Ручная печать из браузера не
требуется.

Запуск:
    python -m passport.generate --reports-dir artifacts \
        --output artifacts/release-passport.pdf
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from advisor.recommend import build_report as build_advisor_report

SCHEMA_VERSION = "1.0"
TOOL_NAME = "release-shield-passport"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
FONT_DIR = Path(__file__).resolve().parent / "fonts"

PASSPORT_NOTE = (
    "Паспорт сформирован автоматически из исходных отчётов конвейера. "
    "Документ носит отчётный характер и не является сертификатом "
    "соответствия или подтверждением фактического деплоя."
)


# ---------------------------------------------------------------------------
# сбор данных
# ---------------------------------------------------------------------------

def load_json(path):
    """Загружает JSON-файл; возвращает None, если файла нет."""
    if not path.is_file():
        return None
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def sha256_file(path):
    """Считает SHA-256 файла."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def count_trivy(report):
    """Считает уязвимости Trivy по уровням опасности."""
    counts = {name: 0 for name in SEVERITIES}
    for result in (report or {}).get("Results") or []:
        for vulnerability in result.get("Vulnerabilities") or []:
            severity = (vulnerability.get("Severity") or "UNKNOWN").upper()
            counts[severity] = counts.get(severity, 0) + 1
    return counts


def summarize_sbom(sbom):
    """Извлекает сводку из CycloneDX SBOM."""
    components = (sbom or {}).get("components") or []
    dependencies = (sbom or {}).get("dependencies") or []
    edges = sum(len(item.get("dependsOn") or []) for item in dependencies)
    libraries = [
        f"{component.get('name')} {component.get('version') or ''}".strip()
        for component in components
        if component.get("type") == "library"
    ]
    return {
        "available": sbom is not None,
        "spec_version": (sbom or {}).get("specVersion"),
        "components": len(components),
        "dependency_records": len(dependencies),
        "edges": edges,
        "libraries": libraries,
    }


def blocking_reasons(gate, trust):
    """Собирает причины блокировки из решения Gate и отчёта predeploy."""
    reasons = []
    for violation in (gate or {}).get("violations") or []:
        if isinstance(violation, dict):
            code = violation.get("code")
            message = violation.get("message")
            reasons.append(f"{code}: {message}" if code else str(message))
        else:
            reasons.append(str(violation))
    for reason in (trust or {}).get("reasons") or []:
        reasons.append(str(reason))
    return reasons


def collect_artifacts(reports_dir):
    """Считает контрольные суммы всех файлов каталога отчётов."""
    items = []
    for path in sorted(reports_dir.iterdir()):
        if not path.is_file() or path.suffix.lower() == ".pdf":
            continue
        items.append(
            {
                "name": path.name,
                "size": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    return items


def resolve_digest(gate, trivy, reports_dir):
    """Определяет дайджест образа из доступных источников."""
    release = (gate or {}).get("release") or {}
    digest = release.get("digest")
    warnings = []

    digest_file = reports_dir / "image-digest.txt"
    if digest_file.is_file():
        file_digest = digest_file.read_text(encoding="utf-8").strip()
        if file_digest and not digest:
            digest = file_digest
        elif file_digest and digest and file_digest != digest:
            warnings.append(
                "Дайджест в image-digest.txt не совпадает с gate-decision.json"
            )

    if not digest:
        for value in ((trivy or {}).get("Metadata") or {}).get("RepoDigests") or []:
            if "@" in value:
                digest = value.split("@", 1)[1]
                break
    return digest, warnings


def build_passport(reports_dir, advisor_report=None):
    """Собирает структуру паспорта из JSON-отчётов каталога."""
    reports_dir = Path(reports_dir)
    gate = load_json(reports_dir / "gate-decision.json")
    if gate is None:
        raise ValueError(
            "В каталоге отчётов нет gate-decision.json — без решения "
            "Security Gate паспорт не формируется"
        )

    sbom = load_json(reports_dir / "sbom.json")
    trivy = load_json(reports_dir / "trivy-report.json")
    opa = load_json(reports_dir / "opa-report.json")
    predeploy = load_json(reports_dir / "predeploy-report.json")

    advisor = None
    if advisor_report:
        advisor = load_json(Path(advisor_report))
    if advisor is None and trivy is not None:
        advisor = build_advisor_report(trivy, "trivy-report.json")

    digest, warnings = resolve_digest(gate, trivy, reports_dir)
    release = gate.get("release") or {}

    missing = [
        name
        for name, value in (
            ("sbom.json", sbom),
            ("trivy-report.json", trivy),
            ("opa-report.json", opa),
            ("predeploy-report.json", predeploy),
        )
        if value is None
    ]

    trust = {
        "available": predeploy is not None,
        "checks": (predeploy or {}).get("checks") or {},
        "security_gate": (predeploy or {}).get("security_gate"),
        "predeploy_decision": (predeploy or {}).get("predeploy_decision"),
        "deploy_allowed": (predeploy or {}).get("deploy_allowed"),
        "reasons": (predeploy or {}).get("reasons") or [],
    }

    trivy_summary = count_trivy(trivy)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "project": gate.get("project"),
        "team": gate.get("team"),
        "version": gate.get("version"),
        "release": {
            "pipeline_id": release.get("pipeline_id"),
            "commit_sha": release.get("commit_sha"),
            "image": release.get("image"),
            "digest": digest,
            "timestamp": gate.get("timestamp"),
        },
        "decision": {
            "status": gate.get("decision"),
            "deploy_allowed": gate.get("deploy_allowed"),
            "exit_code": gate.get("exit_code"),
            "blocking_reasons": blocking_reasons(gate, trust),
        },
        "sbom": summarize_sbom(sbom),
        "trivy": {
            "available": trivy is not None,
            "total": sum(trivy_summary.values()),
            "by_severity": trivy_summary,
        },
        "opa": {
            "available": opa is not None,
            "allow": (opa or {}).get("allow"),
            "violations": len((opa or {}).get("violations") or []),
            "warnings": len((opa or {}).get("warnings") or []),
        },
        "trust": trust,
        "recommendations": (advisor or {}).get("recommendations") or [],
        "advisor_summary": (advisor or {}).get("summary"),
        "artifacts": collect_artifacts(reports_dir),
        "missing": missing,
        "warnings": warnings,
        "note": PASSPORT_NOTE,
    }


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------

def _register_fonts():
    """Регистрирует шрифты DejaVu с поддержкой кириллицы."""
    from reportlab.pdfbase import pdfmetrics  # pylint: disable=import-outside-toplevel
    from reportlab.pdfbase.ttfonts import TTFont  # pylint: disable=import-outside-toplevel

    if "DejaVuSans" not in pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(
            TTFont("DejaVuSans", str(FONT_DIR / "DejaVuSans.ttf"))
        )
        pdfmetrics.registerFont(
            TTFont("DejaVuSans-Bold", str(FONT_DIR / "DejaVuSans-Bold.ttf"))
        )


def _styles():
    """Набор стилей паспорта."""
    from reportlab.lib.styles import ParagraphStyle  # pylint: disable=import-outside-toplevel

    return {
        "title": ParagraphStyle(
            "RSTitle", fontName="DejaVuSans-Bold", fontSize=18, leading=22
        ),
        "subtitle": ParagraphStyle(
            "RSSubtitle", fontName="DejaVuSans", fontSize=11, leading=14,
            spaceAfter=8,
        ),
        "h2": ParagraphStyle(
            "RSH2", fontName="DejaVuSans-Bold", fontSize=12, leading=15,
            spaceBefore=10, spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "RSBody", fontName="DejaVuSans", fontSize=9, leading=12
        ),
        "bold": ParagraphStyle(
            "RSBold", fontName="DejaVuSans-Bold", fontSize=9, leading=12
        ),
        "small": ParagraphStyle(
            "RSSmall", fontName="DejaVuSans", fontSize=7.2, leading=9.2
        ),
        "smallbold": ParagraphStyle(
            "RSSmallBold", fontName="DejaVuSans-Bold", fontSize=7.2, leading=9.2
        ),
        "hash": ParagraphStyle(
            "RSHash", fontName="DejaVuSans", fontSize=6.2, leading=7.8
        ),
        "status": ParagraphStyle(
            "RSStatus", fontName="DejaVuSans-Bold", fontSize=13, leading=16
        ),
    }


def _text(value):
    """Готовит значение к вставке в Paragraph."""
    if value is None:
        return "—"
    return escape(str(value))


def render_pdf(passport, output_path):
    """Формирует PDF-файл паспорта."""
    from reportlab.lib import colors  # pylint: disable=import-outside-toplevel
    from reportlab.lib.pagesizes import A4  # pylint: disable=import-outside-toplevel
    from reportlab.lib.units import mm  # pylint: disable=import-outside-toplevel
    from reportlab.platypus import (  # pylint: disable=import-outside-toplevel
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    _register_fonts()
    styles = _styles()
    story = []

    def table(rows, widths, small=True):
        """Добавляет таблицу; первая строка считается заголовком."""
        body_style = styles["small"] if small else styles["body"]
        cells = []
        for index, row in enumerate(rows):
            style = styles["smallbold" if small else "bold"] if index == 0 else body_style
            cells.append([Paragraph(_text(cell), style) for cell in row])
        grid = Table(cells, colWidths=widths, repeatRows=1)
        grid.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c9d1d9")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f7")),
                ]
            )
        )
        story.append(grid)
        story.append(Spacer(1, 3 * mm))

    story.append(Paragraph("RELEASE SHIELD", styles["title"]))
    story.append(Paragraph("Паспорт безопасности релиза", styles["subtitle"]))

    decision = passport["decision"]
    status = decision.get("status") or "BLOCKED"
    color = "#1a7f37" if status == "ALLOWED" else "#cf222e"
    allowed_text = (
        "развёртывание разрешено"
        if decision.get("deploy_allowed")
        else "развёртывание запрещено"
    )
    story.append(
        Paragraph(
            f'<font color="{color}"><b>{escape(status)}</b></font> — {allowed_text}',
            styles["status"],
        )
    )
    story.append(Spacer(1, 4 * mm))

    release = passport["release"]
    story.append(Paragraph("Идентификация релиза", styles["h2"]))
    table(
        [
            ("Поле", "Значение"),
            ("Проект", passport.get("project")),
            ("Команда", passport.get("team")),
            ("Версия", passport.get("version")),
            ("Pipeline", release.get("pipeline_id")),
            ("Коммит", release.get("commit_sha")),
            ("Образ", release.get("image")),
            ("Дайджест образа", release.get("digest")),
            ("Дата проверки", release.get("timestamp")),
        ],
        [42 * mm, 138 * mm],
    )

    story.append(Paragraph("Результаты проверок", styles["h2"]))
    sbom = passport["sbom"]
    trivy = passport["trivy"]
    opa = passport["opa"]
    if sbom.get("available"):
        sbom_text = (
            f"{sbom['components']} компонентов, "
            f"{sbom['edges']} связей в графе, спецификация "
            f"{sbom.get('spec_version') or '—'}"
        )
    else:
        sbom_text = "отчёт не предоставлен"
    if trivy.get("available"):
        trivy_text = f"всего {trivy['total']}: " + ", ".join(
            f"{name} {count}" for name, count in trivy["by_severity"].items()
        )
    else:
        trivy_text = "отчёт не предоставлен"
    if opa.get("available"):
        opa_text = (
            f"allow={opa.get('allow')}, нарушений {opa.get('violations')}, "
            f"предупреждений {opa.get('warnings')}"
        )
    else:
        opa_text = "отчёт не предоставлен"
    table(
        [
            ("Проверка", "Результат"),
            ("SBOM", sbom_text),
            ("Trivy", trivy_text),
            ("OPA", opa_text),
            ("Security Gate", f"{decision.get('status')}, код {decision.get('exit_code')}"),
        ],
        [42 * mm, 138 * mm],
        small=True,
    )

    trust = passport["trust"]
    story.append(Paragraph("Release Shield Trust", styles["h2"]))
    if trust.get("available"):
        rows = [("Проверка", "Статус")]
        for name, value in (trust.get("checks") or {}).items():
            rows.append((name, value))
        rows.append(
            ("predeploy_decision", trust.get("predeploy_decision") or "NOT_CHECKED")
        )
        rows.append(
            ("deploy_allowed", "true" if trust.get("deploy_allowed") else "false")
        )
        table(rows, [70 * mm, 110 * mm], small=True)
    else:
        story.append(
            Paragraph(
                "Отчёт Release Trust (predeploy-report.json) не предоставлен.",
                styles["body"],
            )
        )
        story.append(Spacer(1, 2 * mm))

    story.append(Paragraph("Причины блокировки", styles["h2"]))
    reasons = decision.get("blocking_reasons") or []
    if reasons:
        for reason in reasons:
            story.append(Paragraph(f"• {escape(str(reason))}", styles["body"]))
    else:
        story.append(Paragraph("Блокирующих причин нет.", styles["body"]))
    story.append(Spacer(1, 2 * mm))

    story.append(Paragraph("Рекомендации по устранению", styles["h2"]))
    recommendations = passport.get("recommendations") or []
    if recommendations:
        rows = [("Уровень", "Пакет", "Версии", "Уязвимости", "Рекомендация")]
        for rec in recommendations:
            rows.append(
                (
                    rec.get("severity"),
                    rec.get("package"),
                    f"{rec.get('installed_version')} → {rec.get('fixed_version') or 'нет фикса'}",
                    ", ".join(rec.get("vulnerabilities") or []),
                    rec.get("recommendation"),
                )
            )
        table(rows, [18 * mm, 22 * mm, 26 * mm, 35 * mm, 79 * mm], small=True)
    else:
        story.append(
            Paragraph(
                "Рекомендаций нет: уязвимостей в отчёте Trivy не обнаружено.",
                styles["body"],
            )
        )
        story.append(Spacer(1, 2 * mm))

    story.append(Paragraph("Контрольные суммы исходных артефактов", styles["h2"]))
    rows = [("Файл", "Размер, байт", "SHA-256")]
    for item in passport.get("artifacts") or []:
        rows.append((item["name"], item["size"], item["sha256"]))
    table(rows, [38 * mm, 18 * mm, 124 * mm], small=True)

    if passport.get("warnings"):
        story.append(Paragraph("Предупреждения", styles["h2"]))
        for warning in passport["warnings"]:
            story.append(Paragraph(f"• {escape(str(warning))}", styles["body"]))
        story.append(Spacer(1, 2 * mm))

    story.append(
        Paragraph(
            f"{_text(passport.get('note'))} Сформирован {_text(passport.get('generated_at'))}.",
            styles["small"],
        )
    )

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    def footer(canvas, document):
        """Колонтитул страниц."""
        canvas.saveState()
        canvas.setFont("DejaVuSans", 7)
        canvas.drawString(15 * mm, 10 * mm, "Release Shield · Паспорт безопасности релиза")
        canvas.drawRightString(
            A4[0] - 15 * mm, 10 * mm, f"Страница {document.page}"
        )
        canvas.restoreState()

    document = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=18 * mm,
        title="Release Shield — паспорт безопасности релиза",
        author="Release Shield (SCHK)",
    )
    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return output_path


def main(argv=None):
    """Точка входа CLI."""
    parser = argparse.ArgumentParser(
        description="Release Shield: генерация PDF-паспорта релиза"
    )
    parser.add_argument(
        "--reports-dir",
        default="artifacts",
        help="каталог с JSON-отчётами конвейера",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="путь к PDF; по умолчанию <reports-dir>/release-passport.pdf",
    )
    parser.add_argument(
        "--advisor-report",
        default=None,
        help="готовый advisor-report.json (иначе считается из Trivy)",
    )
    parser.add_argument(
        "--data-output",
        default=None,
        help="сохранить структуру паспорта в JSON",
    )
    args = parser.parse_args(argv)

    reports_dir = Path(args.reports_dir)
    output = Path(args.output) if args.output else reports_dir / "release-passport.pdf"

    passport_data = build_passport(reports_dir, args.advisor_report)
    if args.data_output:
        data_path = Path(args.data_output)
        data_path.parent.mkdir(parents=True, exist_ok=True)
        with data_path.open("w", encoding="utf-8") as handle:
            json.dump(passport_data, handle, ensure_ascii=False, indent=2)
            handle.write("\n")

    render_pdf(passport_data, output)
    print(f"Паспорт: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
