"""Сборка черновика презентации Release Shield 2.0 (python-pptx).

Запуск:
    python docs/defense/make_presentation_v2.py
Результат: docs/defense/Release_Shield_2.0_draft.pptx
"""

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

NAVY = RGBColor(0x0B, 0x1F, 0x3A)
ACCENT = RGBColor(0x1F, 0x6F, 0xEB)
GREEN = RGBColor(0x1A, 0x7F, 0x37)
RED = RGBColor(0xCF, 0x22, 0x2E)
GRAY = RGBColor(0x5A, 0x63, 0x70)
LIGHT = RGBColor(0xEE, 0xF3, 0xFB)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

OUT = Path(__file__).with_name("Release_Shield_2.0_draft.pptx")


def text_box(slide, left, top, width, height, text, size=18, bold=False,
             color=NAVY, align=PP_ALIGN.LEFT):
    """Добавляет текстовое поле."""
    box = slide.shapes.add_textbox(Inches(left), Inches(top),
                                   Inches(width), Inches(height))
    frame = box.text_frame
    frame.word_wrap = True
    paragraph = frame.paragraphs[0]
    paragraph.alignment = align
    run = paragraph.add_run()
    run.text = text
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    return box


def add_bullets(slide, items, top=1.6, size=18):
    """Добавляет маркированный список."""
    box = slide.shapes.add_textbox(Inches(0.7), Inches(top),
                                   Inches(11.9), Inches(5.2))
    frame = box.text_frame
    frame.word_wrap = True
    for index, item in enumerate(items):
        paragraph = frame.paragraphs[0] if index == 0 else frame.add_paragraph()
        paragraph.space_after = Pt(8)
        run = paragraph.add_run()
        run.text = "• " + item
        run.font.size = Pt(size)
        run.font.color.rgb = NAVY


def add_slide(prs, title, subtitle=None, number=None):
    """Создаёт слайд с заголовком, подзаголовком и колонтитулом."""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0),
                                 Inches(13.333), Inches(0.12))
    bar.fill.solid()
    bar.fill.fore_color.rgb = ACCENT
    bar.line.fill.background()
    text_box(slide, 0.7, 0.35, 11.9, 0.7, title, 30, True, NAVY)
    if subtitle:
        text_box(slide, 0.7, 1.0, 11.9, 0.45, subtitle, 15, False, GRAY)
    text_box(slide, 0.7, 7.05, 8.0, 0.3, "RELEASE SHIELD 2.0 · SCHK", 10,
             False, GRAY)
    if number is not None:
        text_box(slide, 11.9, 7.05, 0.7, 0.3, str(number), 10, False, GRAY,
                 PP_ALIGN.RIGHT)
    return slide


def add_table(slide, rows, top=1.8):
    """Добавляет таблицу."""
    table = slide.shapes.add_table(len(rows), len(rows[0]), Inches(0.7),
                                   Inches(top), Inches(11.9),
                                   Inches(0.42 * len(rows))).table
    for row_index, row in enumerate(rows):
        for col_index, value in enumerate(row):
            cell = table.cell(row_index, col_index)
            cell.text = str(value)
            for paragraph in cell.text_frame.paragraphs:
                for run in paragraph.runs:
                    run.font.size = Pt(14)
                    run.font.bold = row_index == 0
                    run.font.color.rgb = WHITE if row_index == 0 else NAVY
            cell.fill.solid()
            cell.fill.fore_color.rgb = NAVY if row_index == 0 else LIGHT
    return table


def main():
    """Собирает презентацию."""
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)

    # 1. Титул
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    bg = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0),
                                Inches(13.333), Inches(7.5))
    bg.fill.solid()
    bg.fill.fore_color.rgb = NAVY
    bg.line.fill.background()
    text_box(slide, 0.9, 2.2, 11.5, 1.2, "RELEASE SHIELD 2.0", 54, True, WHITE)
    text_box(slide, 0.9, 3.5, 11.5, 0.6,
             "Непрерывный контроль безопасности релизов", 24, False, WHITE)
    text_box(slide, 0.9, 4.4, 11.5, 0.4,
             "Команда SCHK · РТУ МИРЭА · 2026", 16, False, WHITE)

    # 2. Проблема
    slide = add_slide(prs, "Проблема", "Почему ручная проверка не масштабируется", 2)
    add_bullets(slide, [
        "Ручные проверки безопасности зависят от занятости людей и задерживают релиз",
        "Инструменты разрознены: SBOM, сканер, политики и подписи не связаны",
        "Нет единого ответа «можно ли выпускать» и понятной причины отказа",
        "Доказательства для аудита собираются вручную и теряют связь с образом",
        "Новые уязвимости после выпуска остаются незамеченными",
    ])

    # 3. Решение
    slide = add_slide(prs, "Решение", "Release Shield — турникет в GitLab CI/CD", 3)
    add_bullets(slide, [
        "Проверяем состав (SBOM), уязвимости (Trivy) и политики (OPA) до деплоя",
        "Security Gate сверяет дайджест и выносит единое решение: ALLOWED / BLOCKED",
        "Деплой только по проверенному дайджесту",
        "2.0: подпись образов и артефактов (Trust), Advisor, PDF-паспорт",
        "В плане: Guardian — контроль после выпуска; Rollback по дайджесту",
    ])

    # 4. Архитектура
    slide = add_slide(prs, "Архитектура", "Путь релиза", 4)
    boxes = ["Коммит", "Lint / Test", "Build + Registry",
             "Security: SBOM, Trivy, OPA", "Security Gate", "Deploy"]
    x = 0.45
    for name in boxes:
        shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x),
                                       Inches(2.4), Inches(1.85), Inches(1.3))
        shape.fill.solid()
        shape.fill.fore_color.rgb = LIGHT
        shape.line.color.rgb = ACCENT
        frame = shape.text_frame
        frame.word_wrap = True
        paragraph = frame.paragraphs[0]
        paragraph.alignment = PP_ALIGN.CENTER
        run = paragraph.add_run()
        run.text = name
        run.font.size = Pt(13)
        run.font.color.rgb = NAVY
        x += 2.05
    add_bullets(slide, [
        "Security Gate: пороги 0 CRITICAL / 0 HIGH, 0 нарушений OPA, сверка дайджеста (SG-008), граф SBOM (SG-009)",
        "Дополнительно: Trust (Cosign), Advisor, PDF-паспорт, Live Dashboard",
    ], top=4.4, size=16)

    # 5. Результаты
    slide = add_slide(prs, "Подтверждённые результаты",
                      "Реальные прогоны GitLab CI/CD", 5)
    add_table(slide, [
        ["Пайплайн", "Находки", "Результат"],
        ["№ 3", "21 HIGH", "BLOCKED — деплой остановлен"],
        ["№ 4", "0", "ALLOWED"],
        ["№ 6", "0", "ALLOWED, SBOM 122 компонента / 271 связь"],
        ["№ 7", "—", "Деплой по дайджесту, контейнер healthy"],
    ])
    text_box(slide, 0.7, 4.5, 11.9, 0.5,
             "Тесты: 112 (84 Python + 28 OPA). Покрытие строк 93,01% (Pipeline № 6).",
             16, False, GRAY)

    # 6. Trust
    slide = add_slide(prs, "Release Shield Trust",
                      "Криптографическая целостность релиза", 6)
    add_bullets(slide, [
        "Cosign: подпись контейнерного образа и манифеста релиза",
        "Release Manifest: SHA-256 обязательных отчётов + pipeline, commit, digest",
        "predeploy-проверка: подписи, целостность, идентификаторы, решение Gate",
        "predeploy-report.json: VERIFIED / FAILED / NOT_CHECKED; DENIED при сбое",
        "Статус: модуль реализован и покрыт тестами; позитивный сценарий в CI — уточнить",
    ], size=17)

    # 7. OPA
    slide = add_slide(prs, "Политики OPA", "16 правил, Policy as Code", 7)
    add_bullets(slide, [
        "Базовые: non-root, запрет latest, CRITICAL/HIGH, EOL-база, HEALTHCHECK",
        "Контейнер: privileged, capabilities, no-new-privileges, read-only rootfs",
        "Дополнительно: docker.sock, UID/GID, allowlist базовых образов, digest",
        "Проверяется фактическая конфигурация, а не только Dockerfile",
        "28 тестов OPA; для run-configuration нужен check_container.py в CI",
    ], size=17)

    # 8. Advisor
    slide = add_slide(prs, "Release Shield Advisor",
                      "Рекомендации по устранению уязвимостей", 8)
    add_bullets(slide, [
        "Разбирает Trivy, группирует по пакетам и CVE",
        "Указывает установленную и исправленную версию, действие",
        "Пример: starlette 0.46.2 → 1.3.1 — pip install \"starlette>=1.3.1\"",
        "Для CVE без фикса — компенсирующие меры и остаточный риск",
        "Без платных API: правила, а не генеративная модель",
    ], size=17)

    # 9. Паспорт
    slide = add_slide(prs, "Автоматический PDF-паспорт",
                      "Отчёт из JSON-отчётов конвейера", 9)
    add_bullets(slide, [
        "Идентификация релиза, дайджест, коммит, pipeline, дата",
        "SBOM, Trivy, OPA, Security Gate, Trust",
        "Причины блокировки и рекомендации Advisor",
        "SHA-256 исходных артефактов и оговорка «не сертификат»",
        "Одна команда — PDF; примеры BLOCKED (3 стр.) и ALLOWED (1 стр.)",
    ], size=17)

    # 10. Dashboard
    slide = add_slide(prs, "Live Security Dashboard",
                      "Центр управления безопасностью релизов", 10)
    add_bullets(slide, [
        "История релизов: BLOCKED / ALLOWED, сравнение, фильтры",
        "Граф зависимостей, SBOM, политики, уязвимости",
        "Целостность и дайджест, Advisor, будущие Guardian и Trust",
        "Экспорт PDF-паспорта",
        "Статус интеграции GitLab API — уточнить у участника № 3",
    ], size=17)

    # 11. Guardian / Rollback
    slide = add_slide(prs, "Guardian и Rollback",
                      "Контроль после выпуска и восстановление", 11)
    add_bullets(slide, [
        "Guardian: повторное сканирование образа по расписанию и по дайджесту",
        "Предупреждение о новых опасных CVE без остановки приложения",
        "Rollback: откат на предыдущий проверенный дайджест при сбое Health Check",
        "Результаты отката сохраняются в отчёте",
        "Статус реализации: уточнить у участников № 4 и № 1",
    ], size=17)

    # 12. Эффективность
    slide = add_slide(prs, "Эффективность", "Факт и прогноз разделены", 12)
    add_bullets(slide, [
        "Факт: конвейер 4:39–6:13 на релиз; 21 HIGH заблокирована; 112 тестов",
        "Модель: при 20 релизах/мес. и ручной проверке 4 ч — около 936 ч/год",
        "Ручные замеры ещё не выполнялись — это прогноз, не измерение",
        "Нужные замеры: ручная проверка, пайплайн с/без security, подготовка отчёта",
        "Подробности — docs/economics.md",
    ], size=17)

    # 13. Ограничения
    slide = add_slide(prs, "Ограничения", "Честные границы прототипа", 13)
    add_bullets(slide, [
        "Registry в локальном стенде работает по HTTP",
        "Trust пока не интегрирован в CI на постоянной основе",
        "Guardian и Rollback в разработке",
        "Экономические замеры не выполнены; модель прогнозная",
        "Прототип не заменяет аттестацию и CNAPP-платформу",
    ], size=17)

    # 14. Итог
    slide = add_slide(prs, "Итог", "Release Shield 2.0", 14)
    add_bullets(slide, [
        "От обнаружения уязвимостей — к управлению безопасностью релиза",
        "Проверка → решение → подпись → деплой → контроль после выпуска → рекомендации",
        "Бесплатный self-hosted стек: GitLab CE, Trivy, Syft, OPA, Cosign",
        "Команда SCHK: инфраструктура, Trust, Dashboard, Guardian, Advisor/паспорт",
        "Готовы ответить на вопросы",
    ], size=17)

    prs.save(OUT)
    print(f"Сохранено: {OUT}")


if __name__ == "__main__":
    main()
