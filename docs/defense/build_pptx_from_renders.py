"""Сборка PPTX-копии Release Shield 2.0 из PNG-рендеров HTML-дека.

Ожидает файлы docs/defense/_export/slide1.png … slide8.png
(генерируются headless Chrome, см. комментарий внизу).
"""

import re
import sys
from pathlib import Path

from pptx import Presentation
from pptx.util import Inches

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from build_guizang_deck import NOTES  # noqa: E402

IMAGES = HERE / "_export"
OUT = HERE / "Release_Shield_2.0.pptx"


def parse_notes():
    """Достаёт заголовки и тезисы выступления из JS-заметок."""
    objects = re.findall(
        r"\{\s*id: '([^']+)', title: '([^']*)', section: '([^']*)', minutes: ([0-9.]+),(.*?)\n  \}",
        NOTES,
        re.S,
    )
    result = []
    for _ident, title, _section, minutes, body in objects:
        talk_block = body.split("talk: [", 1)[1].split("]", 1)[0]
        talk = re.findall(r"'([^']*)'", talk_block)
        result.append((title, minutes, talk))
    return result


def main():
    """Собирает презентацию."""
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)

    notes = parse_notes()
    images = sorted(IMAGES.glob("slide*.png"))
    if len(images) != len(notes):
        raise SystemExit(f"Ожидалось {len(notes)} слайдов, найдено {len(images)}")

    for image, (title, minutes, talk) in zip(images, notes):
        slide = prs.slides.add_slide(prs.slide_layouts[6])
        slide.shapes.add_picture(str(image), 0, 0,
                                 width=prs.slide_width, height=prs.slide_height)
        text = f"{title} · {minutes} мин\n" + "\n".join(talk)
        slide.notes_slide.notes_text_frame.text = text

    prs.core_properties.title = "Release Shield 2.0"
    prs.core_properties.author = "Команда SCHK, РТУ МИРЭА"
    prs.save(OUT)
    print(f"Сохранено: {OUT}")


if __name__ == "__main__":
    main()
