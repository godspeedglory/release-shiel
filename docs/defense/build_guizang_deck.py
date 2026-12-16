"""Сборка HTML-дека Release Shield 2.0 на шаблоне guizang-ppt-skill (Style B, IKB).

Источник шаблона: https://github.com/op7418/guizang-ppt-skill (AGPL-3.0).
Запуск: python docs/defense/build_guizang_deck.py
Выход:  docs/defense/Release_Shield_2.0.html
"""

import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
TEMPLATE_URL = (
    "https://raw.githubusercontent.com/op7418/guizang-ppt-skill/main/"
    "assets/template-swiss.html"
)
TEMPLATE_CANDIDATES = (
    HERE.parents[2] / "guizang-ppt-skill" / "guizang-ppt-skill-main"
    / "assets" / "template-swiss.html",
    HERE / "_template-swiss.html",
)
OUT = HERE / "Release_Shield_2.0.html"


def load_template():
    """Читает шаблон локально или скачивает его из репозитория скилла."""
    for candidate in TEMPLATE_CANDIDATES:
        if candidate.exists():
            return candidate.read_text(encoding="utf-8")
    try:
        with urllib.request.urlopen(TEMPLATE_URL, timeout=60) as response:
            return response.read().decode("utf-8")
    except OSError as error:
        raise SystemExit(
            "Не удалось загрузить шаблон guizang-ppt-skill. "
            "Склонируйте https://github.com/op7418/guizang-ppt-skill рядом "
            f"с репозиторием или проверьте сеть: {error}"
        ) from error

SLIDES = r"""
<section class="slide accent" data-layout="SWISS-COVER-ASCII" data-animate="hero" data-slide-id="cover">
  <div class="canvas-card">
    <canvas class="ascii-bg" aria-hidden="true"></canvas>
    <div style="flex:1;padding:0;display:grid;grid-template-rows:auto auto 1fr auto;gap:2.2vh">
      <div style="display:flex;justify-content:space-between;gap:2vw;font-family:var(--mono);font-size:min(14px,1.944vh);font-weight:500;letter-spacing:.14em;text-transform:uppercase;color:rgba(var(--accent-on-rgb),.68)">
        <span>RELEASE SHIELD 2.0 · SCHK</span>
        <span>SS · 16.12.2026 · 01 / 08</span>
      </div>
      <div data-anim="kicker" class="t-meta" style="color:rgba(var(--accent-on-rgb),.78);letter-spacing:.22em">SECURE RELEASE PIPELINE · FINAL 2026</div>
      <h1 data-anim="title" style="align-self:center;font-family:var(--sans),var(--sans-zh);font-weight:200;font-size:min(11.6vw,19vh);line-height:.94;letter-spacing:-.025em;color:var(--accent-on)">RELEASE<br/>SHIELD <span style="font-style:italic;font-weight:300">2.0</span></h1>
      <div data-anim="bottom" style="display:grid;grid-template-rows:auto auto;gap:1.6vh;border-top:1px solid rgba(var(--accent-on-rgb),.22);padding-top:2vh">
        <div data-anim="lead" class="lead" style="max-width:52ch;color:rgba(var(--accent-on-rgb),.86);font-weight:300">Безопасность релиза — от проверки до доказательства.</div>
        <div style="display:flex;justify-content:space-between;align-items:end">
          <div class="t-meta" style="color:rgba(var(--accent-on-rgb),.6)">Команда SCHK · РТУ МИРЭА</div>
          <div class="t-meta" style="color:rgba(var(--accent-on-rgb),.6)">→ swipe / arrow keys</div>
        </div>
      </div>
    </div>
  </div>
</section>

<section class="slide split" data-layout="S03" data-animate="split-statement" data-slide-id="principle">
  <div class="canvas-card">
    <div class="split-half">
      <div class="half b-ink" style="padding:5.6vh 3.6vw 4.4vh;justify-content:space-between;position:relative;overflow:hidden">
        <canvas class="ascii-bg" aria-hidden="true"></canvas>
        <div class="chrome-min" style="margin-bottom:0;position:relative;z-index:1">
          <div class="l">02 / 08</div>
          <div class="r">PRINCIPLE</div>
        </div>
        <div data-anim="manifesto" style="display:flex;flex-direction:column;gap:2vh;position:relative;z-index:1">
          <div class="t-meta" style="color:rgba(var(--paper-rgb),.62);letter-spacing:.22em">ОДИН ВЕРДИКТ НА РЕЛИЗ</div>
          <h2 style="font-family:var(--sans),var(--sans-zh);font-size:min(7.4vw,13vh);line-height:.95;letter-spacing:-.03em;font-weight:200;color:var(--paper)">Не проверено —<br/><span style="font-style:italic;font-weight:300">не выпущено.</span></h2>
        </div>
        <div class="t-meta" style="color:rgba(var(--paper-rgb),.6);position:relative;z-index:1">Security Gate · SBOM · Trivy · OPA</div>
      </div>
      <div class="half" style="padding:5.6vh 3.6vw 4.4vh;justify-content:space-between">
        <div class="chrome-min">
          <div class="l">ПОЧЕМУ ЭТО РАБОТАЕТ</div>
          <div class="r">RELEASE SHIELD 2.0</div>
        </div>
        <div>
          <div class="t-cat">Турникет</div>
          <h2 style="font-family:var(--sans);font-weight:200;font-size:min(4.4vw,7.6vh);line-height:1.04;letter-spacing:-.03em;margin-top:1.6vh">Проверяем<br/>образ,<br/>а не намерения.</h2>
          <p class="lead" style="margin-top:2.6vh;max-width:32ch">SBOM, Trivy и OPA дают факты. Security Gate сверяет дайджест и выносит решение с причиной.</p>
        </div>
        <div class="t-meta" style="color:var(--text-helper)">→ дальше: цифры</div>
      </div>
    </div>
  </div>
</section>

<section class="slide" data-layout="S06" data-animate="tower-grow" data-slide-id="numbers">
  <div class="canvas-card">
    <div class="chrome-min">
      <div class="l">RELEASE SHIELD 2.0 · SCHK</div>
      <div class="r">03 / 08</div>
    </div>
    <div style="flex:1;display:flex;flex-direction:column;min-height:0">
      <h2 class="h-xl">Цифры, а не обещания</h2>
      <div class="lead" style="margin-top:1.2vh">Подтверждённые результаты прогонов GitLab CI/CD.</div>
      <div class="kpi-row-4" style="margin-top:5vh">
        <div class="kpi-cell">
          <div class="lbl">HIGH · Pipeline № 3</div>
          <div class="nb">21</div>
          <div class="note">SG-004 остановил деплой</div>
        </div>
        <div class="kpi-cell">
          <div class="lbl">HIGH · после исправлений</div>
          <div class="nb" style="color:var(--accent-ink)">0<span class="unit">HIGH</span></div>
          <div class="note">Pipeline № 4 — ALLOWED</div>
        </div>
        <div class="kpi-cell">
          <div class="lbl">SBOM · состав образа</div>
          <div class="nb">122<span class="unit">комп.</span></div>
          <div class="note">CycloneDX 1.7 · 271 связь</div>
        </div>
        <div class="kpi-cell">
          <div class="lbl">Тесты · надёжность</div>
          <div class="nb">112</div>
          <div class="note">84 Python + 28 OPA · ветка security-v2</div>
        </div>
      </div>
      <div class="accent-block" style="margin-top:auto;display:grid;grid-template-columns:auto 1fr;gap:4vw;align-items:center;padding:2.2vh 2vw">
        <div style="font-family:var(--sans);font-weight:200;font-size:min(6.6vw,11.8vh);line-height:.9;letter-spacing:-.035em">21 → 0</div>
        <div class="body" style="color:var(--accent-on);opacity:.92;max-width:46ch">Столько HIGH-находок было в Pipeline № 3 — и не осталось после исправлений. Переход подтверждён Security Gate.</div>
      </div>
    </div>
  </div>
</section>

<section class="slide" data-layout="S11" data-animate="timeline-walk" data-slide-id="route">
  <div class="canvas-card">
    <div class="chrome-min">
      <div class="l">RELEASE SHIELD 2.0 · SCHK</div>
      <div class="r">04 / 08</div>
    </div>
    <div style="flex:1;display:flex;flex-direction:column;min-height:0">
      <h2 class="h-xl">Маршрут релиза</h2>
      <div class="lead" style="margin-top:1.2vh">От коммита до проверенного дайджеста — без ручных шагов.</div>
      <div class="timeline-h" style="margin-top:1vh">
        <div class="tl-row">
          <div class="th-node up">
            <span class="dot"></span>
            <div class="label"><span class="yr">01</span><span class="name">Коммит</span><span class="desc">git push</span></div>
          </div>
          <div class="th-node down">
            <span class="dot"></span>
            <div class="label"><span class="yr">02</span><span class="name">Сборка</span><span class="desc">kaniko → registry</span></div>
          </div>
          <div class="th-node up">
            <span class="dot"></span>
            <div class="label"><span class="yr">03</span><span class="name">Проверки</span><span class="desc">SBOM · Trivy · OPA</span></div>
          </div>
          <div class="th-node down accent">
            <span class="dot"></span>
            <div class="label"><span class="yr">04</span><span class="name">Security Gate</span><span class="desc">ALLOWED / BLOCKED</span></div>
          </div>
          <div class="th-node up">
            <span class="dot"></span>
            <div class="label"><span class="yr">05</span><span class="name">Trust + Deploy</span><span class="desc">Cosign → docker</span></div>
          </div>
        </div>
      </div>
      <div class="t-meta" style="margin-top:auto">Trust: подпись образа и манифеста — в ветке security-v2 · Guardian — в разработке</div>
    </div>
  </div>
</section>

<section class="slide" data-layout="S08" data-animate="duo-mirror" data-slide-id="before-after">
  <div class="canvas-card">
    <div class="chrome-min">
      <div class="l">RELEASE SHIELD 2.0 · SCHK</div>
      <div class="r">05 / 08</div>
    </div>
    <div style="flex:1;display:flex;flex-direction:column;min-height:0">
      <h2 class="h-xl">Каким был и каким стал релиз</h2>
      <div class="duo-compare">
        <div class="col">
          <span class="col-tag"><span class="num">BLOCKED</span>Pipeline № 3</span>
          <div class="col-ttl">21 HIGH</div>
          <p class="col-desc">Security Gate остановил выпуск: SG-004. Деплой не запущен.</p>
          <ul class="col-list">
            <li>4:39 — длительность конвейера</li>
            <li>68 находок Trivy, из них 0 CRITICAL</li>
            <li>решение: BLOCKED</li>
          </ul>
        </div>
        <span class="vrule"></span>
        <div class="col accent">
          <span class="col-tag"><span class="num">ALLOWED</span>Pipeline № 4</span>
          <div class="col-ttl">0 HIGH</div>
          <p class="col-desc">После исправлений релиз прошёл Gate и был допущен к деплою.</p>
          <ul class="col-list">
            <li>5:19 — длительность конвейера</li>
            <li>находок Trivy: 0</li>
            <li>деплой по дайджесту</li>
          </ul>
        </div>
      </div>
    </div>
  </div>
</section>

<section class="slide" data-layout="S19" data-animate="four-cards" data-slide-id="new">
  <div class="canvas-card">
    <div class="chrome-min">
      <div class="l">RELEASE SHIELD 2.0 · SCHK</div>
      <div class="r">06 / 08</div>
    </div>
    <h2 class="h-xl">Что нового в 2.0</h2>
    <div class="grid-4" style="margin-top:2.6vh">
      <div class="card-fill" style="padding:2.2vh 1.8vw;display:flex;flex-direction:column;gap:1.2vh;border-top:2px solid var(--accent)">
        <span class="t-cat">01 · TRUST</span>
        <h3 class="h-md">Подпись и целостность</h3>
        <p class="body-sm">Cosign подписывает образ и манифест; predeploy проверяет подписи, SHA-256 и решение Gate.</p>
      </div>
      <div class="card-fill" style="padding:2.2vh 1.8vw;display:flex;flex-direction:column;gap:1.2vh">
        <span class="t-cat">02 · OPA · 16 ПРАВИЛ</span>
        <h3 class="h-md">Политики контейнера</h3>
        <p class="body-sm">privileged, capabilities, no-new-privileges, read-only rootfs, docker.sock, UID/GID, allowlist баз.</p>
      </div>
      <div class="card-fill" style="padding:2.2vh 1.8vw;display:flex;flex-direction:column;gap:1.2vh">
        <span class="t-cat">03 · ADVISOR</span>
        <h3 class="h-md">Что обновить</h3>
        <p class="body-sm">Пакет → версия → CVE → действие. Без платных API; для CVE без фикса — компенсирующие меры.</p>
      </div>
      <div class="card-fill" style="padding:2.2vh 1.8vw;display:flex;flex-direction:column;gap:1.2vh;border-top:2px solid var(--accent)">
        <span class="t-cat">04 · PASSPORT</span>
        <h3 class="h-md">PDF-паспорт</h3>
        <p class="body-sm">Авто-отчёт: проверки, Trust, причины блокировки, рекомендации и SHA-256 артефактов.</p>
      </div>
    </div>
  </div>
</section>

<section class="slide" data-layout="S20" data-animate="ledger-reveal" data-slide-id="roadmap">
  <div class="canvas-card">
    <div class="chrome-min">
      <div class="l">RELEASE SHIELD 2.0 · SCHK</div>
      <div class="r">07 / 08</div>
    </div>
    <div style="flex:1;display:flex;flex-direction:column;min-height:0">
      <h2 class="h-xl">Что дальше</h2>
      <div class="lead" style="margin-top:1.2vh;margin-bottom:2vh">Дорожная карта до финала — честные статусы.</div>
      <ol class="gz-ledger">
        <li class="gz-ledger__row">
          <span class="gz-ledger__nb gz-t-label">01</span>
          <div>
            <div class="gz-ledger__title gz-t-heading">Guardian</div>
            <p class="gz-ledger__note gz-t-small">Повторное сканирование образов по расписанию и предупреждение о новых CVE</p>
          </div>
          <span class="gz-ledger__value gz-t-meta">в разработке</span>
        </li>
        <li class="gz-ledger__row">
          <span class="gz-ledger__nb gz-t-label">02</span>
          <div>
            <div class="gz-ledger__title gz-t-heading">Rollback</div>
            <p class="gz-ledger__note gz-t-small">Откат на последний проверенный дайджест при сбое Health Check</p>
          </div>
          <span class="gz-ledger__value gz-t-meta">в разработке</span>
        </li>
        <li class="gz-ledger__row">
          <span class="gz-ledger__nb gz-t-label">03</span>
          <div>
            <div class="gz-ledger__title gz-t-heading">HTTPS Registry</div>
            <p class="gz-ledger__note gz-t-small">Закрыть HTTP в локальном стенде, доверенный сертификат</p>
          </div>
          <span class="gz-ledger__value gz-t-meta">открыто</span>
        </li>
        <li class="gz-ledger__row">
          <span class="gz-ledger__nb gz-t-label">04</span>
          <div>
            <div class="gz-ledger__title gz-t-heading">Ключи и KMS</div>
            <p class="gz-ledger__note gz-t-small">Хранение, ротация и доверенная доставка ключей Cosign</p>
          </div>
          <span class="gz-ledger__value gz-t-meta">план</span>
        </li>
        <li class="gz-ledger__row">
          <span class="gz-ledger__nb gz-t-label">05</span>
          <div>
            <div class="gz-ledger__title gz-t-heading">Dashboard 2.0</div>
            <p class="gz-ledger__note gz-t-small">Live-история релизов, Advisor, Trust и будущий Guardian</p>
          </div>
          <span class="gz-ledger__value gz-t-meta">интеграция</span>
        </li>
      </ol>
    </div>
  </div>
</section>

<section class="slide split" data-layout="SWISS-CLOSING-ASCII" data-animate="split-statement" data-slide-id="closing">
  <div class="canvas-card">
    <div class="split-half">
      <div class="half b-accent" style="padding:5.6vh 3.6vw 4.4vh;justify-content:space-between;position:relative;overflow:hidden">
        <canvas class="ascii-bg" aria-hidden="true"></canvas>
        <div class="chrome-min" style="margin-bottom:0;position:relative;z-index:1">
          <div class="l">08 / 08</div>
          <div class="r">CLOSING</div>
        </div>
        <div data-anim="manifesto" style="display:flex;flex-direction:column;gap:2vh;position:relative;z-index:1">
          <div class="t-meta" style="color:rgba(var(--accent-on-rgb),.78);letter-spacing:.22em;margin-bottom:1.6vh">RELEASE SHIELD 2.0</div>
          <h2 style="font-family:var(--sans),var(--sans-zh);font-size:min(6vw,10.8vh);line-height:.94;letter-spacing:-.025em;font-weight:200;color:var(--accent-on)">Не выпускать<br/><span style="font-style:italic;font-weight:300">небезопасное.</span></h2>
          <div style="font-family:var(--sans),var(--sans-zh);font-size:max(min(14px,1.944vh),min(1vw,1.778vh));line-height:1.6;color:rgba(var(--accent-on-rgb),.82);font-weight:400;max-width:36ch;margin-top:1.4vh">Проверка → решение → подпись → деплой → контроль после выпуска.</div>
        </div>
        <div data-anim="signature" style="display:flex;justify-content:space-between;align-items:end;border-top:1px solid rgba(var(--accent-on-rgb),.22);padding-top:2vh;position:relative;z-index:1">
          <div class="t-meta" style="color:rgba(var(--accent-on-rgb),.62)">Команда SCHK · РТУ МИРЭА</div>
          <div class="t-meta" style="color:rgba(var(--accent-on-rgb),.62)">16.12.2026</div>
        </div>
      </div>
      <div class="half" style="padding:5.6vh 3.6vw 4.4vh;justify-content:space-between">
        <div class="chrome-min">
          <div class="l">TAKEAWAYS</div>
          <div class="r">03 RULES</div>
        </div>
        <div data-anim="rules" style="display:flex;flex-direction:column;gap:0">
          <div style="display:grid;grid-template-columns:auto 1fr;gap:min(2vw,3.556vh) 2vw;align-items:start;padding:2.6vh 0;border-top:1px solid var(--border-subtle)">
            <div style="font-family:var(--sans);font-weight:200;font-size:min(4.4vw,7.8vh);line-height:.9;color:var(--text-primary)">01</div>
            <div>
              <h3 style="font-family:var(--sans),var(--sans-zh);font-weight:400;font-size:max(min(18px,2.5vh),min(1.8vw,3.2vh));line-height:1.2;letter-spacing:-.015em;color:var(--text-primary);margin-bottom:1vh">Турникет</h3>
              <p style="font-family:var(--sans),var(--sans-zh);font-size:max(min(16px,2.222vh),.94vw);line-height:1.6;color:var(--text-secondary);font-weight:400">Одно решение ALLOWED / BLOCKED и понятная причина.</p>
            </div>
          </div>
          <div style="display:grid;grid-template-columns:auto 1fr;gap:min(2vw,3.556vh) 2vw;align-items:start;padding:2.6vh 0;border-top:1px solid var(--border-subtle)">
            <div style="font-family:var(--sans);font-weight:200;font-size:min(4.4vw,7.8vh);line-height:.9;color:var(--text-primary)">02</div>
            <div>
              <h3 style="font-family:var(--sans),var(--sans-zh);font-weight:400;font-size:max(min(18px,2.5vh),min(1.8vw,3.2vh));line-height:1.2;letter-spacing:-.015em;color:var(--text-primary);margin-bottom:1vh">Доказательства</h3>
              <p style="font-family:var(--sans),var(--sans-zh);font-size:max(min(16px,2.222vh),.94vw);line-height:1.6;color:var(--text-secondary);font-weight:400">SBOM, отчёты, подпись и паспорт привязаны к дайджесту.</p>
            </div>
          </div>
          <div style="display:grid;grid-template-columns:auto 1fr;gap:min(2vw,3.556vh) 2vw;align-items:start;padding:2.6vh 0;border-top:1px solid var(--border-subtle);border-bottom:2px solid var(--accent)">
            <div style="font-family:var(--sans);font-weight:200;font-size:min(4.4vw,7.8vh);line-height:.9;color:var(--accent-ink)">03</div>
            <div>
              <h3 style="font-family:var(--sans),var(--sans-zh);font-weight:400;font-size:max(min(18px,2.5vh),min(1.8vw,3.2vh));line-height:1.2;letter-spacing:-.015em;color:var(--accent-ink);margin-bottom:1vh">Помощь</h3>
              <p style="font-family:var(--sans),var(--sans-zh);font-size:max(min(16px,2.222vh),.94vw);line-height:1.6;color:var(--text-secondary);font-weight:400">Advisor подсказывает, что обновить и до какой версии.</p>
            </div>
          </div>
        </div>
        <div data-anim="foot" class="t-meta" style="color:var(--text-helper);text-align:right">Спасибо · вопросы?</div>
      </div>
    </div>
  </div>
</section>
"""

NOTES = r"""const SPEAKER_NOTES = [
  {
    id: 'cover', title: 'Release Shield 2.0', section: 'Открытие', minutes: 0.6,
    purpose: 'Назвать продукт и задать рамку: безопасность релиза как автоматический этап.',
    talk: ['Команда SCHK, РТУ МИРЭА. Release Shield 2.0 — контроль безопасности релизов в GitLab CI/CD.', 'Одна фраза: от проверки до доказательства.'],
    transition: 'Переходим к принципу, на котором всё держится.', cue: 'Слайд 1, 30 секунд.'
  },
  {
    id: 'principle', title: 'Принцип', section: 'Проблема', minutes: 0.7,
    purpose: 'Сформулировать главный принцип: непроверенный релиз не выпускается.',
    talk: ['Ручная проверка — часы и человеческий фактор. Наш ответ — турникет, который умеет сказать «нет».', 'Проверяем образ, а не намерения: SBOM, Trivy, OPA и Security Gate.'],
    transition: 'Теперь цифры из реальных прогонов.', cue: 'Слайд 2, 40 секунд.'
  },
  {
    id: 'numbers', title: 'Цифры', section: 'Результаты', minutes: 0.8,
    purpose: 'Показать проверяемые результаты, а не обещания.',
    talk: ['Pipeline № 3: 21 HIGH — SG-004 остановил деплой. Pipeline № 4: 0 HIGH — ALLOWED.', 'SBOM по образу: 122 компонента, 271 связь. Тесты: 112 = 84 Python + 28 OPA.', 'Длительность: 4:39 на блокировку, 5:19 на допуск.'],
    transition: 'Посмотрим, как это устроено внутри.', cue: 'Слайд 3, 45 секунд.'
  },
  {
    id: 'route', title: 'Маршрут релиза', section: 'Архитектура', minutes: 0.7,
    purpose: 'Объяснить конвейер: от коммита до проверенного дайджеста.',
    talk: ['Коммит → сборка kaniko → SBOM, Trivy, OPA → Security Gate → подпись и деплой по дайджесту.', 'Gate сверяет дайджест и идентификаторы: подменить отчёт незаметно не получится.'],
    transition: 'Сравним два состояния релиза.', cue: 'Слайд 4, 40 секунд.'
  },
  {
    id: 'before-after', title: 'BLOCKED vs ALLOWED', section: 'Доказательство', minutes: 0.7,
    purpose: 'Показать переход из заблокированного состояния в допущенное.',
    talk: ['Слева — Pipeline № 3: 21 HIGH, SG-004, деплой не запущен.', 'Справа — Pipeline № 4: 0 находок, ALLOWED, деплой по дайджесту.', 'Это не пересказ, это реальные решения Gate.'],
    transition: 'Что именно мы добавили в версии 2.0.', cue: 'Слайд 5, 40 секунд.'
  },
  {
    id: 'new', title: 'Что нового в 2.0', section: 'Новое', minutes: 0.7,
    purpose: 'Перечислить четыре ключевых механизма 2.0.',
    talk: ['Trust: подпись образа и манифеста, проверка перед деплоем.', '16 политик OPA: конфигурация контейнера, дайджест, allowlist.', 'Advisor: что обновить и до какой версии. PDF-паспорт: автоматический отчёт для аудита.'],
    transition: 'Что осталось до полной готовности.', cue: 'Слайд 6, 40 секунд.'
  },
  {
    id: 'roadmap', title: 'Дорожная карта', section: 'Планы', minutes: 0.5,
    purpose: 'Честно показать статусы: что в работе, что открыто.',
    talk: ['Guardian и Rollback — в разработке. HTTPS Registry и управление ключами — открытые пункты.', 'Dashboard 2.0 — интеграция истории, Advisor и Trust.'],
    transition: 'Короткий итог.', cue: 'Слайд 7, 30 секунд.'
  },
  {
    id: 'closing', title: 'Итог', section: 'Финал', minutes: 0.3,
    purpose: 'Закрепить три вывода и пригласить к вопросам.',
    talk: ['Турникет. Доказательства. Помощь.', 'Release Shield 2.0 — не выпускать небезопасное. Спасибо, готовы к вопросам.'],
    transition: 'Вопросы жюри.', cue: 'Слайд 8, 20 секунд.'
  }
];
"""


def main():
    """Собирает итоговый HTML-файл."""
    html = load_template()

    html = html.replace(
        "<title>[必填] 替换为 PPT 标题 · Deck Title</title>",
        "<title>Release Shield 2.0 — безопасность релиза по умолчанию</title>",
    )
    html = html.replace(
        '<html lang="zh-CN" data-family="swiss" data-medium="slide" data-theme="ikb">',
        '<html lang="ru" data-family="swiss" data-medium="slide" data-theme="ikb">',
    )

    deck_start = html.index('<div id="deck">') + len('<div id="deck">')
    nav_start = html.index('<div id="nav">')
    html = html[:deck_start] + "\n" + SLIDES + "\n</div>\n\n" + html[nav_start:]

    notes_start = html.index("const SPEAKER_NOTES = [")
    notes_end = html.index("];", notes_start) + 2
    html = html[:notes_start] + NOTES.strip() + html[notes_end:]

    attribution = (
        "\n<!-- Deck built on guizang-ppt-skill (Style B · Swiss, IKB) · "
        "https://github.com/op7418/guizang-ppt-skill · AGPL-3.0 -->\n"
        "<style>#hint{display:none!important}.ascii-bg{opacity:.55!important}</style>\n"
    )
    html = html.replace("</head>", attribution + "</head>", 1)

    OUT.write_text(html, encoding="utf-8")
    print(f"Сохранено: {OUT}")


if __name__ == "__main__":
    main()
