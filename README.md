# RELEASE SHIELD · SCHK

RELEASE SHIELD проверяет Docker-образ FastAPI перед выпуском и передаёт на сервер ссылку на проверенную сборку. Это решает две задачи. Критичные находки останавливают выкладку, а сверка SHA-256 помогает обнаружить подмену образа между сборкой, проверками и деплоем.

[Полная презентация v1.0–2.0 (PPTX)](docs/defense/Release_Shield_Full_v1_to_v2.pptx) · [Речь к ней (5 минут)](docs/defense/Release_Shield_Speech_v1_to_v2.docx) · [Презентация 2.0 (HTML)](docs/defense/Release_Shield_2.0.html) · [PPTX-копия](docs/defense/Release_Shield_2.0.pptx) · [Презентация v1](docs/defense/Release_Shield_Final.pptx) · [Сценарий защиты](docs/demo-scenario.md) · [Отчёт QA](docs/test-report.md) · [Анализ аналогов](docs/competitors.md)

Проверки выполняются до развёртывания. Команда видит причину отказа и может повторно изучить состав образа, отчёты и решение без запуска конвейера. Локальный GitLab CE работает в Ubuntu WSL.

**Начните с [локального запуска](docs/run.md), [настройки GitLab CI/CD](docs/infrastructure.md) или [результатов запусков](docs/pipelines.md).** Для просмотра доказательств GitLab не нужен.

## Архитектура

![Путь релиза от GitLab CE до FastAPI и отдельный путь отчётов в Dashboard](docs/architecture/architecture.svg)

[PNG 3840 × 2160](docs/architecture/architecture.png) · [редактируемый SVG](docs/architecture/architecture.svg) · [исходник на Python](docs/architecture/architecture.py)

GitHub служит общим репозиторием команды. Конвейер работает в локальном GitLab CE. Изменения в GitHub автоматически в этот GitLab не передаются. Схема отражает реализацию запуска № 7. Чтобы обновить SVG, выполните `python docs/architecture/architecture.py`. Для PNG экспортируйте весь лист шириной 3840 пикселей с установленным Arial.

1. **Качество кода.** GitLab Runner с тегом docker выполняет Pylint (порог 9,0) и pytest (покрытие от 80 %).
2. **Сборка.** Kaniko собирает Dockerfile и публикует образ в Container Registry с тегом коммита. Дайджест передаётся через image-digest.txt и dotenv.
3. **Анализ.** Syft формирует CycloneDX SBOM с графом зависимостей. Trivy сканирует образ. OPA оценивает политики Rego с учётом Dockerfile и отчётов.
4. **Security Gate.** [Проверяющий модуль](security/gate/security_gate.py) проверяет обязательные отчёты, структуру SBOM и совпадение SHA-256 сборки, SBOM, Trivy и OPA. [Политика](security/gate/config.json) допускает ноль CRITICAL, HIGH и нарушений OPA. Ошибки проверки блокируют выпуск. Итог записывается в artifacts/gate-decision.json.
5. **Деплой.** На основной ветке при DEPLOY_ENABLED=true задание проверяет ALLOWED, deploy_allowed, коммит, номер конвейера, имя образа и формат дайджеста. Через SSH с проверкой ключа сервера вызывается [серверный скрипт](deploy/release-shield-deploy.sh). Он загружает образ по ссылке вида `localhost:5050/schk/release-shield@sha256:…` и заменяет контейнер.
6. **Демонстрация.** Security Dashboard на React и Vite читает сохранённые файлы public/reports. Пользователь открывает паспорт релиза и сохраняет PDF через печать браузера.

## Быстрый запуск

В Bash из корня проекта с Python 3.11 выполните

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q tests
python -m uvicorn src.app:app --host 127.0.0.1 --port 8000
```

Запрос `curl --fail http://127.0.0.1:8000/` из другого терминала должен вернуть `{"status":"ok"}`. Если работает стенд, выберите другой свободный порт.

### Dashboard и демонстрация

Из корня проекта в отдельном терминале с Node.js 22 или 26 и npm выполните

```bash
cd frontend
npm ci
npm test
npm run build
npm run dev
```

Откройте адрес Vite, обычно http://127.0.0.1:5173/. В BLOCKED покажите причину SG-004 и фильтр HIGH. В ALLOWED откройте граф, «Целостность» и «Паспорт релиза». Панель сравнивает № 3 и № 6. В ранних выпусках SBOM строился по исходникам, в № 6 по образу. Для проверки деплоя отдельно покажите № 7. [Инструкция Dashboard](docs/security-dashboard.md) содержит шаги для Windows.

Без Node.js доступны [решение № 3](demo/BLOCKED-pipeline-3/gate-decision.json), [допуск № 4](demo/ALLOWED-pipeline-4/gate-decision.json), [паспорт BLOCKED](docs/defense/Passports/Release_Passport_BLOCKED.pdf), [паспорт ALLOWED](docs/defense/Passports/Release_Passport_ALLOWED.pdf) и [снимки интерфейса](docs/defense/Screenshots/01_Dashboard_ALLOWED.png).

## Как воспроизвести CI/CD

На отдельном стенде разверните GitLab CE на порту 8929 и Registry на 5050, импортируйте проект schk/release-shield с основной веткой main. Зарегистрируйте Docker Runner с тегом docker. Из заданий должен быть доступен localhost:5050 стенда. Настройте SSH_HOST, SSH_USER и две файловые переменные SSH_PRIVATE_KEY и SSH_KNOWN_HOSTS. Установите скрипт в /usr/local/sbin/release-shield-deploy. Оставьте DEPLOY_ENABLED=false до проверки сервера. Для полного цикла задайте true и запустите Pipeline на основной ветке. [Пошаговая инструкция](docs/infrastructure.md) содержит порядок настройки и команды проверки.

## Подтверждённые результаты

| Pipeline | Время | Что подтверждено |
|---|---|---|
| [№ 3](demo/BLOCKED-pipeline-3/pipeline-stages.png) | 4 мин 39 сек | BLOCKED, 21 HIGH, отказ Gate |
| [№ 4](demo/ALLOWED-pipeline-4/pipeline-stages.png) | 5 мин 19 сек | ALLOWED после исправлений |
| [№ 6](docs/pipelines.md) | 5 мин 44 сек по данным участника № 1 | ALLOWED_V2, 21 успешный тест, покрытие строк 93,01 %, согласованные дайджесты |
| [№ 7](docs/evidence/pipeline-7-passed.png) | 6 мин 13 сек | PASSED, выполнен автоматический deploy-job после повторной попытки в конвейере |

При проверке сборки перед публикацией прошли 21 серверный тест и 3 теста Dashboard. Vite успешно собрал production-версию. [Таблица и источники](docs/pipelines.md) разделяют исторические результаты и повторные попытки.

В № 6 SBOM содержит 122 компонента, граф содержит 104 записи и 271 связь. Ранее полученная оценка Pylint составляет 9,88/10. Номер запуска этой проверки не установлен.

[Проверка контейнера № 7](docs/evidence/deployment-verification.png) показывает образ по дайджесту, статус healthy и ответ FastAPI `{"status":"ok"}`. Зафиксированы `User=10001:10001`, `ReadOnly=true`, `Privileged=false`, `CapDrop=[ALL]`, `SecurityOpt=[no-new-privileges:true]`.

## Структура репозитория

| Путь | Содержимое |
|---|---|
| src/, tests/ | FastAPI и серверные тесты |
| requirements.txt, requirements-dev.txt | Зависимости приложения и разработки |
| Dockerfile, Dockerfile.test, Makefile, entrypoint.sh | Сборка и вспомогательные команды |
| .gitlab-ci.yml | Действующая конфигурация шести стадий |
| security/ | Генерация SBOM, сканер, политики, Gate и тестовые примеры |
| deploy/ | Устанавливаемый на сервер скрипт |
| demo/ | Сохранённые результаты № 3 и № 4 |
| frontend/ | React, Vite, тесты, сохранённые данные № 3, 6 и доказательства № 7 |
| docs/ | Архитектура, инструкции, доказательства и материалы QA |

## Нормативная документация и границы прототипа

[Обзор требований](docs/compliance.md) · [Матрица соответствия](docs/compliance-matrix.md) · [Модель угроз](docs/threat-model.md) · [Механизмы защиты](docs/security-mechanisms.md) · [Доказательства](docs/evidence-report.md) · [Исправления](docs/remediation.md) · [Ограничения](docs/limitations.md)

Прототип не сертифицирован ФСТЭК России. Демонстрация отдельных механизмов не подтверждает полное соответствие нормативным требованиям.

- Отдельный отрицательный прогон при активном DEPLOY не проводился. В интеграционной сборке проверены тесты и сборка интерфейса. Полный цикл подтверждён для № 7.
- Локальный Registry использует HTTP. Адрес репозитория жёстко задан в скрипте.
- Trivy по умолчанию исключает уязвимости без исправления. Ноль находок не гарантирует отсутствия уязвимостей.
- SHA-256 подтверждает согласованность ссылок на образ. Криптографическая подпись издателя отдельно не проверяется.
- Скрипт не ждёт healthy и не выполняет автоматический откат. После деплоя проверьте контейнер и HTTP-ответ.
- Отчёты Dashboard обновляются вручную. Полного набора JSON № 7 и снимка времени № 6 в проверенных материалах нет.


## Вклад команды SCHK

| Участник | Работа |
|---|---|
| № 1 | FastAPI, инфраструктура CI/CD, Security Gate, проверка дайджестов, SSH-деплой, архитектура |
| № 2 | Syft и граф SBOM, Trivy, OPA, тесты политик и [инструкции](security/README.md) |
| № 3 | Dashboard, сравнение выпусков, граф, паспорта, проверка целостности и тесты интерфейса |
| № 4 | Нормативная матрица, угрозы, доказательства, ограничения и меры устранения рисков |
| № 5 | Тестирование, [метрики](docs/efficiency-metrics.md), сравнение аналогов, презентация и демонстрация |
