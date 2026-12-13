# RELEASE SHIELD · SCHK

RELEASE SHIELD проверяет Docker-образ FastAPI перед выпуском и передаёт на сервер ссылку на проверенную сборку. Это решает две задачи. Критичные находки останавливают выкладку, а сверка SHA-256 помогает обнаружить подмену образа между сборкой, проверками и деплоем.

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

Исходники [участника № 3](https://github.com/godspeedglory/release-shiel/tree/0900e3a92f8fb39c2956ab78b0bd7e464f6da9c0/frontend) находятся в отдельной ветке. Если frontend уже есть в вашей копии, пропустите первые три команды и перейдите к `cd frontend`. Понадобится Node.js 22.

```bash
git clone --branch feature/security-dashboard --single-branch https://github.com/godspeedglory/release-shiel.git ../shield-dashboard
cd ../shield-dashboard
git switch --detach 0900e3a92f8fb39c2956ab78b0bd7e464f6da9c0
cd frontend
npm ci
npm test
npm run dev
```

Откройте адрес Vite, обычно http://127.0.0.1:5173/. В BLOCKED покажите причину SG-004 и фильтр HIGH. В ALLOWED откройте «Целостность» и «Паспорт релиза». Отчёты панели относятся к № 3 и № 6, но PNG внутри ALLOWED показывают № 4. Сверяйте release.pipeline_id. Для сравнения без панели откройте [BLOCKED № 3](demo/BLOCKED-pipeline-3/gate-decision.json) и [ALLOWED № 4](demo/ALLOWED-pipeline-4/gate-decision.json).

## Как воспроизвести CI/CD

На отдельном стенде разверните GitLab CE на порту 8929 и Registry на 5050, импортируйте проект schk/release-shield с основной веткой main. Зарегистрируйте Docker Runner с тегом docker. Из заданий должен быть доступен localhost:5050 стенда. Настройте SSH_HOST, SSH_USER и две файловые переменные SSH_PRIVATE_KEY и SSH_KNOWN_HOSTS. Установите скрипт в /usr/local/sbin/release-shield-deploy. Оставьте DEPLOY_ENABLED=false до проверки сервера. Для полного цикла задайте true и запустите Pipeline на основной ветке. [Пошаговая инструкция](docs/infrastructure.md) содержит порядок настройки и команды проверки.

## Подтверждённые результаты

| Pipeline | Время | Что подтверждено |
|---|---|---|
| [№ 3](demo/BLOCKED-pipeline-3/pipeline-stages.png) | 4 мин 39 сек | BLOCKED, 21 HIGH, отказ Gate |
| [№ 4](demo/ALLOWED-pipeline-4/pipeline-stages.png) | 5 мин 19 сек | ALLOWED после исправлений |
| [№ 6](docs/pipelines.md) | 5 мин 44 сек по данным участника № 1 | ALLOWED_V2, 21 успешный тест, покрытие строк 93,01 %, согласованные дайджесты |
| [№ 7](docs/evidence/pipeline-7-passed.png) | 6 мин 13 сек | PASSED, выполнен автоматический deploy-job после повторной попытки в конвейере |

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
| docs/ | Архитектура, инструкции, доказательства и материалы QA |

## Нормативная документация и границы прототипа

Опубликованные материалы команды доступны в зафиксированной редакции [обзора требований](https://github.com/godspeedglory/release-shiel/blob/93ea7cc90b6afc39f91b39d07bf4cffa288a6267/docs/compliance.md), [матрицы соответствия](https://github.com/godspeedglory/release-shiel/blob/93ea7cc90b6afc39f91b39d07bf4cffa288a6267/docs/compliance-matrix.md) и [модели угроз](https://github.com/godspeedglory/release-shiel/blob/93ea7cc90b6afc39f91b39d07bf4cffa288a6267/docs/threat-model.md). Они описывают инженерные меры прототипа и не подтверждают сертификацию.

- Локальный Registry использует HTTP. Адрес репозитория жёстко задан в скрипте.
- Trivy по умолчанию исключает уязвимости без исправления. Ноль находок не гарантирует отсутствия уязвимостей.
- SHA-256 подтверждает согласованность ссылок на образ. Криптографическая подпись издателя отдельно не проверяется.
- Скрипт не ждёт healthy и не выполняет автоматический откат. После деплоя проверьте контейнер и HTTP-ответ.
- Отчёты Dashboard обновляются вручную. Полного набора JSON № 7 и снимка времени № 6 в проверенных материалах нет.
