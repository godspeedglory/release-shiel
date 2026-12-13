# Локальный запуск RELEASE SHIELD

Команды выполняются в Bash из корня отдельной копии проекта. Для локального запуска достаточно Python 3.11 и доступа к зависимостям. Для визуализации нужен отдельный модуль и Node.js. Для полного конвейера см. [настройку стенда](infrastructure.md).

## FastAPI и тесты

| Расположение | Назначение |
|---|---|
| src/app.py, tests/ | FastAPI и тесты приложения и Gate |
| requirements.txt, requirements-dev.txt | Зависимости приложения и проверки |
| Dockerfile, .gitlab-ci.yml | Сборка приложения и шесть стадий CI/CD |
| security/{common,sbom,scanning,policies,gate} | Общие инструменты, Syft, Trivy, OPA и решение Gate |
| artifacts/ | Выходные файлы заданий. Локальная папка может быть неполной |
| frontend/src, frontend/public/reports, frontend/dist | Исходники панели, сохранённые отчёты, статическая сборка |
| docs/pipelines.md | Сводка проведённых запусков |

Используйте Python 3.11 с venv и pip, как в заданиях CI. Нужен доступ к пакетам из requirements*.txt. В первом терминале выполните

    python3.11 -m venv .venv-demo
    source .venv-demo/bin/activate
    python -m pip install -r requirements-dev.txt
    python -m uvicorn src.app:app --host 127.0.0.1 --port 8000

Во втором терминале проверьте ответ. Если порт 8000 уже занимает контейнер, используйте 8001 для локального приложения и его проверки, оставив работающий стенд без изменений.

    curl --fail http://127.0.0.1:8000/

Ожидается {"status":"ok"}. Интерактивная документация доступна по /docs. Для тестов активируйте то же окружение во втором терминале. Свежий каталог исключает перезапись исторических XML.

    source .venv-demo/bin/activate
    python -m pylint src tests security --fail-under=9.0
    results=$(mktemp -d)
    python -m pytest --cov=src --cov=security.gate --cov-fail-under=80 --cov-report=term-missing --cov-report=xml:"$results/coverage.xml" --junitxml="$results/pytest.xml" tests

Оба процесса должны завершиться с кодом 0. В CI отчёты помещаются в artifacts/. Локальные тесты Gate имитируют в том числе повреждённые или отсутствующие отчёты.

## Dashboard и сохранённые сценарии

Если рядом с src уже есть frontend, используйте его. В самостоятельной ветке инфраструктуры модуль участника № 3 доступен отдельно. Чтобы не менять текущую рабочую папку, из корня проекта в Bash получите его в соседний каталог (папка shield-dashboard должна отсутствовать).

    git clone --single-branch --branch feature/security-dashboard https://github.com/godspeedglory/release-shiel.git ../shield-dashboard
    cd ../shield-dashboard
    git switch --detach 0900e3a92f8fb39c2956ab78b0bd7e464f6da9c0

Следующие команды выполняйте из корня выбранной копии. Для показа сохранённых результатов FastAPI и GitLab можно не запускать.

Используйте Node.js 22 и npm с имеющимся package-lock.json в чистой копии frontend. В Windows PowerShell используйте npm.cmd. Запускайте команды последовательно.

    cd frontend
    npm ci
    npm test
    npm run dev

Откройте адрес Vite из терминала, обычно http://127.0.0.1:5173/. Для отдельной сборки выполните npm run build и npm run preview. В public/reports/BLOCKED нужны gate-decision.json, sbom.json, trivy-report.json, opa-report.json, pipeline-overview.png и pipeline-stages.png. ALLOWED дополнительно загружает pytest.xml, coverage.xml и image-digest.txt. PIPELINE7 содержит только PNG. При обновлении демонстрации сверяйте ID и коммит всех файлов.


## Демонстрация без Pipeline

1. Выберите BLOCKED и откройте «Обзор». Сверьте номер 3, SG-004 и запрет деплоя. В «Уязвимости» оставьте HIGH. Покажите 21 запись. Откройте [этапы № 3](../demo/BLOCKED-pipeline-3/pipeline-stages.png) для подтверждения места остановки.
2. Перейдите к «Сравнение релизов», затем выберите ALLOWED. По полю release.pipeline_id в gate-decision.json это № 6. Покажите граф зависимостей и вкладку «Целостность». Сопоставьте image-digest.txt и release.digest. Для № 3 в решении старой версии поля digest нет.
3. Откройте «Паспорт релиза» для выбранного сценария. Нажмите «Скачать PDF / Печать», выберите «Сохранить как PDF» и проверьте номер выпуска в предпросмотре. PDF создаёт браузер. Dashboard читает сохранённые файлы по HTTP и не обращается к GitLab или Registry за актуальным статусом.
4. В ALLOWED два PNG относятся к № 4. Для № 6 показывайте JSON и XML. Для демонстрации фактического деплоя откройте [задание № 7](evidence/pipeline-7-passed.png) и [контейнер](evidence/deployment-verification.png). Кнопки повторного запуска в GitLab для этого не нужны.


Без Node.js можно открыть [решение № 3](../demo/BLOCKED-pipeline-3/gate-decision.json) и [решение № 4](../demo/ALLOWED-pipeline-4/gate-decision.json) в GitHub. Это историческая пара, а в панели сравниваются данные № 3 и № 6.
