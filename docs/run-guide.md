# RELEASE SHIELD · запуск и проверка
SCHK / участник № 1 · локальный проект arais_test, HEAD 93ea7cc9

## А. Быстрая демонстрация из ZIP

Достаточно Python 3 и современного браузера с печатью в PDF. GitLab, Docker, Node и сеть Интернет для готовой сборки не нужны. Распакуйте ZIP полностью. Откройте терминал рядом с README.md. В Windows выполните

    py -3 -m http.server 8765 --bind 127.0.0.1 --directory dashboard

В Linux или WSL используйте

    python3 -m http.server 8765 --bind 127.0.0.1 --directory dashboard

Откройте http://127.0.0.1:8765/ в браузере на том же компьютере. Остановить демонстрационный сервер можно через Ctrl+C. При занятом порте смените 8765 в команде и адресе. Открытие index.html двойным щелчком мешает загрузке JSON. Если страница пуста, проверьте доступность /reports/BLOCKED/gate-decision.json по тому же адресу.

1. Выберите BLOCKED и откройте «Обзор». Сверьте номер 3, SG-004 и запрет деплоя. В «Уязвимости» оставьте HIGH. Покажите 21 запись. Откройте screens/3-stages.png для подтверждения места остановки.
2. Перейдите к «Сравнение релизов», затем выберите ALLOWED. По полю release.pipeline_id в gate-decision.json это № 6. Покажите граф зависимостей и вкладку «Целостность». Сопоставьте image-digest.txt и release.digest. Для № 3 в решении старой версии поля digest нет.
3. Откройте «Паспорт релиза» для выбранного сценария. Нажмите «Скачать PDF / Печать», выберите «Сохранить как PDF» и проверьте номер выпуска в предпросмотре. PDF создаёт браузер. Dashboard читает сохранённые файлы по HTTP и не обращается к GitLab или Registry за актуальным статусом.
4. В ALLOWED два PNG относятся к № 4. Для № 6 показывайте JSON и XML. Для демонстрации фактического деплоя откройте два снимка № 7 из screens. Кнопки повторного запуска в GitLab для этого не нужны.

## Б. Приложение и тесты из исходников

Для следующих разделов нужен отдельный исходный проект. Архив содержит материалы защиты и копию frontend/dist. На исходном компьютере корень проекта расположен в Downloads/Telegram Desktop/cicd_practice/arais_test относительно профиля Windows. Команды ниже выполняются в Bash из корня проекта, предпочтительно в отдельной рабочей копии. Для исходного интерфейса нужен локальный каталог frontend, он отсутствует в списке файлов коммита 93ea7cc9.

| Расположение | Назначение |
|---|---|
| src/app.py, tests/ | FastAPI и тесты приложения и Gate |
| requirements.txt, requirements-dev.txt | Зависимости приложения и проверки |
| Dockerfile, .gitlab-ci.yml | Сборка приложения и шесть стадий CI/CD |
| security/common, sbom, scanning, policies, gate внутри security/ | Общие инструменты, Syft, Trivy, OPA и решение Gate |
| artifacts/ | Выходные файлы заданий. Локальная папка может быть неполной |
| frontend/src, frontend/public/reports, frontend/dist | Исходники панели, сохранённые отчёты, статическая сборка |
| docs/evidence-report.md | Сводка проведённых запусков |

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

### Dashboard из исходников

Используйте Node.js 22 и npm с имеющимся package-lock.json в чистой копии frontend. В Windows PowerShell используйте npm.cmd. Запускайте команды последовательно.

    cd frontend
    npm ci
    npm test
    npm run dev

Откройте адрес Vite из терминала, обычно http://127.0.0.1:5173/. Для отдельной сборки выполните npm run build и npm run preview. В public/reports/BLOCKED нужны gate-decision.json, sbom.json, trivy-report.json, opa-report.json, pipeline-overview.png и pipeline-stages.png. ALLOWED дополнительно загружает pytest.xml, coverage.xml и image-digest.txt. PIPELINE7 содержит только PNG. При обновлении демонстрации сверяйте ID и коммит всех файлов. Экземпляр в архиве сохранён без правок.

## В. Воспроизведение CI/CD на отдельном стенде

Этот раздел предназначен для будущего запуска на новом стенде. Действующий стенд для показа не требуется. Команды настройки приведены как пример для Linux. Исходные параметры установки GitLab и Runner, их точные версии и размеры хоста в проекте не зафиксированы.

### 1. GitLab CE и Registry

1. Подготовьте Ubuntu (на исходном стенде — WSL), Git, Docker Engine с Linux-контейнерами, GitLab CE, GitLab Runner и сервер OpenSSH. Нужны права администратора стенда, место под образы, базу Trivy и артефакты. Обеспечьте доступ к образам Python и Kaniko, PyPI, пакетам Debian, GitHub Releases и базе Trivy. Проверьте свободные порты 8929, 5050, 8000 и SSH на 22.
2. Для воспроизведения адресов удобно разместить все службы на одном Linux-хосте. Вариант установки GitLab CE из пакета Omnibus после подключения пакетного репозитория GitLab CE для вашей Ubuntu приведён ниже.

       sudo apt-get update
       sudo apt-get install -y git openssh-server ca-certificates curl
       sudo EXTERNAL_URL="http://localhost:8929" apt-get install -y gitlab-ce

3. В /etc/gitlab/gitlab.rb новой установки задайте параметры встроенного Container Registry и GitLab. Вариант для изолированного стенда с локальным HTTP

       external_url 'http://localhost:8929'
       registry_external_url 'http://localhost:5050'
       gitlab_rails['registry_enabled'] = true

   Примените конфигурацию новой установки и проверьте службы.

       sudo gitlab-ctl reconfigure
       sudo gitlab-ctl status
       curl -i http://localhost:5050/v2/

   Ответ 401 с запросом авторизации допустим. Отказ соединения означает, что Registry недоступен. Ограничьте доступ к локальным портам стенда. HTTP и флаг insecure относятся только к этой конфигурации.
4. В http://localhost:8929 создайте группу schk и проект release-shield. На этапе подготовки отключите CI/CD проекта до импорта исходников, чтобы избежать преждевременного запуска. Импортируйте согласованную копию с .gitlab-ci.yml в корне. Задайте основную ветку main и защитите её. Включите Container Registry в настройках функций проекта. Ожидаемый путь — localhost:5050/schk/release-shield.
5. В исходной копии git remote показывает schk для локального GitLab, github для общего репозитория GitHub и отдельный origin. Автоматический перенос GitHub → GitLab в коде не настроен. Для проверки локального адреса используйте git remote get-url schk. Не публикуйте вывод, если URL содержит учётные данные.

### 2. Runner и доступ к образам

Установите GitLab Runner из пакетного репозитория Runner и убедитесь, что docker info работает у службы исполнителя. В Settings → CI/CD → Runners создайте project runner с тегом docker. Выполните интерактивную регистрацию на новом хосте

    sudo gitlab-runner register

Введите URL http://localhost:8929, выданные GitLab данные регистрации в интерактивном запросе, executor docker и базовый образ python:3.11-slim-bookworm. Для этой схемы в существующей секции [runners.docker] соответствующего Runner в /etc/gitlab-runner/config.toml задайте

    network_mode = "host"
    privileged = false

Это вариант для выделенного Linux-стенда. В обычной bridge-сети localhost указывает на само задание. Адреса GitLab и Registry должны быть доступны и службе Runner, и контейнерам заданий. Не используйте общий Runner с недоверенными проектами. Проверьте sudo gitlab-runner verify и статус online в проекте. Задания с тегом docker должны подходить этому исполнителю.

Kaniko получает временные учётные данные Registry от GitLab и публикует образ с тегом коммита. В CI явно указан --insecure-registry localhost:5050. Клиент Docker на целевом хосте также должен принимать локальный Registry. Проверьте docker info и доступ на чтение под учётной записью, от которой скрипт получает образ. Для закрытого проекта настройте разрешение read_registry через штатное хранилище учётных данных хоста. Другой сервер с собственным localhost без соответствующей маршрутизации не сможет получить этот образ.

### 3. Переменные Settings → CI/CD → Variables

| Имя | Тип и назначение |
|---|---|
| DEPLOY_ENABLED | Variable. Оставить false до готовности целевого хоста. Для автодеплоя требуется ровно true |
| SSH_HOST | Variable. Адрес SSH-сервера из задания, без схемы URL. Порт по умолчанию 22 |
| SSH_USER | Variable. Выделенная учётная запись деплоя |
| SSH_PRIVATE_KEY | File. Закрытая часть отдельной пары для деплоя с завершающим переводом строки. В CI передаётся путь к файлу |
| SSH_KNOWN_HOSTS | File. Проверенная запись known_hosts для точного значения SSH_HOST. Сверьте отпечаток с администратором сервера |

Ограничьте доступ к переменным деплоя защищённой веткой. Для SSH допустима область production. Переключатель DEPLOY_ENABLED нужен уже при вычислении rules, оставьте ему область *. В журнал не выводите содержимое файлов. Публичный ключ устанавливается отдельно на сервере.

GitLab предоставляет CI_PROJECT_DIR, CI_COMMIT_SHA, CI_PIPELINE_ID, CI_COMMIT_BRANCH, CI_DEFAULT_BRANCH, CI_REGISTRY, CI_REGISTRY_IMAGE, CI_REGISTRY_USER и CI_REGISTRY_PASSWORD. Не переносите их вручную. YAML задаёт DOCKER_IMAGE_PROD как CI_REGISTRY_IMAGE:CI_COMMIT_SHA и SECURITY_INSECURE_REGISTRY=true. IMAGE_DIGEST передаётся из artifacts/build.env как dotenv. Не задавайте его вручную. TRIVY_IGNORE_UNFIXED по умолчанию равен 1.

### 4. Скрипт на сервере

**Необходим оригинал release-shield-deploy от администратора стенда.** Репозиторий содержит вызов, но не реализацию. Без проверенного файла оставьте DEPLOY_ENABLED=false. Следующая процедура установки предполагает согласованный скрипт в текущем каталоге нового хоста.

1. Настройте выделенную учётную запись SSH и её ~/.ssh/authorized_keys с публичной частью соответствующей пары. Права каталога 700 и файла 600, владелец — пользователь деплоя.
2. Сверьте происхождение и контрольную сумму файла с администратором. До выдачи прав проверьте, что скрипт принимает один аргумент с допустимым репозиторием и SHA-256, отклоняет посторонние аргументы и не допускает подмены команд. Установите файл от root.

       sudo install -o root -g root -m 0755 ./release-shield-deploy /usr/local/sbin/release-shield-deploy
       sudo test -x /usr/local/sbin/release-shield-deploy

3. Через sudo visudo -f /etc/sudoers.d/release-shield разрешите выделенной учётной записи запуск без запроса пароля только проверенного скрипта. Ограничьте аргумент согласованной ссылкой на образ. Не выдавайте общий доступ к Docker или оболочке. Проверьте sudo visudo -c и от лица пользователя sudo -n -l. Оригинала правила sudoers в комплекте нет.
4. Контракт CI — SSH с StrictHostKeyChecking=yes и вызов sudo -n /usr/local/sbin/release-shield-deploy с одним аргументом вида localhost:5050/schk/release-shield@sha256:… . Ожидаемые свойства контейнера приведены ниже по снимку № 7. Внутренние шаги замены контейнера и отката не установлены.

### 5. Запуск и проверка

Только для согласованного нового прогона включите CI/CD и откройте Build → Pipelines → New pipeline (Run pipeline). Выберите main. При DEPLOY_ENABLED=false проверяется путь до Gate. При true и готовом сервере успешный запуск на основной ветке автоматически выполняет деплой без ручной паузы.

1. lint → test. Проверить Pylint ≥ 9,0 и покрытие ≥ 80 %.
2. build. Проверить публикацию образа и artifacts/image-digest.txt от Kaniko.
3. security. Syft формирует CycloneDX SBOM, Trivy — отчёт сканирования. OPA ожидает оба отчёта и сборку, использует также Dockerfile.
4. security-gate. Проверяются обязательные отчёты, граф зависимостей, совпадение SHA-256 в SBOM, Trivy, OPA и IMAGE_DIGEST. Максимумы CRITICAL, HIGH и нарушений OPA равны нулю. При отказе откройте artifacts/gate-decision.json и violations. В YAML предусмотрено хранение артефактов 30 дней.
5. deploy. Задание сверяет ALLOWED, deploy_allowed, коммит, номер Pipeline, имя образа и формат digest. На сервер передаётся ссылка по дайджесту. Сверьте её с release.digest именно этого выпуска.

На целевом хосте выполните проверки чтения

    sudo docker ps --filter name=release-shield-app
    curl --fail http://127.0.0.1:8000/
    sudo docker inspect --format 'Image={{.Config.Image}} User={{.Config.User}} ReadOnly={{.HostConfig.ReadonlyRootfs}} Privileged={{.HostConfig.Privileged}} CapDrop={{.HostConfig.CapDrop}} SecurityOpt={{.HostConfig.SecurityOpt}}' release-shield-app

Для № 7 зафиксированы healthy, публикация на 127.0.0.1:8000, ответ {"status":"ok"}, User=10001:10001, ReadOnly=true, Privileged=false, CapDrop=[ALL], SecurityOpt=[no-new-privileges:true]. Дайджест № 7 — sha256:7931e9e291d1db82b30180274d27e157286da8ff01d808dcfc2c4498c7f98978. Для другого выпуска используйте его собственное решение Gate.
