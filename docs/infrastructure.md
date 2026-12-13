# Воспроизведение CI/CD на отдельном стенде

Этот раздел предназначен для будущего запуска на новом стенде. Действующий стенд для показа не требуется. Команды настройки приведены как пример для Linux. Исходные параметры установки GitLab и Runner, их точные версии и размеры хоста в проекте не зафиксированы.

## 1. GitLab CE и Registry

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

## 2. Runner и доступ к образам

Установите GitLab Runner из подключённого пакетного репозитория Runner командой `sudo apt-get install -y gitlab-runner` и убедитесь, что docker info работает у службы исполнителя. В Settings → CI/CD → Runners создайте project runner с тегом docker. Выполните интерактивную регистрацию на новом хосте

    sudo gitlab-runner register

Введите URL http://localhost:8929, выданные GitLab данные регистрации в интерактивном запросе, executor docker и базовый образ python:3.11-slim-bookworm. Для этой схемы в существующей секции [runners.docker] соответствующего Runner в /etc/gitlab-runner/config.toml задайте

    network_mode = "host"
    privileged = false

Это вариант для выделенного Linux-стенда. В обычной bridge-сети localhost указывает на само задание. Адреса GitLab и Registry должны быть доступны и службе Runner, и контейнерам заданий. Не используйте общий Runner с недоверенными проектами. Проверьте sudo gitlab-runner verify и статус online в проекте. Задания с тегом docker должны подходить этому исполнителю.

Kaniko получает временные учётные данные Registry от GitLab и публикует образ с тегом коммита. В CI явно указан --insecure-registry localhost:5050. Клиент Docker на целевом хосте также должен принимать локальный Registry. Проверьте docker info и доступ на чтение под учётной записью, от которой скрипт получает образ. Для закрытого проекта настройте разрешение read_registry через штатное хранилище учётных данных хоста. Другой сервер с собственным localhost без соответствующей маршрутизации не сможет получить этот образ.

## 3. Переменные Settings → CI/CD → Variables

| Имя | Тип и назначение |
|---|---|
| DEPLOY_ENABLED | Variable. Оставить false до готовности целевого хоста. Для автодеплоя требуется ровно true |
| SSH_HOST | Variable. Адрес SSH-сервера из задания, без схемы URL. Порт по умолчанию 22 |
| SSH_USER | Variable. Выделенная учётная запись деплоя |
| SSH_PRIVATE_KEY | File. Закрытая часть отдельной пары для деплоя с завершающим переводом строки. В CI передаётся путь к файлу |
| SSH_KNOWN_HOSTS | File. Проверенная запись known_hosts для точного значения SSH_HOST. Сверьте отпечаток с администратором сервера |

Ограничьте доступ к переменным деплоя защищённой веткой. Для SSH допустима область production. Переключатель DEPLOY_ENABLED нужен уже при вычислении rules, оставьте ему область *. В журнал не выводите содержимое файлов. Публичный ключ устанавливается отдельно на сервере.

GitLab предоставляет CI_PROJECT_DIR, CI_COMMIT_SHA, CI_PIPELINE_ID, CI_COMMIT_BRANCH, CI_DEFAULT_BRANCH, CI_REGISTRY, CI_REGISTRY_IMAGE, CI_REGISTRY_USER и CI_REGISTRY_PASSWORD. Не переносите их вручную. YAML задаёт DOCKER_IMAGE_PROD как CI_REGISTRY_IMAGE:CI_COMMIT_SHA и SECURITY_INSECURE_REGISTRY=true. IMAGE_DIGEST передаётся из artifacts/build.env как dotenv. Не задавайте его вручную. TRIVY_IGNORE_UNFIXED по умолчанию равен 1.

## 4. Скрипт на сервере

В репозитории есть [проверенная копия скрипта Ubuntu WSL](../deploy/release-shield-deploy.sh). SHA-256 самого файла — `0a0a0f18df072a2406b26bf74a835e4c2fd0955af6b5574141ec3e8206274a31`. Это отдельная контрольная сумма, не дайджест Docker-образа. Работайте из корня репозитория на новом сервере. До завершения настройки оставьте DEPLOY_ENABLED=false.

1. Настройте выделенную учётную запись SSH и её ~/.ssh/authorized_keys с публичной частью соответствующей пары. Права каталога 700 и файла 600, владелец — пользователь деплоя.
2. Сверьте происхождение и контрольную сумму файла с администратором. До выдачи прав проверьте, что скрипт принимает один аргумент с допустимым репозиторием и SHA-256, отклоняет неверную ссылку и использует абсолютный путь /usr/bin/docker. Скрипт проверяет первый аргумент, остальные игнорирует. Установите файл от root.

       sha256sum deploy/release-shield-deploy.sh
       bash -n deploy/release-shield-deploy.sh
       sudo install -o root -g root -m 0755 deploy/release-shield-deploy.sh /usr/local/sbin/release-shield-deploy
       sudo test -x /usr/local/sbin/release-shield-deploy

3. Через sudo visudo -f /etc/sudoers.d/release-shield разрешите выделенной учётной записи запуск без запроса пароля только проверенного скрипта. Ограничьте аргумент согласованной ссылкой на образ. Не выдавайте общий доступ к Docker или оболочке. Проверьте sudo visudo -c и от лица пользователя sudo -n -l. Оригинала правила sudoers в комплекте нет.
4. Контракт CI — SSH с StrictHostKeyChecking=yes и вызов sudo -n /usr/local/sbin/release-shield-deploy с одним аргументом вида localhost:5050/schk/release-shield@sha256:… . Ожидаемые свойства контейнера приведены ниже по снимку № 7. Скрипт проверяет первый аргумент по шаблону localhost:5050/schk/release-shield@sha256 и 64 строчным шестнадцатеричным знакам после двоеточия. После успешного pull он останавливает и удаляет прежний release-shield-app, затем выполняет docker run с политикой unless-stopped и временным /tmp (64 МБ, noexec, nosuid). Возможен простой. Скрипт не ждёт healthy и не восстанавливает предыдущий контейнер автоматически. Проверки ниже выполняются отдельно.

## 5. Запуск и проверка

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
