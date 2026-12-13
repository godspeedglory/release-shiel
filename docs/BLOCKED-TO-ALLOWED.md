> Исторический материал этапа подготовки. Итоговое состояние, включая деплой по дайджесту в № 7, отражено в [README](../README.md) и [результатах](pipelines.md).

# От BLOCKED к ALLOWED: что именно изменилось

Два прогона одного и того же конвейера, разница — один коммит с исправлениями.

| | Пайплайн №3 | Пайплайн №4 |
|---|---|---|
| Коммит | `eb9056c0` | `d846cacf` |
| Дайджест образа | `sha256:c7421376…` | `sha256:85bf0e0d…` |
| Находки Trivy | 68 (21 HIGH, 34 MEDIUM, 13 LOW) | 0 |
| Вердикт | BLOCKED (SG-004, SG-006) | ALLOWED |
| Длительность | 4:39 | 5:19 |

## Из чего складывались 21 HIGH

| Источник | Находок | CVE |
|---|---|---|
| Пакеты ОС debian 12.15 | 16 | CVE-2025-6020 (PAM), CVE-2026-53613 (util-linux), CVE-2026-136270 (glibc), CVE-2026-124851 (zstd), CVE-2026-85091 (zlib) |
| Инструменты из базового образа | 2 | CVE-2026-24049 (`wheel`), CVE-2026-23949 (`jaraco.context`) |
| Зависимости приложения | 3 | CVE-2025-62727, CVE-2026-48818, CVE-2026-54283 (`starlette 0.46.2`) |

## Что поменялось

### 1. Зависимости приложения

`fastapi 0.115.11` притягивал `starlette 0.46.2` с тремя HIGH. Обновление до
`0.168.0` даёт `starlette 1.10.0` без этих CVE.

```diff
- fastapi==0.115.11
- uvicorn==0.34.0
+ fastapi==0.168.0
+ uvicorn==0.56.0
```

После обновления обязательно прогнать `pytest`: мажорный скачок версии теоретически
может задеть код приложения.

### 2. Пакеты ОС

16 находок закрывались обновлением пакетов Debian — все версии с исправлениями
доступны в том же релизе `bookworm`.

```diff
 FROM python:3.11-slim-bookworm
+
+# Обновление пакетов ОС: закрывает HIGH, пришедшие с базовым образом.
+RUN apt-get update \
+    && apt-get upgrade -y \
+    && rm -rf /var/lib/apt/lists/*
```

### 3. Инструменты сборки в runtime-слое

`pip`, `setuptools` и `wheel` не нужны работающему приложению, но тянут уязвимости.
Отдельный нюанс: `pip` содержит внутри себя `_vendor/bom.cdx.json` — SBOM своих
зависимостей, где записан `setuptools 70.3.0`. Сканеры читают этот файл как
установленный пакет и показывают уязвимость, которой в образе нет.

```diff
 COPY requirements.txt ./
-RUN pip install --no-cache-dir -r requirements.txt
+RUN pip install --no-cache-dir -r requirements.txt \
+    && rm -rf /usr/local/lib/python3.11/site-packages/pip \
+              /usr/local/lib/python3.11/site-packages/pip-*.dist-info \
+              /usr/local/lib/python3.11/site-packages/setuptools \
+              /usr/local/lib/python3.11/site-packages/setuptools-*.dist-info \
+              /usr/local/lib/python3.11/site-packages/wheel \
+              /usr/local/lib/python3.11/site-packages/wheel-*.dist-info \
+              /usr/local/bin/pip /usr/local/bin/pip3
```

Альтернатива — multi-stage сборка: зависимости ставятся в отдельной стадии, в
runtime копируется только `site-packages`.

## Оговорка

Диффы выше — минимальный эквивалент того, что дало `ALLOWED`: версии зависимостей
точно совпадают с SBOM пайплайна №4, состав правок Dockerfile восстановлен по
отсутствию находок. **Источник истины — файлы участника №1** из его репозитория;
при расхождении ориентируйтесь на них.

## Как проверить, что релиз снова зелёный

```bash
export DOCKER_IMAGE_PROD=release-shield:1.0
docker build -t "$DOCKER_IMAGE_PROD" .

bash security/sbom/generate_sbom.sh
bash security/scanning/scan_image.sh
bash security/policies/check_policy.sh
python security/gate/security_gate.py      # код возврата 0 = ALLOWED
```

Ожидаемые значения: Trivy `CRITICAL=0, HIGH=0`, OPA `allow: true`,
gate `decision: ALLOWED`.
