# SCHK · Результаты CI/CD

| № | Коммит | Итог | Время | Тесты | HIGH | Развёртывание |
|---|---|---|---|---:|---:|---|
| 3 | eb9056c0 | Failed · BLOCKED | 4 мин 39 сек | 11 | 21 | Gate остановил выпуск, SG-004 |
| 4 | d846cacf | Passed · ALLOWED | 5 мин 19 сек | 11 | 0 | Подтверждён допуск |
| 6 | d42ddbba | ALLOWED_V2 · Gate ALLOWED | 5 мин 44 сек | 21 | 0 | Подтверждён допуск |
| 7 | 93ea7cc9 | PASSED | 6 мин 13 сек | 21 | нет отчёта | Автоматический deploy-job успешен |

Время указано для конвейера целиком. Очередь показана отдельно в GitLab (№ 3 — 5 с, № 4 — 12 с, № 7 — 6 с). Время отдельных попыток повторно не прибавляли.

## Доказательства

- **№ 3.** [Сводка](../demo/BLOCKED-pipeline-3/pipeline-overview.png) и [этапы](../demo/BLOCKED-pipeline-3/pipeline-stages.png) подтверждают 4 мин 39 сек. В [решении Gate](../demo/BLOCKED-pipeline-3/gate-decision.json) указаны 0 CRITICAL, 21 HIGH, 0 нарушений OPA и exit_code 1.
- **№ 4.** [Сводка](../demo/ALLOWED-pipeline-4/pipeline-overview.png), [этапы](../demo/ALLOWED-pipeline-4/pipeline-stages.png) и [допуск](../demo/ALLOWED-pipeline-4/gate-decision.json) подтверждают результат. Допуск сам по себе не подтверждает деплой.
- **№ 6.** [Комплект ALLOWED_V2 в модуле Dashboard](https://github.com/godspeedglory/release-shiel/tree/0900e3a92f8fb39c2956ab78b0bd7e464f6da9c0/frontend/public/reports/ALLOWED) содержит решение с pipeline_id 6. В pytest.xml указан 21 тест без ошибок, пропусков и отказов. В coverage.xml покрытие строк составляет 173/186 (93,01 %). В SBOM 122 компонента, 104 записи графа и 271 связь. Дайджест совпадает в image-digest.txt, SBOM, Trivy, OPA и Gate. Время 5 мин 44 сек сообщено участником № 1, скриншот № 6 отсутствует. Оба PNG в этом наборе относятся к № 4.
- **№ 7.** [Снимок GitLab](evidence/pipeline-7-passed.png) показывает 10 jobs в сводке, Jobs 9 и Failed Jobs 1. При успешном результате учтена одна неудачная попытка. Имя повторённого задания и длительности отдельных попыток по кадру установить нельзя. [Снимок терминала](evidence/deployment-verification.png) подтверждает параметры работающего контейнера. Полного набора JSON № 7 нет. Значение HIGH из № 6 сюда не переносится.

Pylint получил 9,88/10 при ранее выполненной проверке. Привязка этого результата к конкретному Pipeline не подтверждена. Число HIGH означает записи сканера. По умолчанию TRIVY_IGNORE_UNFIXED=1 исключает уязвимости без исправления.
