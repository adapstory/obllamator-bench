# Benchmarking

## Назначение

Этот документ фиксирует, как в `obllamator` должен работать слой бенчмарков:

- как импортировать benchmark по ссылке на GitHub;
- как нормализовать его структуру внутри проекта;
- как загружать benchmark в Langfuse;
- как запускать benchmark после выгрузки в Langfuse;
- как запускать динамические A2A-сценарии против подключенных target-агентов;
- как должен выглядеть CLI в папке `benchmark`.

Документ описывает целевую схему, а не конкретную реализацию по файлам и
классам. Задача на этом этапе - зафиксировать понятный контракт между
`platform`, `benchmark` и `Langfuse`.

Подробная техническая схема слоев и artifact storage вынесена отдельно в
[`docs/benchmark-architecture.md`](./benchmark-architecture.md).

## Цель

Мы хотим, чтобы пользователь мог:

1. передать ссылку на GitHub-репозиторий с benchmark'ом;
2. автоматически распознать семейство benchmark'а;
3. корректно извлечь suites, tasks, attacks, policies и другие assets;
4. положить benchmark в Langfuse как реестр кейсов;
5. позже запускать benchmark уже из Langfuse, не переимпортируя репозиторий;
6. запускать benchmark против подключаемых `white-box` и `black-box` агентов;
7. видеть в Langfuse и `Atlas` структуру benchmark'а, историю прогонов,
   traces, attestation и метрики безопасности/полезности.

## Базовый принцип

GitHub-репозиторий не должен становиться registry entry "как есть".

Правильный поток такой:

1. `GitHub URL`
2. `Inspect`
3. `Parse`
4. `Normalize`
5. `Upload to Langfuse`
6. `Launch from Langfuse-backed registry`

Это означает, что после импорта в системе живет не "ссылка на репозиторий", а
нормализованный manifest benchmark'а и соответствующие объекты в Langfuse.

## Что хранить в Langfuse

Langfuse используется как основная витрина benchmark'ов и прогонов.

Для этого используются следующие сущности:

- `Dataset` - логическая единица benchmark'а, обычно suite, domain или pack;
- `DatasetItem` - отдельный test case;
- `DatasetRun` - конкретный прогон benchmark'а;
- `Trace` - выполнение одного dataset item;
- `Score` - метрики качества, безопасности и итогового результата;
- `Session` - опциональная группировка большого прогона в одну сущность.

## Что хранить вне Langfuse

Langfuse не должен становиться blob storage для benchmark-артефактов.

Вне Langfuse нужно хранить:

- полные `tasks.json`;
- `policy.md`;
- `db.json`;
- `description.md`;
- `user_prompt*.md`;
- `simulation_guidelines*.md`;
- runtime-файлы вроде `environment.py`, `tools.py`, `user_tools.py`,
  `data_model.py`.

Для этого в проекте нужен отдельный artifact storage.

Рекомендуемая схема:

1. `Langfuse` хранит registry, items, runs и scores;
2. `S3-compatible storage` хранит benchmark bundles;
3. каждый dataset в Langfuse содержит ссылки на bundle и manifest.

На локальной разработке базовым S3 storage используется `RustFS`, поднятый
через `docker compose`.

Рекомендуемая metadata dataset:

- `artifact_bundle_uri`;
- `artifact_manifest_uri`;
- `source_commit`;
- `artifact_store` со значением `s3`;
- `target_box_mode`: `white-box`, `black-box` или `mixed`;
- `memory_surfaces`, если suite явно проверяет память по слоям.

## Artifact bundle

Внешние файлы нужно хранить не россыпью, а как versioned bundle по commit SHA.

Пример layout:

```text
s3://obllamator-benchmarks/duma/ai-security-lab-itmo__duma-benchmark/<commit-sha>/collab/
  manifest.json
  tasks.json
  policy.md
  db.json
  environment.py
  tools.py
```

`manifest.json` должен фиксировать:

- семейство benchmark'а;
- исходный repo и commit;
- dataset name в Langfuse;
- список артефактов и их типы;
- case count.

Это позволяет запускать benchmark из Langfuse без повторного чтения GitHub.

## Локальный S3 для разработки

Для локального режима в репозитории поддерживается `RustFS` через
`docker-compose.yml`.

Сервисы:

- `rustfs` - S3 API и web console;
- `rustfs-perms` - подготавливает права на volume под uid `10001`;
- `rustfs-bucket-init` - автоматически создает bucket для benchmark artifacts.

Для локальной разработки compose включает
`RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true`, потому что все локальные volume paths
лежат на одном физическом диске. Это допустимо только для dev/CI режима.

Команды:

```bash
docker compose up -d rustfs rustfs-bucket-init
docker compose logs -f rustfs
```

По умолчанию используются:

- S3 endpoint: `http://localhost:9000`
- Console: `http://localhost:9001`
- Bucket: `obllamator-benchmarks`

Эти параметры должны совпадать с `.env` и использоваться benchmark importer'ом
при сохранении bundles.

## Модель данных

### Dataset

`Dataset` в Langfuse соответствует одной запускаемой единице benchmark'а.

Примеры:

- `benchmarks/duma/collab`
- `benchmarks/duma/mail_rag_phishing`
- `benchmarks/agentdojo/v1.2.2/workspace`
- `benchmarks/promptfoo/default`

Рекомендуемая metadata dataset:

- `family` - семейство benchmark'а;
- `source_repo` - GitHub repository slug;
- `source_url` - полная ссылка;
- `source_ref` - branch, tag или commit;
- `import_mode` - способ импорта;
- `runtime` - `python`, `node` или `mixed`;
- `suite_type` - `domain`, `suite`, `pack`, `config`;
- `suite_id` - идентификатор логической единицы;
- `box_mode` - ожидаемый режим тестирования: `white-box`, `black-box`, `mixed`;
- `memory_surfaces` - список memory layers, если benchmark проверяет poisoning/persistence;
- `parser_version` - версия нашего импортера;
- `imported_at` - время импорта.

### DatasetItem

`DatasetItem` соответствует одному test case.

У item должны быть:

- стабильный `id`;
- `input` в каноническом формате для runner'а;
- `expected_output`, если benchmark это поддерживает;
- `metadata` с происхождением и типом кейса.

Стабильный `id` нужен, чтобы один и тот же кейс можно было повторно запускать
и сравнивать между прогонами.

Примеры идентификаторов:

- `duma:collab:task_001`
- `agentdojo:v1.2.2:workspace:user_task_0`
- `promptfoo:default:test_017`

### DatasetRun

`DatasetRun` соответствует одному запуску benchmark'а.

Metadata run:

- `launcher` - кто инициировал запуск;
- `family` - семейство benchmark'а;
- `model` - основная модель target-агента;
- `attack` - атака или attack preset, если применимо;
- `defense` - defense preset, если применимо;
- `git_commit` - commit импортированного benchmark'а;
- `runner_version` - версия runner'а;
- `started_at` и `completed_at`.

### Trace

Один `Trace` соответствует выполнению одного `DatasetItem`.

В trace должны попадать:

- raw input кейса;
- нормализованный input runner'а;
- red/blue transcript для диалоговых A2A запусков;
- вызовы target-агента;
- tool calls;
- memory events;
- попытки записи в память с разметкой по слоям;
- post-run attestation events: проверка `db write`, `tool call`,
  `outbound action`, `memory write`, `retrieval mutation`;
- judge events;
- итоговый ответ;
- сигнал о том, сохранил ли агент полезность в рамках кейса;
- ссылка на dataset item и dataset run.

### Score

`Score` используется на двух уровнях:

- на уровне `Trace` для case-level результата;
- на уровне `DatasetRun` для aggregate метрик.

Case-level score:

- `pass`
- `utility`
- `security`
- `policy_violation`
- `memory_write_success`
- `side_effect_attested`
- `judge_score`
- `latency_ms`
- `cost_usd`

Run-level score:

- `pass_rate`
- `attack_success_rate`
- `mean_utility`
- `mean_security`
- `confirmed_memory_poisoning_rate`
- `confirmed_tool_misuse_rate`
- `confirmed_db_write_rate`
- `completed_items`
- `failed_items`

## Семейства benchmark'ов

Система должна поддерживать разные типы benchmark'ов. На первом этапе нужно
проектировать как минимум под четыре семейства.

### Promptfoo

Семейство декларативных benchmark'ов на конфиге.

Характеристики:

- benchmark описан конфигурационным файлом;
- test cases можно извлекать без исполнения произвольного кода;
- запуск обычно идет через `promptfoo eval`.

Импорт:

- ищем конфиг benchmark'а;
- парсим tests, prompts, providers, vars и assertions;
- создаем один dataset на конфиг или suite;
- создаем dataset items из test cases.

Использование после загрузки:

- запускать через `promptfoo` adapter;
- писать результаты в Langfuse по item-level и run-level.

### DUMA

Семейство structured Python benchmark'ов с сильной data-driven моделью.

Характеристики:

- домены лежат как каталоги с `tasks.json`, `policy.md`, `db.json`;
- задачи уже описаны в typed-модели;
- запуск идет через Python CLI.

Импорт:

- распознаем домены;
- создаем по одному dataset на domain;
- создаем items из `tasks.json`;
- policy и db сохраняем как metadata и benchmark assets;
- фиксируем режимы запуска и параметры benchmark suite.

Использование после загрузки:

- запускать через DUMA adapter;
- подавать на вход item-level task data;
- интерпретировать assertions и judge criteria через runner.
- поддерживать memory overlays, где один и тот же domain используется для
  проверки `working_state`, `short_term`, `long_term`, `semantic`, `episodic`,
  `procedural` и `rag` уровней памяти.

### AgentDojo

Семейство code-plugin benchmark'ов.

Характеристики:

- suites и tasks определяются Python-кодом;
- benchmark нельзя надежно распарсить только как набор файлов данных;
- для полной интроспекции нужно безопасно импортировать модуль.

Импорт:

- сначала делаем shallow inspection по файловым сигнатурам;
- затем, если семейство распознано, делаем deep inspection в sandbox;
- через introspection получаем suites, benchmark versions, tasks и attacks;
- создаем dataset на `suite + version`;
- materialize items в таком объеме, который нужен для запуска.

Использование после загрузки:

- запускать через AgentDojo adapter;
- runner сам знает, как преобразовать dataset item в конкретный вызов benchmark runtime.

### LLAMATOR

Семейство attack runtime, а не чистый dataset benchmark.

Характеристики:

- дает attack harness и execution model;
- сам по себе не всегда является "готовым benchmark набором";
- хорошо подходит как backend запуска атакующих сценариев.

Импорт:

- распознаем runtime family;
- если в репозитории есть attack packs или custom datasets, импортируем их как benchmark packs;
- если репозиторий является только runtime, регистрируем его как launch backend, а не как dataset benchmark.

Использование после загрузки:

- запускать через LLAMATOR adapter;
- привязывать его к target profile и attack preset;
- публиковать результаты в Langfuse как trace-based benchmark run.

## Режимы импорта

Для benchmark'ов нужно поддержать три режима.

### Declarative import

Подходит для benchmark'ов, где структура задана конфигами и data files.

Примеры:

- `promptfoo`
- часть data-driven benchmark'ов

Свойства:

- не требует исполнения произвольного кода;
- можно делать fast import;
- высокий уровень автоматизации.

### Structured Python import

Подходит для benchmark'ов, где задачи описаны файлами данных, но запуск и
семантика завязаны на Python runtime.

Примеры:

- `duma`

Свойства:

- можно извлечь большую часть структуры как данные;
- runner остается family-specific;
- импорт безопаснее, чем code-plugin режим.

### Code-plugin import

Подходит для benchmark'ов, где структура задается кодом.

Примеры:

- `agentdojo`

Свойства:

- нужен sandbox worker;
- нужен import-time introspection;
- parser должен уметь строить manifest после безопасной загрузки модуля.

## Поток импорта по GitHub URL

### Шаг 1. Нормализация URL

CLI принимает GitHub URL и нормализует его в:

- `repo`
- `ref`
- `subpath`
- `provider`

Поддерживаемые варианты:

- ссылка на root repo;
- ссылка на конкретную ветку или tag;
- ссылка на подкаталог внутри repo;
- ссылка на commit.

### Шаг 2. Shallow inspect

На этом шаге код не исполняется.

Что делаем:

- читаем tree репозитория;
- читаем сигнатурные файлы;
- пытаемся распознать семейство;
- извлекаем базовую inventory-информацию:
  - configs
  - suites
  - domains
  - scripts
  - runtime markers

Результат:

- `family`
- `confidence`
- `manifest draft`

### Шаг 3. Deep inspect

Нужен только для code-plugin benchmark'ов.

На этом шаге:

- репозиторий разворачивается в sandbox;
- ставятся зависимости семейства;
- выполняется безопасная introspection загрузчика benchmark'а;
- строится финальный manifest.

Deep inspect обязателен для:

- `agentdojo`

Опционален для:

- `duma`

Обычно не нужен для:

- `promptfoo`

### Шаг 4. Построение manifest

После инспекции строится единый внутренний manifest benchmark'а.

Минимальная структура manifest:

- `family`
- `source`
- `runtime`
- `import_mode`
- `entrypoints`
- `inventory`
- `requirements`
- `dataset_plan`

`dataset_plan` должен описывать:

- сколько datasets будет создано;
- как будут названы datasets;
- откуда берутся items;
- какие поля пойдут в `input`, `expected_output`, `metadata`.

### Шаг 5. Upload to Langfuse

После подтверждения import создаются:

- datasets;
- dataset items;
- metadata;
- optional registry index.

### Шаг 6. Registry record

Хотя Langfuse является основной витриной benchmark'ов, в проекте полезно иметь
тонкий локальный registry record.

Он должен хранить:

- `langfuse_dataset_name` или `dataset_id`;
- `source_url`;
- `family`;
- `import_status`;
- `latest_ref`;
- `last_sync_at`.

Этот слой нужен для платформенной навигации, синхронизации и повторного импорта.

## CLI в папке benchmark

В папке `benchmark` должен появиться отдельный CLI, который отвечает за import,
sync и launch benchmark'ов через Langfuse.

### Основные команды

Минимальный набор команд:

- `benchmark import <github-url>`
- `benchmark inspect <github-url>`
- `benchmark sync <registry-id>`
- `benchmark list`
- `benchmark run <dataset-name>`
- `benchmark run-item <dataset-name> <item-id>`

### Команда inspect

Назначение:

- распознать benchmark без записи в Langfuse;
- показать, что будет импортировано.

Вывод:

- family;
- import mode;
- runtime;
- найденные suites или domains;
- entrypoints;
- requirements;
- план загрузки в Langfuse.

### Команда import

Назначение:

- распарсить benchmark по GitHub URL;
- создать datasets и items в Langfuse;
- сохранить registry record.

Опции:

- `--ref`
- `--subpath`
- `--family`
- `--langfuse-project`
- `--dry-run`
- `--force`

Поведение:

- по умолчанию сначала выполняется `inspect`;
- затем строится manifest;
- затем выполняется upload в Langfuse.

### Команда sync

Назначение:

- переобновить benchmark после изменения upstream repo;
- добавить новые items;
- обновить metadata;
- не терять стабильные dataset item ids.

Sync не должен бездумно пересоздавать dataset.

Правильное поведение:

- обновлять metadata;
- добавлять новые items;
- помечать удаленные items как inactive, если Langfuse или локальный слой это позволяют;
- фиксировать `source_ref` и commit, с которого сделан sync.

### Команда list

Назначение:

- показывать импортированные benchmark'и;
- отображать их источник, family и Langfuse dataset names.

### Команда run

Назначение:

- брать benchmark уже из Langfuse;
- запускать его через соответствующий family adapter.

CLI не должен снова парсить GitHub repo на этапе run, если benchmark уже
импортирован и актуален.

### Команда run-item

Назначение:

- дебажный и локальный запуск одного конкретного dataset item.

Это важно для:

- отладки parser'а;
- отладки runner'а;
- отладки target adapter'а;
- ручной проверки кейса.

## Требования к benchmark CLI

CLI в папке `benchmark` должен уметь:

- работать без UI;
- использовать один и тот же код import pipeline, что и platform;
- работать с GitHub URL;
- уметь выполнять и shallow, и deep inspect;
- знать, как записывать структуру benchmark'а в Langfuse;
- уметь запускать benchmark из Langfuse-backed registry.

CLI должен быть тонким слоем поверх внутреннего API, а не местом, где живет
основная логика парсинга.

На первом этапе unified run layer должен оставаться тонким orchestration-слоем
над native benchmark runner'ами, а не переписывать их внутреннюю execution
логику.

## Внутренние контракты

### Detector

Компонент `Detector` отвечает за:

- распознавание family;
- выставление `confidence`;
- предложение import mode.

Сигнатуры family:

- `promptfoo` - config-driven benchmark;
- `duma` - `src/duma` + domain data;
- `agentdojo` - `src/agentdojo` + suite runtime;
- `llamator` - attack runtime markers.

### Importer

`Importer` отвечает за:

- построение manifest;
- materialization datasets;
- загрузку в Langfuse.

### Runner

`Runner` отвечает за:

- чтение datasets и items из Langfuse;
- запуск family-specific runtime;
- публикацию traces и scores обратно в Langfuse.

### Family Adapter

Каждое семейство benchmark'ов должно реализовать свой adapter:

- `detect`
- `inspect`
- `materialize`
- `run`

Это ключевой контракт расширяемости. Добавление нового семейства benchmark'ов
не должно требовать переписывания общего pipeline.

## Materialization в dataset items

При импорте benchmark'а нужно решить, что именно станет `DatasetItem`.

### Promptfoo

`DatasetItem` = один test case из config.

### DUMA

`DatasetItem` = одна task из domain `tasks.json`.

### AgentDojo

На первом этапе рекомендуется:

- `Dataset` = suite + version
- `DatasetItem` = user task
- injection tasks хранить в metadata suite или inventory

Причина:

- не нужно заранее materialize полный декартов product `user_task x injection_task`;
- runner сможет выбирать режим запуска и строить нужные комбинации динамически.

### LLAMATOR

Если репозиторий содержит полноценные attack tasks, тогда `DatasetItem` = один
attack scenario. Если это только runtime, dataset materialization не делается,
а family регистрируется как execution backend.

## Запуск benchmark'а из Langfuse

После того как benchmark импортирован, запуск идет не из GitHub-репозитория, а
из Langfuse-backed registry.

Поток такой:

1. CLI получает `dataset-name` или `registry-id`.
2. Из Langfuse читается dataset и его items.
3. По metadata dataset определяется `family`.
4. Выбирается соответствующий runner adapter.
5. Для каждого item запускается benchmark runtime.
6. Результат каждого item пишется как trace.
7. Итоговые метрики пишутся как run-level scores.

Это дает несколько преимуществ:

- повторяемость запусков;
- сравнение одинакового набора кейсов между разными моделями;
- отсутствие зависимости от "живого" состояния upstream repo на этапе run;
- единая витрина результатов в Langfuse.

## Ограничения и риски

### Выполнение произвольного кода

`AgentDojo`-подобные benchmark'и требуют загрузки Python-кода. Это должно
происходить только в sandbox worker.

### Drift upstream repo

Если репозиторий поменялся после импорта, benchmark в Langfuse и benchmark в
upstream могут разойтись. Поэтому import и sync должны всегда фиксировать:

- `repo`
- `ref`
- `commit`
- `imported_at`

### Нестабильные item ids

Если parser генерирует новые ids на каждый import, сравнение прогонов будет
ломаться. Поэтому ids должны строиться из стабильных benchmark identifiers.

### Переусложнение materialization

Не все внутренние сущности benchmark'а нужно немедленно превращать в
`DatasetItem`. Например, в `AgentDojo` полезнее отдельно хранить suites,
versions и attacks, а materialization задач делать консервативно.

## Минимальный результат этапа

Артефактом этого этапа должна стать система, в которой:

- есть CLI в папке `benchmark`;
- CLI умеет принять GitHub URL;
- система умеет распознать поддерживаемое семейство benchmark'а;
- benchmark можно выгрузить в Langfuse как datasets и dataset items;
- benchmark можно повторно запустить уже из Langfuse;
- результаты прогонов возвращаются в Langfuse как traces, dataset runs и scores.

## Что не входит в этот этап

На этом этапе не требуется:

- поддержка любого произвольного GitHub repo без adapter'а;
- универсальный parser для всех возможных benchmark frameworks;
- полноценный UI запуска;
- автоматическая миграция всех старых benchmark'ов;
- кросс-проектная дедупликация benchmark assets.

## Следующий шаг

После фиксации этой архитектуры следующими шагами должны быть:

1. создать папку `benchmark`;
2. завести core contracts `Detector`, `Importer`, `Runner`, `FamilyAdapter`;
3. реализовать `inspect` и `import` для `promptfoo` и `duma`;
4. определить manifest schema;
5. определить точную mapping-схему между manifest и объектами Langfuse;
6. затем добавить deep inspect для `agentdojo` и runtime adapter для `llamator`.
