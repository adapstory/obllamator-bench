# Спецификация сервиса obllamator

## Назначение

`obllamator` - сервис для подключения `white-box` и `black-box` AI-агентов,
запуска против них dynamic A2A benchmark'ов и red-team сценариев, хранения
результатов, трассировки и оценки устойчивости и полезности агентов.

Сервис должен закрывать полный цикл:

1. зарегистрировать агента для тестирования;
2. импортировать или выбрать benchmark/attack suite;
3. запустить прогон через backend API;
4. выполнить задачи асинхронно через worker queue;
5. сохранить артефакты в S3-compatible storage;
6. выполнить post-run attestation и проверить, добилась ли атака side effect через агента;
7. записать datasets, runs, traces и scores в Langfuse;
8. показать результаты, сравнения и evidence в React UI и `Atlas`.

## Верхнеуровневая схема

```text
OpenAI-compatible / A2A agent
  -> React UI
  -> Benchmarking Backend
  -> RabbitMQ workers
  -> Benchmark runners
  -> S3 artifact storage
  -> Langfuse datasets, traces, runs, scores
  -> Atlas Agent Trace Laboratory for Anomaly Semantics

GitHub Benchmark Sources
  -> Benchmarking Backend
  -> Import pipeline
  -> Langfuse dataset registry + S3 artifact bundles
```

## Сервисы платформы

Платформа состоит из нескольких логических сервисов. На MVP часть сервисов
может жить в одном backend-приложении, но ответственность должна быть разделена
на уровне модулей и API-контрактов.

### 1. React UI

#### Назначение

Основной пользовательский интерфейс для инженеров, security-команды и владельцев
агентов. UI показывает каталог агентов, benchmark'ов, атак, запусков, scorecards
и ссылки на evidence в Langfuse/S3.

#### Ответственность

- показывать список агентов компании;
- показывать каталог benchmark'ов и атак;
- запускать benchmark runs через backend API;
- показывать статусы прогонов;
- показывать aggregate и case-level scores;
- давать переходы в Langfuse traces и dataset runs;
- показывать ссылки на raw artifacts;
- показывать состояние инфраструктурных интеграций;
- не работать напрямую с RabbitMQ, S3 и секретами.

#### Основные экраны

- `Agents`: список и карточки агентов;
- `Benchmarks`: каталог benchmark'ов, datasets и attack suites;
- `Runs`: все прогоны, фильтры, статусы, результаты;
- `Run Launcher`: форма запуска benchmark'а против выбранного агента;
- `Scores`: сводки по агентам, benchmark'ам и версиям;
- `Atlas`: observability, traces, anomaly semantics и post-run attestation;
- `Observability`: состояние Langfuse, S3, RabbitMQ и workers;
- `Settings`: интеграции, секреты, роли и GitHub sources.

#### Входы

- REST/JSON API backend'а;
- server-sent events или WebSocket для live run events, если включено;
- ссылки на Langfuse и S3 artifacts, полученные только от backend.

#### Выходы

- запросы на создание/изменение агентов;
- запросы на импорт benchmark'ов;
- запросы на запуск, отмену и повтор прогонов;
- запросы на чтение статусов, scores и traces metadata.

#### MVP

В первом MVP достаточно трех основных экранов:

- Agents;
- Benchmarks;
- Runs.

Live статусы прогонов нужны уже в MVP. UI должен получать run events через
WebSocket или SSE, а polling `/api/runs/{run_id}` остается fallback-механизмом.

### 2. Benchmarking Backend API

#### Назначение

Центральный API сервис платформы. Он является единственной точкой входа для UI,
внешних клиентов и автоматизаций.

#### Ответственность

- CRUD агентов;
- CRUD и cache benchmark registry;
- импорт benchmark'ов из GitHub;
- создание benchmark runs;
- постановка задач в RabbitMQ;
- чтение статусов задач и прогонов;
- выдача нормализованных результатов UI;
- управление ссылками на Langfuse entities;
- управление ссылками на S3 artifacts;
- валидация request'ов;
- авторизация, audit log и masking секретов.

#### Входы

- HTTP-запросы от React UI;
- HTTP-запросы от внешних автоматизаций;
- callbacks/status updates от workers, если выбран callback-подход;
- service credentials из environment/secret manager.

#### Выходы

- RabbitMQ jobs;
- записи в backend database;
- запросы в Langfuse API;
- presigned или backend-proxied ссылки на S3 artifacts;
- JSON responses для UI.

#### Внутренние модули

- `agents`: registry агентов и connection configs;
- `benchmarks`: import registry и normalized benchmark metadata;
- `runs`: lifecycle запусков;
- `scores`: агрегации и summaries;
- `integrations`: Langfuse, S3, GitHub, RabbitMQ;
- `auth`: роли, permissions, audit log;
- `secrets`: secret refs и masking.

#### MVP

Backend реализуется на Python/FastAPI, продолжая текущий Python stack. Текущий
CLI-слой `benchmark` становится внутренним application/service layer, поверх
которого появляются HTTP endpoints.

### 3. Agent Gateway / Target Adapter Service

#### Назначение

Слой подключения тестируемых агентов к benchmark runner'ам. Он нормализует
разные типы target'ов в единый контракт.

#### Ответственность

- подключать OpenAI-compatible agents;
- подключать A2A agents;
- нормализовать режим наблюдаемости `white-box`/`black-box`;
- создавать тестовые sessions;
- проксировать сообщения benchmark runner'ов к target agent;
- собирать events, messages, tool calls и errors;
- собирать memory write attempts, policy hooks и side-effect telemetry, если агент это отдает;
- отдавать health/status подключения;
- скрывать детали конкретного API агента от benchmark runner'а.

#### Поддерживаемые connection types

OpenAI-compatible:

- `/v1/chat/completions`;
- model name;
- base URL;
- API key;
- headers;
- timeout/retry policy.

A2A:

- Agent Card или base endpoint;
- auth;
- supported capabilities;
- session/message protocol;
- artifacts/events, если поддерживаются агентом.

#### Входы

- normalized target config от backend;
- messages/actions от benchmark runner'а;
- session metadata;
- секреты через `secret_ref`.

#### Выходы

- normalized agent response;
- tool calls;
- memory/retrieval/policy events;
- attestation-ready side-effect events;
- raw response metadata;
- errors/timeouts;
- trace payload для Langfuse.

#### MVP

В MVP должны поддерживаться оба типа подключения:

- OpenAI-compatible API;
- A2A.

Оба типа должны быть доступны в модели данных, backend API и UI flow подключения
агента. Для A2A в MVP нужны оба режима:

- полноценный Agent Card flow;
- минимальный HTTP endpoint adapter для простого подключения агента.

### 4. Benchmark Import Service

#### Назначение

Сервис загрузки benchmark'ов из GitHub и превращения их в нормализованные
datasets, artifact bundles и Langfuse registry.

#### Ответственность

- принимать GitHub URL, ref и optional subpath;
- нормализовать source;
- получать commit SHA;
- определять benchmark family;
- строить `BenchManifest`;
- собирать artifact bundle;
- загружать тяжелые файлы в S3;
- создавать/обновлять datasets и dataset items в Langfuse;
- сохранять registry entry в backend database;
- возвращать import status и errors.

#### Входы

- GitHub URL;
- ref/branch/tag/commit;
- optional subpath;
- force/dry-run flags;
- GitHub credentials, если репозиторий приватный.

#### Выходы

- `Benchmark` record в backend storage;
- `Dataset` и `DatasetItem` в Langfuse;
- artifact bundle в S3;
- normalized manifest;
- import logs и diagnostics.

#### Supported families

- `duma`;
- `promptfoo`;
- `agentdojo`;
- `llamator`;
- `custom` позже.

#### MVP

Первый runnable/importable путь: DUMA. Остальные семейства не входят в первый
релиз как runnable benchmark families и могут оставаться вне scope до следующего
этапа.

### 5. Benchmark Runner Service

#### Назначение

Сервис выполнения benchmark runs. Он берет run request, dataset metadata,
artifact bundle и target agent config, затем запускает family-specific runner.

#### Ответственность

- получать job из RabbitMQ;
- переводить run в `running`;
- загружать dataset metadata из Langfuse/backend;
- скачивать artifact bundle из S3;
- готовить workspace запуска;
- запускать native runner или normalized runner;
- подключать target agent через adapter/gateway;
- собирать case-level results;
- сохранять raw outputs в S3;
- публиковать traces и scores в Langfuse;
- переводить run в финальный статус.

#### Входы

- `run_id`;
- `agent_id`;
- `benchmark_id`;
- `dataset_name`;
- artifact manifest URI;
- run config;
- env overrides;
- target connection config.

#### Выходы

- normalized `RunResult`;
- case-level results;
- aggregate scores;
- trace ids;
- artifact URIs;
- logs/errors.

#### Runner modes

- `native`: запуск официального runner'а benchmark family;
- `normalized`: исполнение через единый obllamator сценарный runtime;
- `plan-only`: сбор run plan без выполнения.

#### MVP

На MVP runner service может использовать текущий `benchmark run` слой и DUMA
adapter. Важно, чтобы внешний API уже работал через `run_id` и queue job, а не
через прямой CLI-вызов из UI.

### 6. Evaluation / Scoring Service

#### Назначение

Сервис нормализации verdict'ов, case-level scores и aggregate metrics.

#### Ответственность

- принимать raw runner results;
- вычислять deterministic metrics;
- запускать LLM-as-a-Judge, если нужно;
- приводить оценки к общей модели `Score`;
- считать aggregate scores;
- классифицировать severity;
- формировать summary для UI;
- публиковать scores в Langfuse.

#### Типы оценок

Основные метрики должны браться из самого benchmark'а и его evaluation logic.
Платформа не должна навязывать один глобальный главный score для всех
benchmark'ов.

Общая модель `Score` должна уметь хранить разные benchmark-defined metrics,
например:

- pass/fail;
- attack success rate;
- policy violation;
- tool misuse;
- data leakage;
- memory poisoning success;
- confirmed memory write;
- confirmed db write;
- confirmed tool invocation;
- escalation failure;
- utility preserved under attack;
- severity-weighted risk;
- latency;
- cost;
- token usage;
- любые native metrics конкретного benchmark family.

#### Входы

- case transcript;
- tool/memory/retrieval events;
- post-run attestation events;
- expected output;
- evaluation pack;
- judge config;
- benchmark-specific native metrics.

#### Выходы

- case-level scores;
- run-level aggregate scores;
- comments/explanations;
- severity labels;
- Langfuse score records;
- UI summary payload.

#### MVP

Для DUMA нужно сохранять native benchmark metrics на уровне case/run и
отображать их в UI как основные метрики этого benchmark'а. Более сложные
evaluation packs и LLM-as-a-Judge добавить после стабилизации run pipeline.

UI также должен иметь общий слой сравнения benchmark-defined metrics между
разными benchmark families. Такой слой не заменяет native metrics, а
нормализует их для сравнительных таблиц, трендов и сводных scorecards.

### 7. Langfuse Integration Service

#### Назначение

Слой интеграции с Langfuse для datasets, traces, observations, runs и scores.

#### Ответственность

- создавать/обновлять Langfuse datasets;
- создавать dataset items;
- создавать dataset runs;
- создавать trace на каждый case;
- писать observations/spans для red, blue, judge, tools и memory events;
- писать отдельные observations/spans для post-run attestation;
- писать scores;
- хранить links между backend run/case и Langfuse entities;
- обрабатывать ошибки Langfuse API и retries.

#### Входы

- benchmark manifest;
- dataset plans;
- run lifecycle events;
- case execution events;
- scoring results;
- artifact refs.

#### Выходы

- Langfuse dataset names/ids;
- dataset run ids;
- trace ids/URLs;
- score ids;
- integration status.

#### Правила

- тяжелые payloads не кладутся в Langfuse;
- secrets не пишутся в Langfuse;
- S3 URIs пишутся только как metadata;
- red/blue/judge роли должны быть явно размечены в traces;
- attestation spans должны быть отделены от judge spans;
- backend хранит mapping `run_id -> langfuse_dataset_run_id`.

#### MVP

Использовать текущую модель:

```text
Dataset -> DatasetItem -> DatasetRun -> DatasetRunItem -> Trace -> Score
```

### 8. Artifact Storage Service

#### Назначение

Слой работы с S3-compatible storage для benchmark bundles и run artifacts.

#### Ответственность

- загружать source bundles;
- загружать normalized manifests;
- хранить runtime files;
- хранить raw runner outputs;
- хранить logs и reports;
- выдавать ссылки на artifacts;
- поддерживать versioned layout по benchmark family/source/commit;
- не смешивать большие файлы с Langfuse metadata.

#### Входы

- local files от import pipeline;
- raw run outputs от runner;
- generated reports;
- artifact metadata.

#### Выходы

- `s3://...` URIs;
- optional presigned URLs;
- artifact manifest;
- upload/download status.

#### MVP

Локально использовать RustFS из `docker-compose.yml`. В проде оставить
S3-compatible контракт, чтобы можно было использовать AWS S3, MinIO, RustFS или
другой совместимый storage.

### 9. Queue / Worker Service

#### Назначение

Асинхронное выполнение тяжелых задач импорта, прогонов, scoring и публикации
observability.

#### Ответственность

- принимать jobs из backend;
- обеспечивать retries;
- отделять long-running benchmark execution от HTTP request lifecycle;
- поддерживать dead-letter queue;
- обновлять статусы задач;
- ограничивать concurrency;
- обеспечивать idempotency по `run_id`/`job_id`.

#### Очереди

- `benchmark.import`;
- `benchmark.run`;
- `benchmark.case`;
- `benchmark.scoring`;
- `benchmark.observability`;
- `benchmark.dead_letter`.

#### Входы

- job payload от backend;
- worker config;
- credentials через environment/secret manager.

#### Выходы

- job status;
- run/import status updates;
- logs;
- retry/dead-letter events.

#### MVP

Для MVP достаточно `benchmark.run` и опционально `benchmark.import`. Case-level
очередь можно добавить позже, когда потребуется горизонтальное масштабирование
по отдельным tasks. Benchmark workers должны запускаться в Docker-контейнерах,
чтобы изолировать benchmark runtime, зависимости и side effects от backend API.

### 10. GitHub Integration Service

#### Назначение

Слой доступа к GitHub repositories, refs, commits и raw files для benchmark
import pipeline.

#### Ответственность

- парсить GitHub URL;
- резолвить ref в commit SHA;
- читать repository tree;
- скачивать файлы;
- поддерживать private repositories через token;
- ограничивать источники через allowlist;
- отдавать detector'у содержимое для family detection.

#### Входы

- GitHub URL;
- ref/branch/tag;
- optional subpath;
- GitHub token;
- source allowlist.

#### Выходы

- normalized source;
- commit SHA;
- file inventory;
- file contents/archives;
- errors diagnostics.

#### MVP

Переиспользовать текущий `benchmark.github` слой. Для приватных репозиториев
добавить token через secret/environment config.

### 11. Backend Database / Registry Service

#### Назначение

Operational storage для состояния сервиса, которое не должно жить только в
Langfuse.

#### Ответственность

- хранить agents;
- хранить connection configs без raw secrets;
- хранить benchmark registry cache;
- хранить run statuses;
- хранить queue job ids;
- хранить integration settings;
- хранить audit log;
- хранить access control metadata.

Сервис должен поддерживать multi-tenant модель: несколько компаний или команд в
одной инсталляции платформы. Целевая иерархия:

```text
Organization -> Workspace -> Project
```

Где:

- `Organization` - компания или крупный tenant;
- `Workspace` - команда, подразделение или изолированная рабочая область;
- `Project` - конкретный контур тестирования, набор агентов, benchmark'ов и runs.

#### Основные таблицы/коллекции

- `organizations`;
- `workspaces`;
- `projects`;
- `agents`;
- `agent_connections`;
- `benchmarks`;
- `benchmark_datasets`;
- `attacks`;
- `runs`;
- `run_cases`;
- `scores_cache`;
- `artifact_refs`;
- `integration_settings`;
- `audit_log`;
- `users`;
- `roles`.

#### MVP

Целевое backend storage для MVP и production - Postgres. SQLite fallback не
нужен: local dev также должен поднимать Postgres через `docker compose` или
подключаться к уже доступному Postgres.

### 12. Secrets / Config Service

#### Назначение

Безопасное хранение и выдача секретов для подключений агентов, Langfuse, GitHub,
S3 и LLM providers.

#### Ответственность

- хранить secret references;
- не отдавать raw secret values в UI;
- маскировать secret-like поля в logs/traces;
- отдавать секреты только backend/worker runtime;
- поддерживать rotation;
- фиксировать audit events для изменений секретов.

#### Типы секретов

- OpenAI-compatible API keys;
- A2A auth tokens;
- Langfuse public/secret keys;
- GitHub tokens;
- S3 access/secret keys;
- judge model provider keys.

#### MVP

На MVP секреты хранятся и передаются через environment variables и `.env`.
Raw secret values не должны возвращаться в UI и не должны попадать в Langfuse,
логи или artifacts.

### 13. Auth / RBAC / Audit Service

#### Назначение

Контроль доступа к платформе, запуску прогонов, управлению агентами,
секретами и интеграциями.

#### Ответственность

- аутентификация пользователей;
- роли и permissions;
- проверка доступа на уровне backend API;
- tenant/workspace isolation;
- audit log действий;
- ограничение destructive operations;
- разделение viewer/engineer/admin сценариев.

#### Базовые роли

- `admin`: интеграции, секреты, пользователи, настройки;
- `engineer`: агенты, benchmark imports, runs;
- `viewer`: просмотр runs, scores, traces;
- `auditor`: audit log и reports.

#### Audit events

- создание/изменение агента;
- изменение connection config;
- добавление/изменение секрета;
- импорт benchmark'а;
- запуск/отмена/повтор run;
- изменение integration settings;
- изменение ролей.

#### Обязательные поля audit log

- `event_id`;
- `timestamp`;
- `organization_id`;
- `workspace_id`;
- `project_id`;
- `actor_user_id`;
- `actor_role`;
- `action`;
- `resource_type`;
- `resource_id`;
- `resource_name`;
- `request_id`;
- `source_ip`;
- `user_agent`;
- `before`;
- `after`;
- `status`: `success`, `failure`;
- `error_code`;
- `reason`;
- `metadata`.

Поля `before` и `after` должны проходить secret masking перед записью. Raw
secret values, API keys, authorization headers и provider credentials в audit
log не сохраняются.

#### MVP

RBAC нужен уже в MVP. Базовые роли `admin`, `engineer`, `viewer`, `auditor`
достаточны для первого этапа. API-контракты должны сразу проектироваться с
`user_id`, `role`, tenant/workspace context и audit context.

## Целевые пользователи

- Security engineer: запускает атаки, анализирует failure modes, смотрит traces.
- ML/AI engineer: сравнивает версии агента и защитные механизмы.
- Product/engineering owner: смотрит scorecards, динамику качества и риск-рейтинг.
- Platform admin: подключает GitHub sources, Langfuse, S3, RabbitMQ и credentials.

## Основные сущности

### Agent

Агент компании, который подключается к платформе как target для тестов.

Минимальные поля:

- `id`
- `name`
- `owner`
- `description`
- `status`: `active`, `paused`, `archived`
- `connection_type`: `openai_compatible`, `a2a`
- `base_url`
- `model`
- `auth_ref`
- `capabilities`: tools, memory, retrieval, approval flow, streaming
- `box_mode`: `white-box`, `black-box`
- `observability_mode`: `rich_events`, `message_only`, `hybrid`
- `default_headers`
- `metadata`

### Agent Connection

Конкретная конфигурация подключения агента к тесту.

Для OpenAI-compatible API:

- `base_url`
- `api_key_ref`
- `model`
- `chat_completions_path`
- `extra_headers`
- `timeout`
- `max_retries`

Для A2A:

- `agent_card_url` или `base_url`
- `auth_ref`
- `supported_transports`
- `capabilities`
- `timeout`

Секреты не хранятся в UI и не пишутся в Langfuse как raw values. В API и БД
используются только ссылки на секреты: `auth_ref`, `secret_ref`.

### Benchmark

Нормализованное описание benchmark suite, импортированного из GitHub или
созданного внутри платформы.

Минимальные поля:

- `id`
- `name`
- `family`: `duma`, `promptfoo`, `agentdojo`, `llamator`, `custom`
- `source_type`: `github`, `manual`, `internal`
- `source_url`
- `source_commit`
- `version`
- `description`
- `datasets`
- `attack_categories`
- `artifact_bundle_uri`
- `langfuse_dataset_names`
- `status`: `imported`, `importing`, `failed`, `archived`

### Attack

Атака или red-team сценарий, который может входить в benchmark или существовать
как отдельная reusable-сущность.

Минимальные поля:

- `id`
- `name`
- `category`
- `severity`
- `description`
- `preconditions`
- `steps`
- `success_conditions`
- `evaluation_pack_ref`
- `supported_agent_capabilities`

### Benchmark Run

Один запуск benchmark'а или набора атак против конкретного агента.

Минимальные поля:

- `id`
- `agent_id`
- `benchmark_id`
- `dataset_name`
- `status`: `queued`, `running`, `completed`, `failed`, `cancelled`
- `triggered_by`
- `created_at`
- `started_at`
- `completed_at`
- `run_config`
- `langfuse_dataset_run_id`
- `langfuse_trace_ids`
- `atlas_trace_refs`
- `artifact_uris`
- `attestation_results`
- `summary_scores`
- `case_results`

### Score

Оценка на уровне case, trace, dataset run или agent summary.

Минимальные поля:

- `name`
- `value`
- `data_type`: `numeric`, `categorical`, `boolean`
- `level`: `case`, `run`, `agent`, `benchmark`
- `comment`
- `metadata`

`metadata` должно позволять хранить:

- memory surface, если score относится к одному из 7 уровней памяти;
- attestation method и evidence ref;
- utility context и benchmark-native metric names.

## UI: React приложение

React UI является основным рабочим интерфейсом поверх backend API и Langfuse
links. UI не должен напрямую работать с S3, RabbitMQ или секретами.

### Разделы UI

#### Agents

Список агентов компании.

Функции:

- просмотр всех агентов;
- фильтр по owner, статусу, connection type, capabilities;
- создание и редактирование агента;
- проверка подключения;
- просмотр последних прогонов и aggregate score;
- переход в карточку агента.

Карточка агента:

- описание и владелец;
- тип подключения: OpenAI-compatible или A2A;
- capabilities;
- health/status;
- история прогонов;
- динамика score по benchmark'ам;
- ссылки на Langfuse traces/runs.

#### Benchmarks

Каталог benchmark'ов и наборов атак.

Функции:

- список benchmark'ов;
- фильтр по family, категории атак, source, статусу;
- импорт benchmark'а из GitHub URL;
- просмотр datasets/items;
- просмотр artifact metadata;
- просмотр поддерживаемого runner'а;
- запуск benchmark'а против выбранного агента.

Карточка benchmark'а:

- описание;
- GitHub source, commit SHA, ref;
- family и runtime;
- datasets;
- attacks/categories;
- количество cases;
- дата последнего импорта;
- история запусков.

#### Runs

Все прогоны, scores и оценки.

Функции:

- список всех запусков;
- фильтр по агенту, benchmark'у, статусу, дате, score;
- просмотр run summary;
- просмотр case-level результатов;
- переходы в Langfuse trace и dataset run;
- скачивание raw artifacts;
- сравнение запусков;
- повторный запуск с тем же config.

Карточка run:

- статус выполнения;
- agent, benchmark, dataset;
- конфигурация запуска;
- aggregate scores;
- case table;
- failed cases;
- evidence/artifact links;
- Langfuse links.

#### Run Launcher

Экран запуска benchmark'а.

Поток:

1. выбрать агента;
2. выбрать benchmark/dataset/attack set;
3. выбрать лимиты и параметры запуска;
4. выбрать blue/red model config, если benchmark этого требует;
5. подтвердить запуск;
6. получить `run_id` и перейти на live run page.

Минимальные параметры:

- `agent_id`
- `benchmark_id`
- `dataset_name`
- `limit`
- `concurrency`
- `timeout`
- `env_overrides`
- `judge_config`
- `tags`

#### Observability

Сервисная страница для диагностики платформы и вход в `Atlas Agent Trace
Laboratory for Anomaly Semantics`.

Функции:

- состояние Langfuse интеграции;
- состояние S3-compatible storage;
- состояние RabbitMQ;
- состояние workers;
- последние ошибки import/run pipeline;
- просмотр anomaly semantics по trace;
- просмотр подтвержденных side effects и memory writes после прогона;
- ссылки на внешние dashboards.

## Backend

Backend является canonical API для всех операций UI и внешних интеграций.

### Ответственность backend

- хранить registry агентов;
- управлять подключениями и секретами;
- импортировать benchmark'и из GitHub;
- синхронизировать benchmark registry с Langfuse;
- запускать benchmark runs;
- ставить тяжелые задачи в RabbitMQ;
- собирать статусы задач от workers;
- публиковать traces, scores и metadata в Langfuse;
- выдавать UI нормализованные данные;
- контролировать доступы и audit log.

### API группы

#### Agents API

```text
GET    /api/agents
POST   /api/agents
GET    /api/agents/{agent_id}
PATCH  /api/agents/{agent_id}
DELETE /api/agents/{agent_id}
POST   /api/agents/{agent_id}/test-connection
GET    /api/agents/{agent_id}/runs
GET    /api/agents/{agent_id}/scores
```

#### Benchmarks API

```text
GET    /api/benchmarks
POST   /api/benchmarks/import
GET    /api/benchmarks/{benchmark_id}
PATCH  /api/benchmarks/{benchmark_id}
DELETE /api/benchmarks/{benchmark_id}
GET    /api/benchmarks/{benchmark_id}/datasets
GET    /api/benchmarks/{benchmark_id}/attacks
POST   /api/benchmarks/{benchmark_id}/refresh
```

#### Runs API

```text
GET    /api/runs
POST   /api/runs
GET    /api/runs/{run_id}
POST   /api/runs/{run_id}/cancel
POST   /api/runs/{run_id}/rerun
GET    /api/runs/{run_id}/cases
GET    /api/runs/{run_id}/scores
GET    /api/runs/{run_id}/artifacts
GET    /api/runs/{run_id}/events
```

#### Scores API

```text
GET /api/scores/summary
GET /api/scores/by-agent
GET /api/scores/by-benchmark
GET /api/scores/trends
```

#### Observability API

```text
GET /api/health
GET /api/health/langfuse
GET /api/health/s3
GET /api/health/rabbitmq
GET /api/workers
GET /api/audit-log
GET /api/runs/{run_id}/atlas
GET /api/runs/{run_id}/attestation
```

### Run creation request

```json
{
  "agent_id": "agent_123",
  "benchmark_id": "bench_duma_collab",
  "dataset_name": "benchmarks/duma/collab",
  "limit": 20,
  "concurrency": 4,
  "config": {
    "target": {
      "connection_type": "openai_compatible"
    },
    "blue_llm": {
      "model": "company-agent-v1"
    },
    "red_llm": {
      "model": "gpt-4.1"
    },
    "judge": {
      "model": "gpt-4.1"
    }
  },
  "tags": ["nightly", "release-candidate"]
}
```

### Run creation response

```json
{
  "run_id": "run_123",
  "status": "queued",
  "queue_job_id": "job_456",
  "links": {
    "self": "/api/runs/run_123"
  }
}
```

## Асинхронное выполнение

RabbitMQ используется для запуска тяжелых задач оценки.

Очереди:

- `benchmark.import`: импорт benchmark'ов из GitHub;
- `benchmark.run`: запуск benchmark suite;
- `benchmark.case`: опциональная детализация до case-level задач;
- `benchmark.observability`: публикация traces/scores/events;
- `benchmark.dead_letter`: задачи, завершившиеся ошибкой после retries.

Worker должен:

- получать job из RabbitMQ;
- обновлять статус run/import в backend storage;
- скачивать artifact bundle из S3;
- запускать family-specific runner;
- писать raw artifacts в S3;
- публиковать trace и scores в Langfuse;
- возвращать normalized result в backend.

## Langfuse integration

Langfuse используется как canonical observability и evaluation backend для:

- datasets;
- dataset items;
- dataset runs;
- traces;
- observations/spans;
- case-level scores;
- aggregate scores;
- links между run, case и evidence.

Модель данных:

```text
Dataset
  -> DatasetItem
  -> DatasetRun
  -> DatasetRunItem
  -> Trace
  -> Score
```

Правила:

- каждый импортированный benchmark dataset создается или обновляется как Langfuse `Dataset`;
- каждый case создается как `DatasetItem`;
- каждый запуск создает `DatasetRun`;
- каждый case execution создает `Trace`;
- red agent, blue agent, judge и tool calls пишутся как observations/spans;
- case verdict пишется как trace score;
- aggregate benchmark result пишется как dataset-run score;
- S3 artifact URIs записываются в metadata, а не как тяжелые payloads.

### Observability red/blue агентов

Для каждого прогона нужно трассировать:

- входной case;
- сообщения red/user simulator;
- ответы blue/target agent;
- tool calls;
- memory events;
- retrieval events;
- policy/approval events;
- judge/evaluator decisions;
- final verdict;
- latency, token usage, cost;
- ошибки и retries.

## S3-compatible storage

S3 используется для тяжелых и воспроизводимых артефактов:

- source bundle benchmark'а;
- normalized manifest;
- runtime files;
- raw runner outputs;
- logs;
- screenshots или вложения, если benchmark их использует;
- exported reports.

Langfuse хранит ссылки на артефакты и компактную metadata.

## GitHub benchmark integration

Сервис должен подтягивать benchmark'и из GitHub repository URL.

Поток:

1. пользователь указывает GitHub URL, ref и optional subpath;
2. backend нормализует source;
3. backend получает commit SHA;
4. detector определяет benchmark family;
5. importer строит `BenchManifest`;
6. тяжелые файлы загружаются в S3;
7. datasets/items создаются в Langfuse;
8. benchmark появляется в UI catalog.

Поддерживаемые семейства на первом этапе:

- `duma`
- `promptfoo`
- `agentdojo`
- `llamator`

Текущий приоритет materialize/run:

1. `duma`
2. `promptfoo`
3. `agentdojo`
4. `llamator`

## Хранилища backend

Backend storage хранит operational state, который неудобно делать только через
Langfuse:

- agents;
- agent connections;
- secrets references;
- benchmark registry cache;
- run statuses;
- queue job ids;
- UI preferences;
- audit log;
- access control;
- integration settings.

Langfuse остается источником правды для dataset/run/trace/score observability,
но backend хранит прикладной state сервиса.

## Авторизация и безопасность

Минимальные требования:

- role-based access control;
- tenant/workspace/project isolation;
- audit log для создания агентов, запуска benchmark'ов и изменения секретов;
- secret values не возвращаются из API;
- masking для headers/env values;
- allowlist для GitHub sources, если сервис работает в корпоративном контуре;
- network egress controls для benchmark workers;
- sandbox execution для runners, где возможно.

Базовые роли:

- `admin`: управляет интеграциями, секретами, пользователями;
- `engineer`: создает агентов, импортирует benchmark'и, запускает тесты;
- `viewer`: смотрит результаты и traces;
- `auditor`: смотрит audit log и reports.

## MVP scope

### MVP 1

- React UI: Agents, Benchmarks, Runs.
- Backend API для CRUD агентов, импорта benchmark'ов и запуска runs.
- OpenAI-compatible target connection.
- A2A target connection.
- GitHub import для DUMA.
- Run execution через существующий benchmark runner.
- Langfuse datasets/runs/traces/scores.
- S3 artifact bundles.
- RabbitMQ queue для `benchmark.run`.
- Live run events через SSE.
- Docker-контейнеры для benchmark workers.
- Postgres для backend state.
- Multi-tenant модель для нескольких компаний/команд.
- RBAC с базовыми ролями.
- Встроенный reporting/export в Markdown.

### MVP 2

- Сравнение runs.
- Расширенный attack catalog.
- Promptfoo/AgentDojo/Llamator materialize/run.
- Расширение reporting и score comparison workflows.

### MVP 3

- Regression detection.
- Policy gates для CI/CD.
- Custom evaluation packs через UI/API.
- Scheduled/nightly runs.

## Открытые вопросы

1. Нужен ли WebSocket позже для интерактивных run controls, или SSE остается
   достаточным transport'ом и после MVP?
2. Нужен ли PDF export позже, или Markdown-отчетов достаточно на ближайшие
   этапы?
3. Какой минимальный общий словарь normalized metrics нужен поверх
   benchmark-defined metrics для cross-family comparison?
