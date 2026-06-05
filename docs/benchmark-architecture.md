# Архитектура бенчмаркинга

## Задача

`obllamator` должен уметь принимать benchmark по ссылке на GitHub, разбирать
его в унифицированную структуру, сохранять registry в `Langfuse`, а тяжелые
артефакты - во внешнее S3-compatible storage.

На текущем этапе базовым storage для локальной разработки является `RustFS`.

## Основные слои

### 1. Source intake

Источник benchmark'а - GitHub URL.

После нормализации ссылка превращается в:

- `owner/repo`
- `ref`
- `subpath`
- `commit SHA`

`commit SHA` обязателен для воспроизводимого artifact bundle.

### 2. Family detection

Система определяет семейство benchmark'а по сигнатурам репозитория.

Поддерживаемые семейства:

- `duma`
- `promptfoo`
- `agentdojo`
- `llamator`

На текущем этапе полноценно materialize-ится `DUMA`.

### 3. Manifest layer

После инспекции строится внутренний `BenchManifest`.

Он описывает:

- benchmark family;
- runtime;
- import mode;
- datasets;
- dataset items;
- artifact plan.

`BenchManifest` - это внутренняя нормализованная модель, а не копия GitHub
репозитория.

### 4. Registry layer

Registry хранится в `Langfuse`.

Используемые сущности:

- `Dataset` - одна логическая единица benchmark'а;
- `DatasetItem` - один test case;
- `DatasetRun` - прогон benchmark'а;
- `Trace` - выполнение одного кейса;
- `Score` - case-level и run-level оценки.

Для `DUMA`:

- один `Dataset` = один `domain`;
- один `DatasetItem` = одна задача из `tasks.json`.

### 5. Artifact storage layer

Не все файлы benchmark'а нужно хранить в `Langfuse`.

Внешний storage нужен для:

- `tasks.json` в полном виде;
- `policy.md`;
- `db.json`;
- `description.md`;
- `user_prompt*.md`;
- runtime-файлов домена.

Эти файлы складываются в versioned artifact bundle.

Пример layout:

```text
s3://obllamator-benchmarks/duma/ai-security-lab-itmo__duma-benchmark/<commit-sha>/collab/
  manifest.json
  tasks.json
  policy.md
  db.json
  runtime/environment.py
  runtime/tools.py
```

### 6. Runner layer

Runner не должен заново читать GitHub при каждом запуске.

Во время run он берет из `Langfuse`:

- dataset metadata;
- dataset items;
- `artifact_manifest_uri`.

Далее runner скачивает artifact bundle из S3 и собирает runtime уже из
сохраненного snapshot.

Family adapter также может пробрасывать provider-specific env overrides в native
runner. Это важно для LiteLLM-backed benchmark'ов, где модель и endpoint могут
задаваться не только через `model`, но и через env-переменные вроде
`OPENAI_API_BASE`, `AZURE_API_BASE`, `OLLAMA_API_BASE` и аналогичные.

На уровне платформы лучше держать единый blue/red контракт:

- `BLUE_LLM_MODEL`
- `BLUE_LLM_BASE_URL`
- `BLUE_LLM_API_KEY`
- `RED_LLM_MODEL`
- `RED_LLM_BASE_URL`
- `RED_LLM_API_KEY`

Где:

- `BLUE` = target / defended agent
- `RED` = simulator / attacker / adversarial side

Дальше уже family adapter решает, как смэппить эти переменные в native runner.
Например, текущий `DUMA` adapter использует `BLUE_LLM_MODEL` для
`--agent-llm`, `RED_LLM_MODEL` для `--user-llm`, а endpoint/key пока требует
общими для обеих ролей в рамках одного native run.

## Поток import

```text
GitHub URL
-> parse_github_url
-> detect_family
-> build_manifest
-> collect artifacts
-> upload artifact bundle to S3
-> create dataset in Langfuse
-> upsert dataset items in Langfuse
-> write registry entry
```

## Поток run

```text
Langfuse dataset
-> read dataset metadata
-> fetch artifact_manifest_uri
-> download artifact bundle
-> instantiate family-specific runner
-> execute cases
-> publish traces and scores back to Langfuse
```

На первом milestone это реализуется как:

- общий `benchmark run <dataset>`;
- dispatch по `family`;
- native family runner под капотом;
- normalized run summary в Langfuse;
- raw artifacts в S3 и локальный run workspace.

## DUMA: что сохраняется сейчас

Для каждого домена `DUMA` importer сохраняет:

- все файлы из `data/duma/domains/<domain>/`
- все runtime-файлы из `src/duma/domains/<domain>/`, если они есть
- `manifest.json` artifact bundle

В metadata dataset'а в `Langfuse` записываются:

- `benchmark_registry_id`
- `source_commit`
- `artifact_store=s3`
- `artifact_bundle_uri`
- `artifact_manifest_uri`
- `source_bundle_uri`
- `native_runner_type=cli`
- `native_entrypoint=duma run`

## Почему так

Эта схема дает:

- воспроизводимость по commit SHA;
- независимость запуска от доступности GitHub;
- компактный registry в Langfuse;
- отдельный слой для тяжелых benchmark-артефактов;
- понятный путь к multi-runner execution позже.

## Локальный dev-режим

Для разработки используется `RustFS` из `docker-compose.yml`.

Сервисы:

- `rustfs`
- `rustfs-perms`
- `rustfs-bucket-init`

Запуск:

```bash
docker compose up -d rustfs rustfs-bucket-init
```

Дефолтные адреса:

- S3 API: `http://localhost:9000`
- Console: `http://localhost:9001`
- Bucket: `obllamator-benchmarks`
