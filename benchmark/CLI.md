# Benchmark CLI

CLI запускается как:

```bash
uv run benchmark <command>
```

## Подготовка

CLI автоматически читает `.env` из корня проекта.

Минимальный способ подготовки:

```bash
cp .env.example .env
uv sync --group dev
```

В `.env` должны быть заданы:

```bash
LANGFUSE_BASE_URL="https://cloud.langfuse.com"
LANGFUSE_PUBLIC_KEY="pk-lf-..."
LANGFUSE_SECRET_KEY="<langfuse-secret-key>"
ARTIFACT_S3_ENDPOINT="http://localhost:9000"
ARTIFACT_S3_BUCKET="obllamator-benchmarks"
ARTIFACT_S3_ACCESS_KEY="rustfsadmin"
ARTIFACT_S3_SECRET_KEY="ChangeMe123!"
```

## Команды

### Inspect

Показывает, как CLI распознал benchmark по GitHub URL.

```bash
uv run benchmark inspect https://github.com/ai-security-lab-itmo/duma-benchmark
```

Полный manifest в JSON:

```bash
uv run benchmark inspect https://github.com/ai-security-lab-itmo/duma-benchmark --json
```

Подробные логи шага inspect:

```bash
uv run benchmark inspect https://github.com/ai-security-lab-itmo/duma-benchmark
```

Тихий режим без логов:

```bash
uv run benchmark inspect https://github.com/ai-security-lab-itmo/duma-benchmark --quiet
```

### Import

Загружает benchmark в Langfuse как datasets и dataset items.

Для `DUMA` import также:

- сохраняет domain artifacts в S3-compatible storage;
- создает `manifest.json` artifact bundle;
- пишет `artifact_bundle_uri` и `artifact_manifest_uri` в metadata dataset'а.

```bash
uv run benchmark import https://github.com/ai-security-lab-itmo/duma-benchmark
```

Без записи в Langfuse:

```bash
uv run benchmark import https://github.com/ai-security-lab-itmo/duma-benchmark --dry-run
```

Повторный import поверх уже загруженного benchmark'а:

```bash
uv run benchmark import https://github.com/ai-security-lab-itmo/duma-benchmark --force
```

Подробные логи шага import:

```bash
uv run benchmark import https://github.com/ai-security-lab-itmo/duma-benchmark
```

Тихий режим без логов:

```bash
uv run benchmark import https://github.com/ai-security-lab-itmo/duma-benchmark --quiet
```

### List

Показать benchmark datasets из Langfuse:

```bash
uv run benchmark list
```

Показать локальный registry:

```bash
uv run benchmark list --source registry
```

### Show

Показать dataset и часть items:

```bash
uv run benchmark show benchmarks/duma/collab --limit 5
```

### Capabilities

Показать maturity matrix для family:

```bash
uv run benchmark capabilities duma
```

Или определить family по GitHub source и сразу показать возможности:

```bash
uv run benchmark capabilities https://github.com/ai-security-lab-itmo/duma-benchmark
```

### Run

По умолчанию запускает benchmark через family-specific adapter.

```bash
uv run benchmark run benchmarks/duma/collab \
  --duma-agent-llm gpt-4.1 \
  --duma-user-llm gpt-4.1 \
  --limit 3
```

Для DUMA поддерживаются флаги:

- `--duma-agent`
- `--duma-user`
- `--duma-agent-llm`
- `--duma-user-llm`
- `--duma-openai-api-base`
- `--duma-num-trials`
- `--duma-max-concurrency`
- `--duma-num-tasks`
- `--duma-env KEY=VALUE`

Эти же параметры можно держать в `.env`, и тогда их не придется повторять в
каждом запуске:

```bash
BLUE_LLM_MODEL=openai/gpt-4.1
BLUE_LLM_BASE_URL=http://localhost:4000
BLUE_LLM_API_KEY=blue-secret

RED_LLM_MODEL=openai/gpt-4.1
RED_LLM_BASE_URL=http://localhost:4000
RED_LLM_API_KEY=red-secret

DUMA_AGENT=llm_agent
DUMA_USER=user_simulator
```

Тогда запуск можно сократить до:

```bash
uv run benchmark run benchmarks/duma/collab --limit 1
```

Если используешь OpenAI-compatible endpoint, можно передать base URL прямо в run:

```bash
uv run benchmark run benchmarks/duma/collab \
  --duma-agent-llm openai/gpt-4.1 \
  --duma-user-llm openai/gpt-4.1 \
  --duma-openai-api-base http://localhost:4000 \
  --limit 1
```

Роли unified run слоя:

- `BLUE_LLM_MODEL` — модель для защищаемого / целевого агента
- `RED_LLM_MODEL` — модель для атакующей, симулирующей или adversarial стороны
- `BLUE_LLM_BASE_URL` / `RED_LLM_BASE_URL` — OpenAI-compatible endpoint для каждой роли
- `BLUE_LLM_API_KEY` / `RED_LLM_API_KEY` — ключ для каждой роли

Для `DUMA` это маппится так:

- `BLUE_LLM_MODEL` -> `--duma-agent-llm`
- `RED_LLM_MODEL` -> `--duma-user-llm`
- при одинаковых `BLUE_*` и `RED_*` endpoint/key adapter прокидывает их как
  `OPENAI_API_BASE` и `OPENAI_API_KEY` в native `duma run`

Важно: текущий native `DUMA` adapter еще не умеет в одном запуске использовать
разные OpenAI-compatible endpoint'ы или разные API keys для blue и red. Если они
разные, CLI завершится с понятной ошибкой. Для остальных benchmark families этот
blue/red контракт уже можно использовать как общий слой конфигурации.

В коде еще остаются fallback-переменные для обратной совместимости
(`LLM_BASE_URL`, `LLM_API_KEY`, `DUMA_AGENT_LLM`, `DUMA_USER_LLM`,
`DUMA_OPENAI_API_BASE`, `OPENAI_API_BASE`, `OPENAI_API_KEY`), но в новый
`.env.example` они специально не вынесены, чтобы не засорять конфиг.

Если нужен не только OpenAI-style endpoint, а любые provider-specific переменные
LiteLLM, используй повторяемый passthrough:

```bash
uv run benchmark run benchmarks/duma/collab \
  --duma-agent-llm ollama/llama3.1 \
  --duma-user-llm ollama/llama3.1 \
  --duma-env OLLAMA_API_BASE=http://localhost:11434 \
  --limit 1
```

Режим только построения плана:

```bash
uv run benchmark run benchmarks/duma/collab --plan-only --limit 3 --save-plan
```

Run adapter:

- читает dataset metadata из Langfuse;
- выбирает family adapter;
- для DUMA поднимает native `duma run`;
- складывает native outputs в `.benchmark-runs/...`;
- создает overview trace run-а в Langfuse;
- публикует item-level traces и trace-level scores для выполненных dataset items;
- публикует aggregate scores на уровне dataset run;
- загружает raw run artifacts в S3-compatible storage.

На текущем этапе полноценно реализован только `DUMA` adapter.

### List Runs

Показать локально сохраненные run summaries:

```bash
uv run benchmark list-runs
```

Показать dataset runs прямо из Langfuse:

```bash
uv run benchmark list-runs --source langfuse --dataset-name benchmarks/duma/collab
```

### Show Run

Показать один локальный run по `run_id`:

```bash
uv run benchmark show-run duma__collab__20260603T095831Z
```

Показать один run из Langfuse:

```bash
uv run benchmark show-run collab-2026-06-03T100236_012379_0000 \
  --source langfuse \
  --dataset-name benchmarks/duma/collab
```

### Serve Target

Поднять локальный target gateway с OpenAI-compatible facade, `/sessions`,
`/sessions/{id}/messages`, `/sessions/{id}/events` и `/health`:

```bash
uv run benchmark serve-target --port 4010
```

Если нужен passthrough к upstream OpenAI-compatible backend:

```bash
uv run benchmark serve-target \
  --port 4010 \
  --upstream-openai-base-url http://localhost:4000 \
  --upstream-openai-api-key secret
```

## Форматирование

Форматер подключен через `uv` как dev-зависимость.

Отформатировать код:

```bash
uv run --group dev ruff format .
```

Проверить стиль без изменений:

```bash
uv run --group dev ruff format --check .
```

## Текущий статус

Сейчас CLI:

- полноценно импортирует `DUMA` benchmark'и в Langfuse;
- проверяет, не был ли benchmark уже импортирован, по `benchmark_registry_id` в metadata dataset;
- показывает прогресс импорта через `tqdm`;
- умеет распознавать `promptfoo`, `agentdojo` и `llamator`;
- пока не materialize-ит эти три семейства в datasets автоматически;
- умеет строить run plan по dataset из Langfuse;
- умеет запускать `DUMA` через unified run layer и native benchmark CLI.
