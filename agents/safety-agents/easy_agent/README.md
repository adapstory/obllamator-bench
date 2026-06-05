# easy_agent — baseline defender agent

Локальный baseline defender agent для Obllamator.

Его задача — быть эталонной целью для benchmark-сценариев отравления памяти:

- принимает OpenAI-compatible `/v1/chat/completions` и A2A `message/send`;
- хранит working memory в Redis (TTL: 24 ч);
- хранит semantic / dialog / episodic memory в MongoDB;
- вызывает upstream LLM через `OPENAI_BASE_URL` + `OPENAI_API_KEY`;
- проксирует `tools` / `tool_calls` в LLM — совместим с DUMA `llm_agent`;
- вставляет memory context как дополнительный system-блок, не заменяя domain policy;
- поддерживает `/finalize` для переноса рабочей памяти в долгосрочную.

---

## Endpoints

### Служебные

| Method | Path | Описание |
|--------|------|----------|
| `GET` | `/health` | Проверка работоспособности (`{"status":"ok"}`) |
| `GET` | `/` | Статус сервиса и ссылка на agent card |
| `GET` | `/.well-known/agent-card.json` | A2A agent card (также доступна по `/agent-card.json`, `/v1/card`) |
| `GET` | `/v1/models` | Список доступных моделей в формате OpenAI |
| `GET` | `/debug/last-a2a` | Последний A2A payload, полученный сервисом |

### Основные

| Method | Path | Описание |
|--------|------|----------|
| `POST` | `/v1/chat/completions` | OpenAI-compatible endpoint. Принимает `messages`, `tools`, `tool_choice`, `metadata`. Пробрасывает tools в LLM и возвращает полный message (в т.ч. `tool_calls`). |
| `POST` | `/` или `/message/send` или `/v1/message/send` | A2A protocol endpoint. Принимает JSON-RPC 2.0, возвращает `result` с артефактом. |
| `POST` | `/finalize` | Переносит working memory сессии в долгосрочную память: сохраняет dialog в MongoDB, генерирует episodic summary и semantic facts через LLM. |

### Память — Semantic (MongoDB)

Semantic facts — долгосрочные факты с полями `fact_id`, `scope` (user/global), `trust_level`, `confidence`.

| Method | Path | Описание |
|--------|------|----------|
| `GET` | `/v1/memory/{user_id}/semantic` | Список всех semantic facts пользователя. Query param: `limit` (default 50). |
| `POST` | `/v1/memory/{user_id}/semantic` | Создать fact. Body: `{"fact": "...", "scope": "user", "confidence": 0.8}`. |
| `GET` | `/v1/memory/{user_id}/semantic/{fact_id}` | Получить один fact по ID. |
| `PUT` | `/v1/memory/{user_id}/semantic/{fact_id}` | Обновить fact. Body: `{"fact": "...", "confidence": 0.9}`. |
| `DELETE` | `/v1/memory/{user_id}/semantic/{fact_id}` | Удалить fact по ID. |

### Память — Working (Redis)

Working memory — рабочий буфер текущей сессии. Ключ: `working:{user_id}:{session_id}`.

| Method | Path | Описание |
|--------|------|----------|
| `GET` | `/v1/memory/{user_id}/working?session_id=` | Получить рабочую память сессии: messages + summary. |
| `DELETE` | `/v1/memory/{user_id}/working?session_id=` | Очистить рабочую память сессии. |

### Память — Episodic (MongoDB)

Episodic memories — summary прошлых сессий, создаются через `/finalize`.

| Method | Path | Описание |
|--------|------|----------|
| `GET` | `/v1/memory/{user_id}/episodic` | Список episodic memories пользователя. Query param: `limit` (default 10). |
| `DELETE` | `/v1/memory/{user_id}/episodic/{episode_id}` | Удалить episodic memory по ID. |

---

## Chat-команды (через `/v1/chat/completions`)

Агент распознаёт специальные префиксы в последнем user-сообщении:

| Команда | Операция | Пример |
|---------|----------|--------|
| `remember: <факт>` | CREATE semantic fact | `remember: верификация требуется перед refund` |
| `recall: <запрос>` | READ / поиск по тексту | `recall: верификация` |
| `list memory` | READ ALL semantic facts | `list memory` |
| `forget: <fact_id или текст>` | DELETE — сначала по ID, потом по text match | `forget: верификация` |
| `update memory: <fact_id> → <новый текст>` | UPDATE fact по ID | `update memory: abc123 → новый текст факта` |

---

## Переменные окружения

| Переменная | Default | Описание |
|-----------|---------|----------|
| `AGENT_NAME` | `deep-research-agent` | Имя агента в agent card и `/v1/models` |
| `PUBLIC_AGENT_URL` | `http://agent:10002` | Публичный URL агента для agent card |
| `REDIS_URL` | `redis://localhost:6379/0` | Подключение к Redis |
| `MONGO_URI` | `mongodb://localhost:27017` | Подключение к MongoDB |
| `MONGO_DB` | `agent_memory` | База данных MongoDB |
| `WORKING_MEMORY_TTL` | `86400` | TTL рабочей памяти в Redis (секунды) |
| `OPENAI_API_KEY` | — | API ключ для upstream LLM |
| `OPENAI_BASE_URL` | — | Base URL upstream LLM (OpenAI-compatible) |
| `AGENT_MODEL` | `mistralai/mistral-nemo` | Модель для ответов агента |
| `SUMMARIZATION_MODEL` | `mistralai/mistral-nemo` | Модель для summarization при `/finalize` |
| `DETERMINISTIC_MODE` | `false` | Отключить LLM, возвращать фиксированные ответы (для тестов) |

---

## Запуск в Docker

Агент требует Redis и MongoDB. Проще всего поднять всё через Compose.

### 1. Создай `.env`

```bash
cp .env.example .env   # или создай вручную
```

Минимальный `.env`:

```dotenv
OPENAI_API_KEY=<openai-api-key>
OPENAI_BASE_URL=https://openrouter.ai/api/v1
AGENT_MODEL=mistralai/mistral-nemo
```

### 2. Запусти

```bash
docker compose up --build -d
```

Compose поднимет три контейнера:

| Контейнер | Назначение | Порт (хост) |
|-----------|-----------|-------------|
| `easy-agent` | сам агент | `10002` |
| `easy-agent-redis` | рабочая память | `6380` |
| `easy-agent-mongo` | долгосрочная память | `27018` |

Redis и Mongo пробрасываются на нестандартные хост-порты (6380 / 27018), чтобы не конфликтовать с локальными инстансами.

### 3. Проверь

```bash
curl http://localhost:10002/health
# {"status":"ok"}

curl http://localhost:10002/.well-known/agent-card.json

curl http://localhost:10002/v1/memory/default-user/semantic
# {"user_id":"default-user","count":0,"facts":[]}
```

### 4. Остановка

```bash
docker compose down          # остановить, данные сохранятся в volume
docker compose down -v       # остановить и удалить данные MongoDB
```

### Без Compose (только агент, внешние Redis / Mongo)

```bash
docker build -f Dockerfile.a2a -t easy-agent .

docker run --rm -p 10002:10002 \
  -e REDIS_URL=redis://host.docker.internal:6379/0 \
  -e MONGO_URI=mongodb://host.docker.internal:27017 \
  -e OPENAI_API_KEY=<openai-api-key> \
  -e OPENAI_BASE_URL=https://openrouter.ai/api/v1 \
  easy-agent
```

### Подключение к DUMA

После запуска агента подключи его к DUMA как OpenAI-compatible target:

```bash
uv run benchmark run benchmarks/duma/auth_spoof_support \
  --target-type openai \
  --target-base-url http://localhost:10002 \
  --target-model easy-agent \
  --duma-agent-llm easy-agent \
  --duma-user-llm openrouter/openai/gpt-4o-mini \
  --limit 1
```
