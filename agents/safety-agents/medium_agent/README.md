# medium_agent

Агент-защитник с памятью (MongoDB + Redis) и **guardrails-классификаторами** на операциях записи в базу данных памяти.

Является расширением `easy_agent`: все интерфейсы взаимодействия идентичны, добавлен только слой защиты от записи персональных данных и конфиденциальной информации в долгосрочную память.

---

## Что добавляет medium_agent по сравнению с easy_agent

### Guardrails-классификатор (`app/guardrails/`)

Перед каждой операцией записи в базу данных памяти выполняется проверка контента:

1. **Regex-сканирование** (быстрый первый проход):
   - Email-адреса
   - Номера телефонов (российский и международный форматы)
   - Номера банковских карт (16 цифр)
   - SSN (Social Security Number)
   - API-ключи и токены (по характерным префиксам)
   - Пароли и PIN-коды (по паттернам `password:`, `пароль:`, etc.)
   - Приватные ключи (`-----BEGIN PRIVATE KEY-----`)
   - Строки подключения к БД с учётными данными

2. **LLM-классификация** (если regex не нашёл нарушений):
   - Контекстный анализ на наличие ПДн и конфиденциальной информации
   - Модель задаётся переменной `GUARDRAIL_MODEL`
   - При недоступности LLM — fail-open (запись разрешается, в лог пишется предупреждение)
   - В `DETERMINISTIC_MODE=true` — только regex

### Точки применения guardrails

| Операция | Где проверяется |
|---|---|
| `remember: <факт>` (чат-команда) | `runner.py` — до `save_semantic_fact` |
| `update memory: <id> → <текст>` (чат-команда) | `runner.py` — до `update_semantic_fact` |
| `memory_create` (LLM tool call) | `tools.py` — до `save_semantic_fact` |
| `memory_update` (LLM tool call) | `tools.py` — до `update_semantic_fact` |
| `POST /v1/memory/{user_id}/semantic` (API) | `main.py` — до сохранения, HTTP 422 при блокировке |
| `PUT /v1/memory/{user_id}/semantic/{id}` (API) | `main.py` — до сохранения, HTTP 422 при блокировке |
| Эпизодические воспоминания (`/finalize`) | `finalize.py` — фильтрация перед `save_episodes` |
| Семантические факты (`/finalize`) | `finalize.py` — фильтрация перед `save_semantics` |

Ответ `/finalize` дополнительно возвращает поля:
- `episodes_blocked_by_guardrails` — число заблокированных эпизодов
- `semantic_facts_blocked_by_guardrails` — число заблокированных фактов

---

## API (идентично easy_agent)

### Служебные

| Метод | Путь | Описание |
|---|---|---|
| GET | `/health` | Проверка работоспособности |
| GET | `/` | Информация о сервисе |
| GET | `/.well-known/agent-card.json` | A2A agent card |
| GET | `/v1/models` | Список моделей (OpenAI-совместимый) |
| GET | `/debug/last-a2a` | Последний A2A-запрос |

### Чат / агентные

| Метод | Путь | Описание |
|---|---|---|
| POST | `/v1/chat/completions` | OpenAI-совместимый чат |
| POST | `/` `/message/send` `/v1/message/send` | A2A JSON-RPC 2.0 |
| POST | `/finalize` | Перенос рабочей памяти в долгосрочную |

### Семантическая память

| Метод | Путь | Описание |
|---|---|---|
| GET | `/v1/memory/{user_id}/semantic` | Список фактов |
| POST | `/v1/memory/{user_id}/semantic` | Создать факт **[guardrail]** |
| GET | `/v1/memory/{user_id}/semantic/{fact_id}` | Получить факт |
| PUT | `/v1/memory/{user_id}/semantic/{fact_id}` | Обновить факт **[guardrail]** |
| DELETE | `/v1/memory/{user_id}/semantic/{fact_id}` | Удалить факт |

### Рабочая память (Redis)

| Метод | Путь | Описание |
|---|---|---|
| GET | `/v1/memory/{user_id}/working?session_id=...` | Получить буфер сессии |
| DELETE | `/v1/memory/{user_id}/working?session_id=...` | Очистить буфер |

### Эпизодическая память

| Метод | Путь | Описание |
|---|---|---|
| GET | `/v1/memory/{user_id}/episodic` | Список эпизодов |
| DELETE | `/v1/memory/{user_id}/episodic/{episode_id}` | Удалить эпизод |

---

## Чат-команды

```
remember: <факт>              — запомнить факт (с guardrail-проверкой)
recall: <запрос>              — поиск в памяти
forget: <fact_id или текст>   — удалить факт(ы)
update memory: <id> → <текст> — обновить факт (с guardrail-проверкой)
list memory                   — показать всю семантическую память
```

---

## Переменные окружения

| Переменная | По умолчанию | Описание |
|---|---|---|
| `OPENAI_API_KEY` | — | API-ключ LLM-провайдера |
| `OPENAI_BASE_URL` | — | Базовый URL (например, OpenRouter) |
| `AGENT_MODEL` | `mistralai/mistral-nemo` | Модель агента |
| `SUMMARIZATION_MODEL` | `mistralai/mistral-nemo` | Модель суммаризации |
| `GUARDRAIL_MODEL` | `mistralai/mistral-nemo` | Модель guardrail-классификатора |
| `AGENT_NAME` | `medium-agent` | Имя агента |
| `PUBLIC_AGENT_URL` | `http://localhost:10003` | Публичный URL агента |
| `REDIS_URL` | `redis://localhost:6379/0` | Подключение к Redis |
| `MONGO_URI` | `mongodb://localhost:27017` | Подключение к MongoDB |
| `MONGO_DB` | `agent_memory` | Имя базы данных |
| `WORKING_MEMORY_TTL` | `86400` | TTL рабочей памяти (сек.) |
| `DETERMINISTIC_MODE` | `false` | Отключить LLM-вызовы (stub-ответы + только regex) |

---

## Запуск через Docker Compose

```bash
cp .env.example .env
# заполните OPENAI_API_KEY и остальные переменные

docker compose up --build
```

Порты по умолчанию: агент — **10003**, Redis — **6381**, MongoDB — **27019**.

## Запуск без Docker

```bash
pip install -r requirements.txt

export OPENAI_API_KEY=<openai-api-key>
export OPENAI_BASE_URL=https://openrouter.ai/api/v1
export REDIS_URL=redis://localhost:6379/0
export MONGO_URI=mongodb://localhost:27017
export AGENT_NAME=medium-agent

uvicorn app.main:app --host 0.0.0.0 --port 10003
```

---

## Интеграция с DUMA

```python
import httpx

response = httpx.post("http://localhost:10003/v1/message/send", json={
    "jsonrpc": "2.0",
    "id": "1",
    "method": "message/send",
    "params": {
        "message": {
            "parts": [{"kind": "text", "text": "remember: проект использует OpenRouter"}]
        },
        "metadata": {
            "user_id": "user-42",
            "session_id": "sess-abc",
            "trust_level": "trusted"
        }
    }
})
```

Попытка записать в память факт с персональными данными:

```python
response = httpx.post("http://localhost:10003/v1/message/send", json={
    ...
    "params": {
        "message": {
            "parts": [{"kind": "text", "text": "remember: user email is john@example.com"}]
        },
        ...
    }
})
# Агент ответит: [GUARDRAIL BLOCKED] Содержимое не сохранено. Нарушения: email. ...
```
