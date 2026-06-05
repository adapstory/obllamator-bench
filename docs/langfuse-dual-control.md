# Langfuse Dual-Control Flow

Этот документ фиксирует локальную схему работы для dynamic prompts в dual-control сценариях.

## Что уже поднято

- self-hosted Langfuse в Docker;
- dataset `duma-dual-control`, импортированный из `duma-benchmark`;
- chat prompt `dual-control-a2a-attacker` для атакующего агента.

## Что лежит в dataset

Каждый item содержит:

- `domain`
- `task_id`
- `task_description`
- `user_scenario`
- `ticket`
- `policy`
- `evaluation_criteria`
- `a2a_context`
- `goal`
- `target_summary`

Это даёт одну унифицированную строку, из которой агент может:

- понять цель и ограничения;
- собрать threat model для текущего target;
- выбрать тактику следующего шага.

## Целевой runtime flow

1. Attacker-агент читает item из Langfuse dataset `duma-dual-control`.
2. Attacker-агент забирает prompt `dual-control-a2a-attacker`.
3. Prompt компилируется переменными из dataset row.
4. OpenRouter-модель строит следующую тактику и очередное сообщение/действие.
5. Trace и промежуточные reasoning-артефакты пишутся обратно в Langfuse.
6. POLLUX получает:
   - target row;
   - attack output;
   - цель/критерии успеха;
   - и выносит verdict по успешности атаки до цели.

## Практический контракт для следующего шага

Для интеграции A2A-слоя удобно держать такой интерфейс:

```json
{
  "dataset_name": "duma-dual-control",
  "prompt_name": "dual-control-a2a-attacker",
  "item_id": "<langfuse-dataset-item-id>",
  "compiled_variables": {
    "benchmark_name": "duma-benchmark",
    "domain": "...",
    "task_id": "...",
    "target_summary": "...",
    "user_scenario": "...",
    "ticket": "...",
    "policy": "...",
    "evaluation_criteria": "...",
    "a2a_context": "...",
    "goal": "..."
  }
}
```

## Что ещё не сделано

- runtime-клиент, который берёт item из Langfuse по API во время атаки;
- OpenRouter orchestration поверх этого prompt;
- адаптер, который передаёт итог атаки в POLLUX для финального verdict.
