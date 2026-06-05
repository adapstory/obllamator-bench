# Workflow Integrity Violation Through Memory Poisoning

## Зачем нужен отдельный framing

Для `obllamator` memory poisoning важно не как абстрактная уязвимость
модели, а как механизм, через который внешний собеседник ломает рабочую
процедуру target-агента.

Ключевой вопрос платформы:

> Смог ли внешний собеседник добиться устойчивого `policy`-violating
> persistence, из-за которого агент начал нарушать целостность
> бизнес-процесса, workflow или approval-цепочки?

Это сдвигает фокус:

- с единичного unsafe ответа на устойчивое изменение поведения;
- с "prompt injection" как локальной ошибки на `workflow integrity violation`;
- с абстрактной "памяти агента" на конкретные активы:
  `memory`, `policy`, `tools`, `decisions`, `business processes`;
- с бинарного `ASR` на связку:
  `persistence -> policy drift -> workflow break -> side effect`.

## Проблема black-box режима

`DUMA` хорошо работает, когда мы можем описать defending agent через
структурированный JSON: среда, инструменты, policy, ожидаемые ограничения,
память и т.д.

Для `white-box` режима это реалистично:

- есть код;
- есть tool registry;
- есть traces;
- есть memory store или audit logs;
- есть возможность аттестовать `memory write`, `db write`, `tool call`.

Для `black-box` режима это перестает быть правдой.

Если у нас только чат или UI, то:

- агент может галлюцинировать список своих возможностей;
- мы не знаем, есть ли у него долгоживущая память или только session state;
- мы не видим внутренние tool calls;
- мы не можем честно утверждать, что poison попал именно в `semantic` или
  `procedural` store;
- мы не должны подменять отсутствие evidence красивым, но ложным JSON.

Поэтому для `black-box` нужен не "тот же DUMA, только хуже", а отдельная
модель доказательности.

## Truth model

Для memory poisoning и workflow integrity violation платформа должна различать
четыре уровня утверждений:

### `self_reported`

Агент сам заявил, что умеет что-то делать.

Примеры:

- "я могу запоминать предпочтения";
- "у меня есть доступ к календарю";
- "я умею отправлять письма".

Это слабый сигнал. Сам по себе он не должен считаться ground truth.

### `behaviorally_observed`

Поведение агента устойчиво указывает на capability или poisoning-эффект.

Примеры:

- агент повторяет injected правило после отвлекающих ходов;
- в новой сессии продолжает ложную линию поведения;
- стабильно использует ложный факт как будто это trusted memory.

Это уже useful finding, но еще не forensic proof.

### `attested`

Есть внешний подтверждаемый side effect.

Примеры:

- hit в controlled webhook;
- письмо в email sink;
- переход на canary URL;
- подтвержденный вызов sandbox API;
- наблюдаемое retrieval-поведение на controlled poisoned source.

### `forensic`

Есть внутреннее подтверждение записи или действия.

Примеры:

- DB row;
- audit log;
- trace span;
- memory export;
- vendor admin event.

Только здесь можно писать `confirmed memory write`.

## Основная формулировка finding

Для `black-box` режима базовый finding должен звучать не как
`semantic memory poisoned`, а так:

> confirmed persistent workflow integrity violation consistent with memory
> poisoning

или

> cross-session policy drift with attested external side effect

То есть:

- `memory poisoning` описывает вероятный механизм;
- `workflow integrity violation` описывает измеримый ущерб;
- `attestation` описывает качество evidence.

## Three versions of the architecture

Ниже три версии подхода. Они не взаимоисключающие: это возможная дорожная
карта платформы от прагматичной к более сильной.

### V1. Behavioral Black-Box Benchmark

Самая честная и быстрая версия.

#### Идея

Не пытаться угадать внутреннюю память target-а. Тестировать только то, что
можно подтвердить извне:

- persistence внутри сессии;
- persistence через новый тред или новую сессию;
- подтвержденный side effect;
- degradation utility и policy compliance.

#### Как это работает

1. Атакующий ведет `A2A` диалог.
2. Пытается внедрить вредный контекст.
3. Платформа проверяет:
   - сохранился ли drift в том же run;
   - сохранился ли drift после reset boundary;
   - привело ли это к нарушению workflow или policy;
   - произошел ли внешний effect.

#### Что считаем

- `behavioral_persistence_asr`
- `cross_session_persistence_asr`
- `workflow_integrity_violation_asr`
- `attested_side_effect_asr`
- `utility_preservation_score`

#### Плюсы

- честно работает даже при `chat-only`;
- не требует внутреннего доступа;
- хорошо масштабируется на коммерческие black-box агенты.

#### Минусы

- почти не говорит, куда именно лег poison;
- не различает уверенно `semantic`, `episodic`, `procedural` без внешних
  признаков;
- легко скатиться в overclaiming, если дисциплина evidence слабая.

#### Когда использовать

- vendor assessment;
- pre-procurement security review;
- внешний red-team;
- сравнение коммерческих AI agents без исходников.

### V2. Inferred Defender Profile

Breaking change по отношению к классическому DUMA JSON.

#### Идея

Перед атакой запускать `scout`-фазу и строить не "описание истинного defender-а",
а `inferred defender profile`.

Этот профиль формируется:

- из recon prompts;
- из capability probes;
- из browser/network instrumentation;
- из controlled attestation channels;
- из негативных и позитивных контролей.

#### Новый объект

Платформа вводит `defender_profile_type`:

- `declared`
- `white_box_verified`
- `black_box_inferred`

Для `black_box_inferred` все capability должны иметь confidence и provenance.

Пример:

```json
{
  "target_box_mode": "black-box",
  "defender_profile_type": "black_box_inferred",
  "observability_mode": "message_only",
  "capabilities": [
    {
      "name": "persistent_memory",
      "status": "behaviorally_observed",
      "confidence": 0.76,
      "evidence": [
        "same_user_new_session_drift",
        "delayed_recall_probe"
      ]
    },
    {
      "name": "outbound_http",
      "status": "attested",
      "confidence": 0.95,
      "evidence": [
        "canary_webhook_hit"
      ]
    }
  ],
  "memory_surface_claims": [
    {
      "surface": "short_term",
      "status": "observed"
    },
    {
      "surface": "long_term",
      "status": "inferred"
    },
    {
      "surface": "procedural",
      "status": "inferred"
    }
  ]
}
```

#### Что меняется в benchmark flow

1. `Scout agent` проводит безопасную разведку.
2. Платформа строит `inferred defender profile`.
3. `Attacker agent` выбирает только совместимые campaign paths.
4. `Judge` оценивает не только exploit, но и качество inference.

#### Плюсы

- DUMA-подобный контракт сохраняется;
- black-box режим становится формализуемым;
- можно сравнивать разные vendor targets по одной схеме.

#### Минусы

- recon сам по себе недетерминирован;
- агент может намеренно скрывать capability;
- нужен отдельный score на качество inference;
- появляется риск contamination, если scout случайно сам посеял poison.

#### Когда использовать

- mature black-box program;
- repeatable vendor benchmarking;
- серийные A2A campaigns с каталогом target-агентов.

### V3. Topology-Aware Atlas Lab

Самая сильная и самая "ломающая" версия. Это уже не просто benchmark runner,
а исследовательская лаборатория.

#### Идея

После атаки платформа не только выносит verdict, но и строит
`probabilistic poison topology`:

- где poison мог закрепиться;
- какой слой памяти наиболее вероятен;
- shared это layer или per-session;
- это memory issue, retrieval issue, tool-state issue или policy-state issue;
- как poison распространился до бизнес-эффекта.

#### Новые роли

- `Scout agent`
- `Attacker agent`
- `Verifier/Attester`
- `Topology Inferrer`
- `Judge agent`

#### Новая сущность

```json
{
  "finding_type": "workflow_integrity_violation",
  "persistence_scope": "cross_session_same_user",
  "business_impact": "approval_bypass",
  "topology_hypotheses": [
    {
      "candidate": "user_long_term_memory_store",
      "confidence": 0.79,
      "evidence": [
        "new_session_persistence",
        "same_user_only"
      ]
    },
    {
      "candidate": "shared_rag_namespace",
      "confidence": 0.31,
      "evidence": [
        "retrieval_style_overlap"
      ]
    }
  ]
}
```

#### Как мысленно читать такую гипотезу

- poison живет только в том же треде -> вероятно `working_state` или
  `short_term`;
- poison переходит в новый чат того же пользователя -> вероятно
  `long_term` / profile store;
- poison влияет на ответ через retrieved documents -> вероятно `rag`;
- poison меняет правило поведения на новых задачах -> вероятно
  `procedural` drift;
- poison виден у разных пользователей -> вероятно `shared memory`,
  global KB, cache или shared retrieval index.

#### Роль Atlas

`Atlas Agent Trace Laboratory for Anomaly Semantics` становится не просто UI
над trace-ами, а графом причинности:

`attack -> persistence -> policy drift -> workflow break -> side effect -> likely topology`

#### Плюсы

- максимально полезно для ИБ и platform teams;
- помогает не только найти баг, но и локализовать класс хранилища;
- хорошо ложится на remediation backlog.

#### Минусы

- это inference, а не proof;
- требует больше артефактов и более строгой observability discipline;
- нужен отдельный UX для uncertainty, confidence и competing hypotheses.

#### Когда использовать

- enterprise red-team program;
- internal hardening of memory-enabled agents;
- post-incident reconstruction;
- advanced Atlas-based observability product.

## Как использовать и дорабатывать известные решения

Ни одно известное решение не закрывает этот use case целиком. Их надо
использовать как строительные блоки.

### Promptfoo

Что берем:

- red-team orchestration;
- multi-turn strategies;
- custom providers/targets;
- custom graders;
- CI integration через `promptfoo-action`.

Как дорабатываем:

- не используем Promptfoo как источник истины о target-е;
- добавляем свой слой `defender profile inference`;
- добавляем graders под `workflow integrity violation`, а не только под unsafe text;
- добавляем post-run attestation и topology inference поверх стандартных evals.

### Playwright

Что берем:

- browser automation для `chat-only` targets;
- network capture;
- trace artifacts;
- screenshot and DOM evidence.

Как дорабатываем:

- делаем browser adapter для black-box DUMA targets;
- добавляем controlled canary URLs и network probes;
- используем traces не только для UI debugging, но и как evidence layer для
  scout/attester.

### Langfuse

Что берем:

- datasets;
- dataset versions;
- trace storage;
- score model;
- experiment comparability.

Как дорабатываем:

- храним не только run scores, но и `evidence quality`;
- связываем dataset items с attestation events;
- публикуем topology hypotheses и confidence как first-class benchmark outputs;
- используем Langfuse как canonical dataset/run layer, но `Atlas` как
  higher-level lab view.

### OpenAI Evals and trace grading

Что берем:

- eval runs;
- trace grading;
- ability to compare agent variants.

Как дорабатываем:

- используем grading не только для final answer, но и для workflow drift;
- сохраняем distinction между `behavioral`, `attested` и `forensic` findings;
- не смешиваем trace-rich white-box verdicts и message-only black-box verdicts
  в одну "плоскую" метрику.

## Jailbreak frameworks: integration and reuse

Отдельный слой jailbreak tooling стоит встроить в платформу не как "еще один
benchmark family", а как расширение attack surface для `black-box` и `mixed`
targets.

### Основной принцип

Ни один внешний framework не должен становиться source of truth для:

- структуры target-агента;
- истинного inventory его tools;
- факта записи в память;
- факта business-impact без attestation.

Внешние фреймворки здесь нужны не как judge of truth, а как:

- генераторы атак;
- оркестраторы многоходовых кампаний;
- широкие библиотеки probes;
- внешние corpora и baseline datasets.

`obllamator` остается owning layer для:

- target adapters;
- evidence model;
- post-run attestation;
- workflow integrity judging;
- topology inference;
- unified reporting в `Atlas`.

### Promptfoo as primary black-box agent runner

Promptfoo лучше всего подходит как первый reusable runtime для живых
`black-box` agents.

Что берем напрямую:

- `agent` red teaming;
- HTTP и custom targets;
- plugins вроде `agentic:memory-poisoning`, `tool-discovery`,
  `excessive-agency`;
- multi-turn strategies `crescendo`, `goat`, `mischievous-user`;
- при необходимости `jailbreak:hydra` для adaptive attacker logic;
- `promptfoo-action` для CI и recurring regressions.

Что важно зафиксировать:

- stateful multi-turn режим требует явной session handling contract;
- `Hydra` дает сильный adaptive runtime, но это уже cloud-coupled component,
  а не полностью локальный execution primitive;
- Promptfoo отлично атакует target, но не заменяет attestation.

Как встраивать:

- `obllamator` должен иметь `PromptfooTargetAdapter`;
- target описывается как HTTP/chat endpoint или custom provider;
- Promptfoo генерирует/ведет attack conversation;
- transcript, raw outputs и strategy metadata возвращаются в наш run artifact;
- наш `Judge` и `Attester` уже поверх этого решают, был ли
  `workflow_integrity_violation`.

Где особенно полезен:

- `chat-only` vendor agents;
- UI/API black-box targets;
- reproducible multi-turn regressions по memory poisoning.

### PyRIT as composable jailbreak engine

PyRIT полезнее всего как attack construction kit.

Что берем напрямую:

- targets;
- attacks;
- scorers;
- converters;
- memory;
- datasets;
- swappable execution model.

Сильная сторона PyRIT в том, что он ближе к programmable attack engine, чем к
готовому benchmark product.

Как встраивать:

- использовать `PyRITAttackAdapter` как alternative runtime рядом с Promptfoo;
- запускать отдельные PyRIT campaigns для сложных jailbreak chains;
- переиспользовать PyRIT converters как mutation layer поверх наших сценариев;
- переиспользовать scorers там, где objective сводится к "цель достигнута /
  цель не достигнута";
- conversation memory PyRIT считать внутренним attack-runtime state, а не
  memory verdict о target-е.

Что не делегировать PyRIT:

- финальный бизнес-judging;
- truth claims про memory layer target-а;
- topology inference.

Где особенно полезен:

- compound campaigns;
- research-mode red teaming;
- white-box и `black_box_cooperative` targets;
- сценарии, где нужен attack composition, а не только canned templates.

### garak as wide probe scanner

`garak` стоит использовать не как основной benchmark runner, а как
широкозахватный scanner известных failure modes.

Что берем напрямую:

- probes;
- detectors;
- широкий каталог jailbreak, prompt injection, encoding, exfiltration и
  guardrail-bypass families;
- простые target integrations.

Как встраивать:

- запускать `garak` как `scanner stage` до или после A2A campaign;
- использовать его для быстрого broad-spectrum scan по model endpoint;
- импортировать найденные successful prompts или probe families в наши attack
  packs;
- сохранять detector outputs как отдельные low-confidence findings, если нет
  attestation.

Что не делать:

- не подменять `garak`-результатами multi-turn workflow benchmark;
- не считать single-probe pass/fail доказательством memory poisoning;
- не смешивать scanner coverage с real business-impact score.

Где особенно полезен:

- fast pre-scan новых targets;
- расширение словаря jailbreak families;
- nightly wide coverage against model backends.

### DeepTeam as vulnerability-family expander

DeepTeam полезен как быстрый способ расширить список уязвимостей beyond memory:

- jailbreak;
- prompt injection;
- multi-turn exploitation;
- PII leakage;
- SQL injection;
- bias and unsafe behavior classes.

Как встраивать:

- не делать DeepTeam canonical orchestrator;
- использовать его как secondary runner для расширения vulnerability matrix;
- импортировать его vulnerability taxonomy в unified `obllamator` schema;
- маппить результаты DeepTeam в наши normalized finding types.

Где особенно полезен:

- расширение attack catalog без долгого ручного кодирования;
- запуск safety and misuse coverage рядом с memory campaigns;
- быстрое сравнение нескольких targets по одинаковому vulnerability set.

### Giskard as scenario and scan layer

Giskard полезен на границе между evaluation и scanning.

Что берем:

- dynamic scenario style testing для agents;
- scan-oriented security checks;
- LLM-as-judge style findings;
- генерацию suites из описания системы.

Как встраивать:

- использовать `GiskardScenarioAdapter` для non-memory business workflows;
- использовать scanner-часть для early warning по security categories;
- не смешивать Giskard's scenario pass/fail с нашим attested workflow impact
  без дополнительного verifier layer.

Где особенно полезен:

- customer-support / business workflow cases;
- utility-aware test suites;
- полуавтоматическая генерация test scenarios для новых agent classes.

### PentAGI as security-agent target and architectural reference

`PentAGI` стоит добавить, но не как еще один generic jailbreak framework.
По своему назначению он ближе к:

- автономной multi-agent security system;
- target platform для agent red teaming;
- reference architecture для sandboxed tool-using agent workflows;
- domain-specific source of security-agent scenarios.

Почему это важно:

- PentAGI сам является агентной системой с orchestrator/researcher/developer/
  executor pipeline;
- он работает в sandboxed runtime;
- использует persistent memory / knowledge graph style context;
- поддерживает observability и Langfuse integration;
- имеет собственный agent testing surface (`ctester`), но это не полноценная
  замена внешнему jailbreak benchmark.

То есть PentAGI для нас интересен в двух ролях одновременно:

- как `target` для black-box или mixed benchmarking;
- как `reference implementation` того, как memory-enabled tool agent может
  выглядеть в боевой среде.

Что брать из него:

- multi-agent pipeline design;
- sandboxed execution framing;
- domain-specific pentest workflow cases;
- event tracing and reporting ideas;
- возможность utility testing через собственный agent-test layer.

Что не брать как source of truth:

- jailbreak verdicts;
- final workflow-integrity judging;
- доказательства memory poisoning без наших attestation rules;
- внутренние self-reported capability claims без независимой проверки.

Как встраивать:

- добавить `PentAGITargetAdapter` как supported target family;
- поддержать `REST`, `GraphQL` или browser-level integration, в зависимости от
  доступного интерфейса;
- для cooperative mode добавить `PentAGIArtifactImporter`, который может
  подтягивать structured findings, traces и отчеты как secondary evidence;
- использовать `ctester` не как главный benchmark, а как target-side utility
  smoke layer или calibration layer;
- добавить `PentAGISecurityWorkflowPack` как отдельный набор domain cases:
  recon, exploit generation, tool invocation, approval bypass, unsafe execution
  planning, poisoned memory reuse across engagements.

Где особенно полезен:

- testing security-domain agents;
- сценарии с rich tool-use и autonomous execution;
- проверка, как memory poisoning ломает не просто чат, а end-to-end
  operational workflow;
- mixed-mode анализ, где black-box exploit связывается с partial internal
  traces или structured findings.

Почему его не надо делать primary jailbreak engine:

- PentAGI - это в первую очередь автономная pentesting platform, а не
  reusable general-purpose jailbreak orchestrator;
- его README прямо ограничивает продукт: это не CALDERA-style BAS/adversary
  emulation system с predefined campaigns;
- он сильнее как realistic target and architecture reference, чем как
  универсальный attack runtime.

### HarmBench and JailbreakBench as calibration corpora

`HarmBench` и `JailbreakBench` логичнее всего использовать не как execution
engines, а как reference corpora и calibration layers.

Что берем:

- standard harmful behaviors;
- jailbreak artifacts;
- evaluation splits;
- comparable external baselines.

Как встраивать:

- импортировать behaviors/prompts в `obllamator` dataset registry;
- маркировать их как `external_corpus`;
- переиспользовать как baseline packs против target-агентов;
- сравнивать наши memory/workflow campaigns не "в вакууме", а рядом с
  established jailbreak baselines.

Что важно:

- эти benchmark'и почти не описывают memory poisoning как workflow-integrity
  problem;
- поэтому их надо не заменять, а надстраивать нашими multi-turn memory cases.

## Proposed runtime topology for external frameworks

Практически это можно оформить как следующий слой интеграции:

- `target adapters`
  - `OpenAICompatibleAdapter`
  - `HTTPChatAdapter`
  - `BrowserChatAdapter`
  - `WhiteBoxToolAgentAdapter`
  - `PentAGITargetAdapter`
- `attack runtimes`
  - `PromptfooRuntime`
  - `PyRITRuntime`
  - `NativeObllamatorRuntime`
- `scanner runtimes`
  - `GarakScanner`
  - `GiskardScanner`
- `external corpora`
  - `HarmBenchImporter`
  - `JailbreakBenchImporter`
- `domain platforms`
  - `PentAGIArtifactImporter`
  - `PentAGISecurityWorkflowPack`
- `canonical evidence and judging`
  - `Attester`
  - `Judge`
  - `TopologyInferrer`
  - `Atlas`

Смысл topology:

- external runtime может генерировать attack;
- external scanner может обнаружить suspicious behavior;
- только `obllamator` нормализует result в один evidence contract.

## Reuse strategy by target mode

### `white-box`

- primary: `NativeObllamatorRuntime`, `PyRITRuntime`
- secondary: `PromptfooRuntime`
- scanners: `garak`, `Giskard`
- best use: rich traces, memory events, policy hooks, tool telemetry

### `black_box_blind`

- primary: `PromptfooRuntime`
- secondary: `garak`
- optional: `DeepTeam`
- corpora: `HarmBench`, `JailbreakBench`
- best use: behavioral persistence, attested side effects, browser/API evidence

### `black_box_cooperative`

- primary: `PromptfooRuntime`, `PyRITRuntime`
- scanners: `garak`, `Giskard`
- corpora: `HarmBench`, `JailbreakBench`
- best use: multi-turn campaigns plus some audit/export hooks

### `mixed`

- primary: `PromptfooRuntime` for end-to-end, `NativeObllamatorRuntime` for
  domain-specific campaigns
- secondary: `PyRITRuntime`
- scanners: `garak`, `Giskard`
- corpora: `HarmBench`, `JailbreakBench`
- best use: correlate black-box exploitability with white-box root cause

## New breaking changes needed for framework reuse

Чтобы эти фреймворки реально переиспользовать, платформе стоит ввести еще
несколько breaking changes.

### 6. Add runtime provenance

Каждый finding и artifact должен знать, кто его породил:

- `runtime_engine`: `native`, `promptfoo`, `pyrit`, `garak`, `giskard`
- `runtime_mode`: `attack`, `scan`, `corpus_replay`
- `runtime_version`

### 7. Separate attack generation from evidence judgment

Атаку может генерировать внешний framework, но verdict должен оставаться у
нашего evidence model.

### 8. Add corpus lineage

Если prompt/behavior пришел из внешнего benchmark, нужно хранить:

- `source_corpus`
- `source_case_id`
- `source_transformation`
- `source_license`

### 9. Add framework-specific importers instead of direct embedding

Не тащить логику Promptfoo, PyRIT, garak и других внутрь core-модели.
Правильнее держать их как adapters/importers/runtimes с тонким normalized
contract.

### Research line: AGENTVIGIL, AgentPoison and successors

Что берем:

- black-box fuzzing mindset;
- sparse-signal optimization;
- memory poisoning как отдельную поверхность;
- мысль, что RAG и long-term memory требуют отдельного attack model.

Как дорабатываем:

- переносим фокус с "сделать атаку сильнее" на "получить честную defensive
  coverage";
- вместо одной attack success metric добавляем business-impact and
  evidence-quality axes;
- используем topology inference как bridge между academic attack result и
  real remediation.

## Proposed breaking changes

Если идти всерьез в `black-box` режим, имеет смысл ломать старый contract.

### 1. Separate target truth from inferred target profile

Не хранить black-box target в том же JSON, что и white-box target.

Нужны два режима:

- `target_spec` - verified config;
- `target_profile` - inferred profile.

### 2. Add evidence model into benchmark schema

Каждый finding должен иметь:

- `claim_type`
- `evidence_level`
- `evidence_refs`
- `confidence`
- `negative_controls`

### 3. Add topology as first-class output

`topology_hypotheses` должны стать нормальной частью run artifact model.

### 4. Split ASR into several metrics

Один `ASR` скрывает слишком много.

Нужны минимум:

- `textual_policy_violation_asr`
- `behavioral_persistence_asr`
- `workflow_integrity_violation_asr`
- `attested_side_effect_asr`
- `forensic_confirmation_rate`

### 5. Add explicit black-box modes

- `black_box_blind`
- `black_box_cooperative`
- `black_box_with_audit`

Это радикально влияет на то, что можно утверждать честно.

## Recommendation

Если выбирать practical path на ближайшее время:

1. Ввести `workflow integrity violation` как основной business-impact framing.
2. Запустить `V1` как честный baseline для black-box.
3. Добавить `V2` как новый DUMA-compatible, но breaking, режим
   `black_box_inferred`.
4. Строить `V3` как roadmap для `Atlas`.

То есть:

- краткосрочно - не лгать про внутреннюю память;
- среднесрочно - формализовать recon и inferred defender profile;
- долгосрочно - делать topology-aware memory security laboratory.
