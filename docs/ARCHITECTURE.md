# Архитектура

## Контуры

```text
CLI / browser dashboard
         │
         ▼
Engine → bounded planner → persisted task graph
         │                         │
         │                   dependency scheduler
         │                         │
         │                   executor registry
         │                         │
         └──── SQLite ← events / attempts / evidence
                                   │
                         role-specific gates / reports
```

`orchestrator/store.py` предоставляет SQLite journal и транзакции; `planner.py` строит допустимый DAG; `security.py` ограничивает файловый доступ и проверяет исходники; `adapters.py` отделяет внешние integrations. `server.py` обслуживает локальный JSON API и static UI. Runtime использует стандартную библиотеку Python; dashboard — HTML/CSS/JavaScript без CDN и UI framework.

## Планирование и исполнение

Задачи имеют отдельные `role`, `operation`, `stage`, зависимости, состояние, лимит попыток, результат и ошибку. Локальный planner выбирает готовый граф аудита по явно поддержанным признакам цели. Это честный adapter-based multi-agent runtime: роли являются разными исполнителями и независимыми критериями проверки, а не двенадцатью отдельными процессами с LLM.

Начальные RESEARCH и DATA не зависят друг от друга. ARCHITECT требует обе задачи, CODE создаёт отчёт по результатам, затем QA и PRODUCT_ACCEPTANCE проверяют его независимо. Freeze фиксирует artifacts перед cleaner; security и final QA завершают граф. Параллелизм применяется к готовым независимым задачам; порядок зависимостей сохраняется. Dashboard допускает одну исполняемую миссию за раз.

Дешёвый локальный backend обслуживает поддержанный сценарий без модельных вызовов. OpenAI adapter имеет отдельные явно задаваемые модели для simple/complex advice и optional reasoning. Эти настройки не означают проверенную доступность модели. Возвращённый моделью текст проходит schema validation и не становится shell-командой.

## Состояние и интерфейс

SQLite — операционный источник истины. В одной транзакции сохраняются изменения статуса и события. Checkpoint содержит снимок задачи/миссии, Git reference и next actions; восстановление использует текущие записи task graph. Reports лежат в runtime artifacts, evidence и ссылки на них — в DB.

`GET /api/state` возвращает реальное состояние. `GET /api/session` выдаёт CSRF token текущего server process. `POST /api/missions` создаёт план; `POST /api/missions/{id}/run`, `/resume`, `/stop` управляют выполнением. Сервер отдаёт только явно перечисленные static assets, не произвольные локальные файлы. История и связи карты формируются по событиям выполнения.

## Границы доверия

Обычная цель, содержимое исходников и ответы модели — данные с низким доверием. Model output предлагает вызовы только зарегистрированных tools; tool broker отдельно проверяет роль, arguments и policy. Произвольные инструкции из текста не выполняются. Роль получает только зарегистрированные операции. Windows/Android adapters заканчиваются исключением unavailable; браузерная ChatGPT-сессия не подключена. Runtime не получает инструменты, модели, GitHub credentials или subagent API, которыми пользовалась среда разработки.

См. [SECURITY_MODEL.md](SECURITY_MODEL.md), [STATE_SCHEMA.md](STATE_SCHEMA.md) и [RESUME_PROTOCOL.md](RESUME_PROTOCOL.md).

## Optional configured model path
`ORCHESTRATOR_PLANNER=openai` selects validated model planning. The proposal can add up to six
research/inventory/architecture tasks, with acyclic dependencies and separate evidence files.
Role analysis consumes bounded metadata. CODE generates one inert artifact in the mission directory;
an independent API request checks acceptance. Model tasks never run shell, modify project source,
remove lifecycle gates or acquire device privileges. Provider contract tests are stubbed; live inference
has not been established in the build environment.

## Phase 2: development execution

`development.py` adds a guarded development DAG alongside the preserved audit planner.
`agent_runtime.py` handles schema-validated specialist/model sessions; `agent_tools.py` enforces
role permissions and executes actual source writes; `context.py` retrieves compact memory.
`test_sandbox.py` isolates the fixed unittest subprocess using Linux Landlock and seccomp.
The normal app uses a configured OpenAI provider or Offline; test-provider injection exists
only in Python code, never as a dashboard integration setting.

Architect/Research and later QA/Red Team can run concurrently. A rejected review creates a
new persisted Code/reviewer round, with bounded repair count and retained historical evidence.
Feature freeze, Cleaner, Security and Final QA remain mandatory server-owned gates. Snapshot
API adds model backend, role contracts, offered tools, attempts and repair events; the existing
glass UI renders those records without synthetic progress.

See [DEVELOPMENT_RUNTIME.md](DEVELOPMENT_RUNTIME.md) for exact contract, graph, limits and
acceptance artifact meanings. The optional audit model path above remains an inert-artifact
workflow; its restrictions must not be confused with scoped development writes.
