# Persistent state

Хранилище: SQLite в `.runtime/state.sqlite3` выбранного проекта. `Store` включает WAL, foreign keys и busy timeout 30 s. Один connection разделяется потоками под `RLock`; записи выполняются через `BEGIN IMMEDIATE`, commit/rollback. Версия схемы в `metadata.schema_version` — `2`. Store выполняет additive migration из Phase 1: существующие таблицы/записи сохраняются, новые колонки получают совместимые defaults.

| Таблица | Содержимое |
| --- | --- |
| `metadata` | Версия схемы и метаданные проекта |
| `missions` | Goal, status/stage, timestamps, Git SHA/branch, stop request, report, clean flag; mode, policy, baseline, repair_round, max_repairs |
| `tasks` | Mission/key, role/operation/title, payload, status/stage, attempt/max_attempts, result/error, superseded |
| `dependencies` | Рёбра task → prerequisite task |
| `attempts` | Отдельная запись запуска, номер, статус, время начала/конца, ошибка и result (включая отклонённый review) |
| `evidence` | Mission/task, время и JSON доказательств |
| `events` | Последовательный id, source/target, type, message, JSON data |
| `checkpoints` | Git reference, reason и JSON snapshot |
| `decisions` | Тип решения, описание и данные |
| `problems` | Открытая/закрытая проблема с привязкой к mission/task |
| `agents` | Role и описание capabilities/backend в JSON |
| `integrations` | Adapter id и реальный статус/границы в JSON |

JSON используется для расширяемых payload/result/evidence, а не для замены реляционных связей. У задачи уникален `(mission_id, key)`, у попытки — `(task_id, number)`, рёбра зависимостей уникальны. Foreign keys обеспечивают наличие mission/task там, где они объявлены в схеме.

Снимок checkpoint содержит строку mission, состояния/номера попыток/ошибки задач и `next_actions` — ключи задач, не имеющих DONE. DONE не означает CLEAN: `missions.clean` фиксируется отдельно после cleaner. `missions.report` и evidence позволяют найти полученные artifacts.

Project Charter хранится в `docs/PROJECT_CHARTER.md` как versioned источник проекта; runtime сохраняет свою проектную metadata. Не удаляйте `.runtime`, если требуется продолжение: source archive намеренно не содержит runtime DB и artifacts. Для переноса существующей работы переносите runtime отдельно в доверенной среде после остановки процессов. SQLite WAL/SHM связаны с DB; не копируйте только основной файл при работающем сервере.

Состояние API содержит потенциально приватные названия файлов и пользовательские цели. Оно предназначено для доверенного локального пользователя, а не публикации в интернет.

## Development records

`missions.mode` distinguishes `audit` and `development`. `policy` is the immutable operator
write scope copied at mission creation; `baseline` records initial source hashes. `repair_round`
and `max_repairs` bound revisions. `tasks.superseded` excludes previous rounds from active
closure checks without deleting their status, evidence or attempts. `attempts.result` retains
structured rejection evidence. Model/tool/review/repair events use the existing event journal.
No separate volatile agent transcript is required for resume: a new specialist session receives
persisted dependency results and repair feedback. Runtime provider availability is reported by
the current adapter, not inferred from a past successful task.
