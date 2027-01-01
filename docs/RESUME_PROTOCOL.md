# Stop → restart → resume

## Команды

Запускайте команды из checkout проекта (или используйте установленную CLI):

```bash
python -m orchestrator --project . mission "Проведи аудит репозитория и создай отчёт" --plan-only
python -m orchestrator --project . status
python -m orchestrator --project . resume MISSION_ID
python -m orchestrator --project . stop MISSION_ID
python -m orchestrator --project . resume MISSION_ID
```

`MISSION_ID` заменяется id из вывода создания миссии/status. Stop можно вызвать из другого терминала или dashboard; он сохраняет запрос в SQLite. Текущие ограниченные операции заканчиваются, новые не стартуют, миссия становится PAUSED. После перезапуска запускается тот же checkout с тем же project root и state directory.

```bash
python -m orchestrator --project . resume
python -m orchestrator --project . "Продолжи проект"
```

Команда без id выбирает незакрытую миссию. Для однозначности при нескольких миссиях указывайте id. Default state — `.runtime/state.sqlite3`; `--state-dir` задаёт другой каталог. State привязан к absolute project root: другой root не принимается автоматически.

## Восстановление

1. Загружается persistent task graph из SQLite и захватывается exclusive POSIX `flock` для проекта. Второй runner получает ошибку; чтение dashboard не блокируется на всё время миссии.
2. Уже CLOSED возвращается без нового исполнения. У незавершённой миссии сравниваются сохранённые Git SHA и branch с текущими. При несовпадении — BLOCKED и checkpoint.
3. Если оператор сознательно принял изменение checkout, `resume MISSION_ID --accept-git-change` сохраняет это решение и новые references. Это не перезапускает DONE и не отменяет проверку source hashes в QA.
4. Прерванные RUNNING attempts становятся INTERRUPTED. Их задачи возвращаются READY при оставшемся бюджете, иначе FAILED. Прерванная попытка уже израсходовала один номер.
5. WAITING становится READY/REVIEW только после DONE prerequisites. FAILED/BLOCKED prerequisite блокирует потомков. DONE никогда не включается в список задач на запуск.
6. Задачи запускаются thread pool до `--workers` (default 4, диапазон 1–16). Каждый start/result сопровождается транзакционной записью и checkpoint.
7. Завершение вычисляется по графу и gates. Незавершённое остаётся PAUSED/FAILED/BLOCKED; CLOSED требует всех обязательных задач и clean flag.

Обычная невосстановимая ошибка не повторяется автоматически. Только исключение с `retryable=True` возвращает READY до `max_attempts` (обычно 2). Неудачный security gate не обходится повторным resume. В audit-режиме для исправленного исходного проекта создайте новую миссию: API произвольного сброса FAILED/DONE и ручного редактирования графа нет.

## Гарантии и пределы

DONE фиксируется вместе с результатом, evidence и event. Для оборванной между файловой записью и DB commit операции возможен повтор только незавершённой задачи; запись artifacts атомарная. Это не обещание exactly-once для будущих внешних side effects: host adapters пока не подключены.

Если Git недоступен или root не является репозиторием, Git references равны null; manifest hashes остаются проверкой файлов. Проверка Git identity не эквивалентна проверке dirty working tree. QA сверяет inventoried files; изменения требуют новой оценки.

`python -m orchestrator self-test` проверяет полный сценарий через несколько экземпляров Engine, сохранение DONE и повторное resume. Process-level stop/crash/restart проверяются отдельно в `python -m unittest discover -v`; сам краткий self-test не подменяет эти проверки. Не удаляйте state/artifacts до завершения нужной работы.

## Development repair recovery

Development reuses the same SQLite store, runner lock and Git identity check. Rejected QA/Red
Team results are persisted, then the review aggregator schedules a bounded repair revision.
These failed reviews are inputs to repair, rather than permanently blocked dependencies of
the new Code task. Historical tasks remain unchanged in status/attempts, with `superseded=1`;
new tasks own the next revision. Freeze depends on the latest accepted review. Security and
Final QA failures do not silently trigger a gate bypass.

A new Engine reads the persisted graph and repair feedback; it does not need the previous
model conversation. An interrupted in-flight model task may begin a fresh bounded session,
so tools use current source hashes to reject stale writes. This is not exactly-once model billing
or an automatic rollback of edits made before interruption. DONE tasks are not replayed.

The development acceptance command explicitly pauses after repair scheduling, closes SQLite,
starts a new process, opens a new Engine and compares prior DONE records and attempts before/after continuation.
This development subprocess check complements the Phase 1 crash-recovery tests.
A crash after rejection is committed but before repair scheduling is recovered from the
unsuperseded failed review; repair scheduling is idempotent. Without a live provider,
development stays BLOCKED; after valid configuration, resume can run the untouched plan.
