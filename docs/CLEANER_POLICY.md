# Cleaner policy

Cleaner — исполняемый gate после FEATURE_FREEZE. Следующий раздел описывает audit-режим; development-режим уточнён ниже. Он сначала читает `freeze.json` и проверяет SHA-256 каждого frozen artifact; без достоверного freeze cleanup запрещён.

## Что может удаляться

Только файл текущей mission artifacts directory, перечисленный в `manifest.json.owned_transient_files`, с:

- именем `.owned-transient-*` без разделителей пути;
- совпадающим SHA-256;
- размером не более 2 MiB;
- допустимым path без symlink/выхода из root.

Остальные записи становятся review candidates, а не командами удаления. Текущий report generator не создаёт таких transient artifacts, поэтому обычный успешный cleaner не удаляет ничего. Реальная функция здесь — проверка freeze, ownership, inventory и regression; отсутствие удаления является допустимым результатом.

## Что анализируется без удаления

Cleaner группирует одинаковое содержимое по hashes и отмечает source files с `.bak`, `.tmp`, `.orig`. Совпадение hash не доказывает ненужность файла. Dead-code reachability, unused dependencies, старые flags, stale resources, abandoned branches/worktrees не имеют автоматического доказательства ненужности; это явно указанное ограничение, не завершённая очистка таких объектов.

После cleanup заново проверяются source/report hashes, необходимые разделы report и freeze. Security final review и final QA затем выполняются как отдельные задачи. Cleaner не запускает произвольные project build/test scripts: его regression относится к создаваемому assessment deliverable. Тесты самого orchestrator выполняются отдельной командой unittest.

`cleanup.json` содержит `deleted`, `review`, `duplicate_content_groups`, `passed`, `clean`, checks и limitations. DONE cleaner означает завершённую проверку, а `clean` отдельно отражает отсутствие unresolved review candidates. Mission CLOSED требует clean flag; поэтому все задачи DONE сами по себе не закрывают проект с unresolved cleanup review. Неподтверждённые кандидаты нельзя автоматически удалить ради зелёного статуса.

## Development mode

Development freeze records source hashes in `source-freeze.json`. The CLEANER specialist is
a separate model session with read tools, `cleanup_candidates` and `delete_owned_temporary`;
it has no general source-write or shell capability. The broker requires feature freeze and an
operator-owned temporary-file map with matching hashes. Current development missions supply
an empty ownership map: no source file can be deleted automatically. This deliberately leaves
uncertain dead code, dependencies and branch/worktree cleanup as review findings.

A deterministic candidates check supplements the model result. Unresolved candidates/review
prevent CLEAN; unchanged frozen source is checked after gates. Final QA runs isolated unittest
regression after Cleaner and Security. Cleaner itself has no test tool in this version. No
claim is made that an empty deletion list proves every unused implementation was found.
