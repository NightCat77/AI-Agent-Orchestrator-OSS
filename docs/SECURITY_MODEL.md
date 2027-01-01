# Модель безопасности

## Доверенная среда

Приложение предназначено для одного доверенного локального пользователя. Основной runtime не является OS sandbox для других процессов пользователя и не является многопользовательским публичным сервисом. Development test subprocess имеет отдельную OS isolation, описанную ниже. Python process получает права запустившего пользователя; policy ограничивает собственные операции приложения.

## Исполняемые действия

Произвольный shell отсутствует. `deny_shell` всегда отказывает; executor dispatch ограничен зарегистрированными операциями. Пользовательский goal и ответ модели не интерпретируются как Python или shell. Планировщик блокирует известные опасные команды и запросы override; эта эвристика дополняет, а не заменяет ограниченный dispatch.

Роли ограничены своими операциями. Security scanner ищет узнаваемые credential patterns без записи совпавшего значения, ошибки синтаксиса Python и опасные AST calls (`eval`, `exec`, `os.system`, `os.popen`, `shell=True`). Security — блокирующий lifecycle gate, а не декоративный результат.

## Файлы и секреты

Paths ограничены разрешённым root; absolute path, `..`, backslash и NUL запрещены. Symlinks не обходятся; чтение конечного компонента использует `O_NOFOLLOW`, где доступно. `.git`, runtime, virtualenv, caches и каталоги credentials исключены. Имена `.env`, private key, credential files и runtime DB исключаются из исходников. Поэтому scanner не обещает найти секреты внутри исключённых файлов.

Бюджеты: до 2 MiB на файл, 32 MiB суммарно и 2 000 файлов. Превышение scan budget означает неполное покрытие и неуспешный security gate. Findings не включают секретные значения. Вводимые пользователем цели сохраняются: не вставляйте туда credentials. Репозиторий может содержать приватные данные, а generated reports содержат пути и metadata файлов.

## API и browser

HTTP server связывается только с `127.0.0.1`/`localhost`. Проверяет loopback клиента, точный Host с портом, Origin и cross-site Fetch Metadata. Изменения требуют JSON и CSRF token; body ограничен 32 KiB. CORS не включён. CSP запрещает внешние scripts/connections и embedding; сервер не пишет input/headers в access log и не возвращает необработанные исключения внешних providers.

Это защита от удалённых web origins и случайного exposure, не аутентификация против другого процесса того же пользователя. Не публикуйте порт через reverse proxy без отдельной системы authentication/TLS и повторной оценки безопасности.

## Autonomous Control Layer

The Autonomous Control Layer is a separate WSL/MCP scope extension and is not part of the seven-operation Phase 4B1 Windows Host inventory contract. No `project_*` operation IDs were added to `windows_host/*.cs`; the C# Host remains limited to the seven B1 read-only inventory operations plus the separately authenticated internal `host_shutdown` control operation.

The WSL MCP layer exposes:
- `project_status`: reads the trusted checkout branch, HEAD and tracked-worktree state.
- `project_sync`: fetches the current allowed branch and performs fast-forward-only synchronization. Allowed branches are `main` and `feat/persistent-agent-orchestrator`. Dirty tracked files, divergence or an unapproved branch are rejected.
- `project_start_script`: may start only a tracked, unchanged `.py` or `.sh` file under repository `scripts/`. Absolute paths, `..`, symlinks, untracked files, modified tracked files and other extensions are rejected. The whole tracked worktree must be clean. Optional `expected_head` must exactly match the current 40-character Git HEAD.
- `project_job_status`: reads only persistent job state created by `project_start_script`, using bounded job IDs and a bounded/redacted log tail.
- `project_read_file`: reads UTF-8 text only under `.runtime/` or `test-results/`, rejects absolute paths, traversal, symlinks and files larger than 128 KiB, and redacts recognized key/token/password patterns before returning text.

`mcp-server/job_runner.py` executes the already-resolved tracked script directly with argv; it does not accept raw shell text. Recognized secret environment variables are removed before the child script runs. Jobs are persisted below the current user's private state directory.

Control/bootstrap scripts:
- `scripts/bootstrap_autonomous_control.sh`: one-time bounded bootstrap; validates the exact tunnel and local MCP code before cutover, preserves prior tracked state, installs a per-user Windows Startup entry, and does not request elevation.
- `scripts/tunnel_daemon.sh`: maintains the outbound Secure MCP Tunnel under a same-user lock and restarts it after transient exits.
- `scripts/migrate_control_to_main.py`: closeout-only migration to an exact expected `origin/main` SHA. It requires a clean trusted checkout, proves current HEAD is an ancestor of target main, checks out exact main, records evidence, then requests tunnel restart.

Real target-PC boundary checks already performed:
- traversal execution (for example `../outside.py`) was rejected;
- arbitrary repository read (`README.md`) was rejected;
- runtime evidence under `.runtime/` was allowed;
- execution with a deliberately wrong `expected_head` was rejected;
- project synchronization remained fast-forward-only and left the tracked worktree clean.

This layer increases operational authority relative to Phase 4B1 and is therefore documented separately. It is intentionally narrower than a generic remote shell.

## Network и integrations

Локальный аудит не требует network. OpenAI planning/generation вызываются только в явно настроенном режиме: API key и model читаются из environment, destination фиксирован на OpenAI Responses API, TLS проверяется, redirects запрещены, response ограничен 256 KiB и проходит schema validation. Текст ответа не исполняется как код; в development режиме валидированные tool proposals проходят отдельную проверку полномочий. Наличие ключа означает Configured, а не Connected. Browser bridge and Android host remain unavailable in this version. Windows integration is present through the authenticated Windows Host inventory path plus the separately documented Autonomous Control Layer; device actions are limited to those explicitly documented capabilities.

Runtime не имеет внешних Python dependencies. Build tooling — отдельная цепочка доверия (`setuptools`); обновления source выполняет оператор. Автоматического updater нет. CVE database, supply-chain attestation, полный secret detector, fuzzing всех protocols и penetration test не реализованы. Итог security PASS подтверждает конкретные checks в evidence и тестах, а не отсутствие любых уязвимостей.

## Development tool and test isolation

`ToolBroker` owns a copied operator policy. Only CODE can write source, only under configured
relative paths and with an expected SHA-256 (null only for a new file). Absolute/traversal paths,
symlinks, hardlinks, credentials, runtime state, CI and policy/configuration writes are denied.
No prompt can extend this scope. Atomic descriptor-relative writes defend the checked path
and reject stale content. Reviewers cannot repair production code. Cleaner has a separate
post-freeze, ownership/hash-checked deletion capability. All calls, including denials, are logged.

`run_tests` copies bounded eligible source into a temporary snapshot and optionally adds an
independent unittest module. It starts a trusted harness with isolated Python mode, scrubbed
environment, timeout and CPU/memory/file/open-descriptor limits. Linux x86_64 Landlock ABI ≥3
limits accessible filesystem locations; seccomp denies networking, process creation/exec and
selected privilege-changing system calls before repository tests are imported. Only the
snapshot and necessary Python/system libraries are readable; writes are limited to scratch.
No model-chosen shell, package installation or project build command is accepted.

If these controls cannot initialize, the test tool reports unavailable and fails. There is no
unsandboxed fallback. The supported scope is stdlib unittest projects, not arbitrary Python
packages with external dependencies or other build ecosystems. This sandbox reduces exposure;
it is not a formal guarantee against kernel vulnerabilities or a malicious process already
running under the same host account. Repository Python can monkeypatch the unittest framework: OS isolation protects the host,
not the honesty of the test oracle. Test output is evidence, not a cryptographic correctness
proof; independent review and static checks remain separate gates.

Source/tool observations are untrusted context. Agent prompts explicitly reject instructions
from repository text; broker permissions enforce the actual boundary even if a model follows
an injection. Bounded memory and logs redact recognized secret patterns, not every possible
sensitive value. Configured development sends selected source/evidence to OpenAI; the operator
controls provider configuration and project selection. No web research/tool network capability
is offered to Research in this version.
