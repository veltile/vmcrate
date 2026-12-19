# Bewray: реализация общего интерфейса CLI, TUI и будущего Desktop

**Proposed, 15 декабря 2026.** Дополнение к [CLI/TUI-дизайну](bewray-cli-tui-design.md), только U1. Никакого нового Firecracker-плана. Здесь два принятых решения: **один публичный вход `vmcrate` и одна поставка с проверяемыми компонентами; один TUI с маршрутами «Машины» и «Проекты»**. Один интерфейс не требует одного процесса, репозитория или ОС-рантайма. [ADR 0006](../adr/0006-micro-runtime-boundary.md) сохраняет pinned внешний `vmicro`, [ADR 0013](../adr/0013-declarative-machine-lifecycle.md) сохраняет `bewray.yaml` и scope проекта, [ADR 0014](../adr/0014-firecracker-microvm-parity.md) оставляет движки за их адаптерами. Desktop позже пользуется тем же application API, а не парсит CLI. Сейчас **без** desktop/web/демона/IPC, переименования бинарника или каталогов, Nx/build-tools, Compose, новых разрешений/мутаций.

## 1. Точки входа и реальные владельцы

| Что | Сейчас, в текущем дереве | Куда после U1 |
|---|---|---|
| Парсер и создание контекста | [`src/cli.rs`](../../src/cli.rs#L330); [`main.rs:25–49`](../../src/main.rs#L25) до dispatch: `Cmd::Project` → read-only Ctx без файлового logging, top-level `Cmd::Tui` → обычный Ctx. [`commands/mod.rs:458,530`](../../src/commands/mod.rs#L458) разводит два пути. | Определить TUI route **до** Ctx/logging, затем вызвать один Shell. Логика скрытой команды, broker inspect и других read-only verbs остаётся как есть. |
| Inventory TUI | [`commands/tui.rs:371,511,697,1133,1197`](../../src/commands/tui.rs#L371): guard, `--vm` start-on-log, фоновые inventory/metrics, legacy `:` запускает второй `vmcrate`. | Сохранить `--vm/--refresh/--no-color` и начальную вкладку «Машины», оставить виджеты/фильтр. В общей оболочке заменить произвольный `:` на типизированные read-only действия; это явно отмеченное изменение TUI, не CLI. |
| Project TUI | [`project::dispatch`](../../src/commands/project.rs#L80) → [`lifecycle::dashboard`](../../src/commands/project/lifecycle.rs#L1112) со своим raw mode/key loop; `ProjectScope` владеет canonical manifest, registry и ownership. | `vmcrate project tui [-f FILE]` — ярлык **того же Shell**, открывает уже выбранный Project route. Старый loop удалить только после parity tests, не оставить вторым живым входом. |
| Project CLI | [`cli.rs:596–646`](../../src/cli.rs#L596), [`lifecycle.rs:851–937`](../../src/commands/project/lifecycle.rs#L851): **уже есть** `plan --json` и `status --json`. [`stats/logs:1020–1079`](../../src/commands/project/lifecycle.rs#L1020): stats без флагов JSON v1 с guest/host, logs provider tail; boot/agent недоступны. Это свежее предыдущего дизайна. | Переиспользовать отчёт, а не переизобретать JSON. Golden прежних JSON/табов/exit; richer output только явно, без обещания что `fingerprint` манифеста уже guard/plan ID. |
| Proof / runtime | [`src/api.rs:191–228`](../../src/api.rs#L191) → [`backends/micro.rs:959–1021`](../../src/backends/micro.rs#L959) → pinned `vmicro status`. Legacy допускает отсутствие attempt; в текущем `status` vmicro JSON v2 есть owner/generation, но `attempt_id` не возвращён (`vmicro/crates/vmicro/src/main.rs:2257–2266`). | UI читает доказательство, не создаёт его. Из `running`, локального attempt и legacy `binding_verified` делать `Unknown` для строгой привязки; не дописывать ожидаемый ID в чужое наблюдение. Никаких изменений runtime wire в U1. |

## 2. Один вход, одна терминальная оболочка

- `vmcrate tui` → «Машины» в текущем inventory scope. `--vm NAME` здесь только старый старт на логе. «Проекты» без открытого манифеста — picker с явным вводом/выбором пути, не поиск по предкам/cwd и не приём чужих записей. Ошибка открытия остаётся на экране, не переключает scope на Inventory.
- `vmcrate project tui` берёт ровно `./bewray.yaml` по старому явному project invocation; `-f FILE` выбирает другой документ. `vmcrate tui -f FILE` **предлагаемая** короткая форма с тем же маршрутом, конфликтует с `--vm` (Clap). Canonical scope открывает application layer уже после маршрутизации, без смены cwd. Открытие, Tab и refresh не пишут project state/log/lock, не запускают ВМ. У standalone/full и native micro остаются разные возможности.
- Один guard/raw mode/alternate screen, один входной event loop и разные проекции в нём. Top-level Inventory без флагов в U1 сохраняет существующую инициализацию; прямой project route всегда read-only **до** Ctx/logging, а переход из Inventory использует собственный read-only project handle. `IsTerminal` stdin/stdout до guard, `NO_COLOR`/`--no-color`, RAII с откатом частичного enter; не переносить побочный `tmux set`. `q/Esc/Ctrl-C` закрывают форму или наблюдение, не сигнал VM и не guest cancel.

Интеграционный эскиз для `cli.rs` → `main.rs` → `commands/tui.rs` (добавляется только в U1-C, здесь преднамеренно не standalone). `file: Option<PathBuf>` в `Cmd::Tui` с `#[arg(short, long, conflicts_with = "vm")]`; остальные поля как сейчас. В `main` `route` вычисляется после special-case веток и до `Ctx::from_env…`; `Manifest` добавляется в существующее условие read-only. Dispatch передаёт `route` одному `tui::run_shell`, `ProjectAction::Tui` больше не вызывает lifecycle dashboard.

```rust
enum InitialPage { Machines { focus: Option<String> }, Manifest(std::path::PathBuf) }
fn tui_page(cmd: &cli::Cmd) -> Option<InitialPage> {
    use cli::{Cmd, ProjectAction};
    match cmd {
        Cmd::Tui { file: Some(path), .. } => Some(InitialPage::Manifest(path.clone())),
        Cmd::Tui { file: None, vm, .. } => Some(InitialPage::Machines { focus: vm.clone() }),
        Cmd::Project { action: ProjectAction::Tui { file } } =>
            Some(InitialPage::Manifest(std::path::PathBuf::from(file.as_str()))),
        _ => None,
    }
}
// В execute_command: let page = tui_page(&cmd);
// read_only = existing_read_only || matches!(&page, Some(InitialPage::Manifest(_)));
// С этих же флагов строятся Ctx и logging. Перед обычным dispatch можно
// обработать Some(page) через run_shell; refresh/no_color передать из Cmd.
```

## 3. Общий read seam и расписание worker

**U1-A:** crate-private `application::project`, query ports инъектируются. Существующий `ProjectScope::open/read/observe` остаётся адаптером в lifecycle (не обращаем dependency обратно к CLI). `ProjectReport` — MachineKey, recorded phase, desired/admitted где уже доступно, типизированные conditions и diagnostic codes, freshness/source. `Binding::Verified(RunKey) / Missing / Invalid(reason) / Unknown(reason)`. `RunKey` = scope + machine + verified generation/attempt; disk/operation ID отдельно. `Missing` не `Unknown`. No write, no mutation; guest metrics нового API через exact-current proof до/после запроса, если нет такого read seam — вернуть `Unknown(binding_unconfirmed)` без нового guest dial. Не ломать существующие legacy probes в первом пакете. VMM running ≠ kernel observed ≠ agent ready; app check не добавлять.

```rust
// Эскиз границы. DTO, Clock и Diagnostic создаёт U1-A, UI в них не виден.
trait ProjectQueries {
    fn project_report(&self, scope: &ProjectScopeKey, limit: ProbeBudget)
        -> Result<ProjectReport, Diagnostic>;
    fn guest_sample(&self, exact_run: &VerifiedRunKey, limit: ProbeBudget)
        -> Result<GuestSampleReport, Diagnostic>;
}
// CLI печатает report через Write; Shell отправляет тот же тип во view model.
// budget: local monotonic deadline + отмена read waiter, не разрешение на действие.
```

**U1-C:** две линии `Rows/Guest`, максимум один активный запрос и один latest pending **на линию**. `r`/tick coalesce; `try_send/try_recv`, никакого blocking I/O, join или STDOUT из worker в key loop. [Rust bounded channel](https://doc.rust-lang.org/std/sync/mpsc/fn.sync_channel.html); [crossterm 0.29](https://docs.rs/crossterm/0.29.0/crossterm/terminal/index.html). Propagate остаток monotonic budget до каждого provider probe, выбранную/видимые строки сначала, partial report на дедлайне, не `N × 4s`. Стартовый bound: rows total 4 s, guest total 5 s, tick 3 s, stale >6 s; если текущий API с фиксированным timeout не позволяет уложиться, отдельный согласованный seam в `src/api.rs` или `Unknown(deadline_unavailable)`, не утверждать что транспорт отменён. Signalling только локальному read-worker/query child, которым владеет запрос, никогда VMM/guest. При отмене снять ticket и не принимать поздний результат; предыдущий same-key sample можно показывать как last known с возрастом. Кеш только в памяти, ограничен; при смене scope или attempt сброс, а выбор машины сохраняется по MachineKey. Worker несёт фактическое доказательство ответа отдельно от echoed request key.

## 4. Standalone reducer для U1-C

Этот блок компилируется `rustc --edition=2024 --test`, без Cargo, VM/IO и зависимостей. Числовые ID только fixture. `selection` хранит стабильную MachineKey отдельно от подтверждённого attempt; при исчезновении строки production router очищает выбор, не меняет его на соседний index. `finish` принимает только данные с уже проверенным источником; unavailable/timeout в production — отдельный диагностический ответ той же линии. Reply race тесты используют чистые Fake answers, не backend.

<!-- standalone-rust unified-tui -->
```rust
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scope {
    Inventory(u64),
    Project(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Route {
    Machines(u64),
    ProjectPicker,
    Project(u64),
}

impl Route {
    fn scope(self) -> Option<Scope> {
        match self {
            Self::Machines(id) => Some(Scope::Inventory(id)),
            Self::Project(id) => Some(Scope::Project(id)),
            Self::ProjectPicker => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MachineKey { scope: Scope, id: u64 }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RunKey { machine: MachineKey, attempt: u128 }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Lane { Rows = 0, Guest = 1 }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QueryKey { Rows(Scope), Guest(RunKey) }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Ticket { route_epoch: u64, request: u64, key: QueryKey }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Answer {
    Rows { scope: Scope, count: u16 },
    Guest { verified_run: RunKey, available_bytes: u64 },
}

impl Answer {
    fn key(self) -> QueryKey {
        match self {
            Self::Rows { scope, .. } => QueryKey::Rows(scope),
            Self::Guest { verified_run, .. } => QueryKey::Guest(verified_run),
        }
    }
}

struct Model {
    route: Route,
    route_epoch: u64,
    request: u64,
    selection: Option<(MachineKey, Option<u128>)>,
    pending: [Option<Ticket>; 2],
    last: [Option<(Ticket, Answer, u64)>; 2],
}

impl Model {
    fn new(route: Route) -> Self {
        Self { route, route_epoch: 0, request: 0, selection: None,
               pending: [None; 2], last: [None; 2] }
    }

    fn navigate(&mut self, route: Route) -> bool {
        if self.route == route { return true; }
        let Some(epoch) = self.route_epoch.checked_add(1) else { return false; };
        self.route = route;
        self.route_epoch = epoch;
        self.selection = None;
        self.pending = [None; 2];
        self.last = [None; 2];
        true
    }

    fn select(&mut self, machine: MachineKey, verified_attempt: Option<u128>) -> bool {
        if self.route.scope() != Some(machine.scope) { return false; }
        let next = Some((machine, verified_attempt));
        if self.selection != next {
            self.selection = next;
            self.pending[Lane::Guest as usize] = None;
            self.last[Lane::Guest as usize] = None;
        }
        true
    }

    fn key(&self, lane: Lane) -> Option<QueryKey> {
        match lane {
            Lane::Rows => self.route.scope().map(QueryKey::Rows),
            Lane::Guest => self.selection.and_then(|(machine, attempt)| {
                attempt.map(|attempt| QueryKey::Guest(RunKey { machine, attempt }))
            }),
        }
    }

    fn start(&mut self, lane: Lane) -> Option<Ticket> {
        let key = self.key(lane)?;
        self.request = self.request.checked_add(1)?;
        let ticket = Ticket { route_epoch: self.route_epoch, request: self.request, key };
        self.pending[lane as usize] = Some(ticket);
        Some(ticket)
    }

    fn cancel(&mut self, lane: Lane) -> Option<Ticket> {
        self.pending[lane as usize].take()
    }

    // captured_ms comes from the local monotonic clock, never from the guest.
    fn finish(&mut self, lane: Lane, ticket: Ticket, answer: Answer, captured_ms: u64) -> bool {
        let i = lane as usize;
        if self.pending[i] != Some(ticket) || self.key(lane) != Some(ticket.key)
            || answer.key() != ticket.key { return false; }
        self.pending[i] = None;
        self.last[i] = Some((ticket, answer, captured_ms));
        true
    }

    fn visible(&self, lane: Lane, now_ms: u64) -> Option<(Answer, bool)> {
        let (ticket, answer, captured_ms) = self.last[lane as usize]?;
        if self.key(lane) != Some(ticket.key) { return None; }
        let stale = now_ms.checked_sub(captured_ms).is_none_or(|age| age > 6_000);
        Some((answer, stale))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worker_reply(ticket: Ticket) -> Answer {
        match ticket.key {
            QueryKey::Rows(scope) => Answer::Rows { scope, count: 1 },
            QueryKey::Guest(run) => Answer::Guest { verified_run: run, available_bytes: 28 },
        }
    }

    #[test]
    fn same_scope_after_navigation_cannot_accept_previous_ticket() {
        let mut m = Model::new(Route::Project(1));
        let a = m.start(Lane::Rows).unwrap();
        assert!(m.navigate(Route::ProjectPicker));
        assert!(m.start(Lane::Rows).is_none());
        assert!(m.navigate(Route::Machines(1)));
        let i = m.start(Lane::Rows).unwrap();
        assert!(m.navigate(Route::Project(1)));
        let b = m.start(Lane::Rows).unwrap();
        assert!(!m.finish(Lane::Rows, a, worker_reply(a), 4));
        assert!(!m.finish(Lane::Rows, i, worker_reply(i), 5));
        assert!(m.finish(Lane::Rows, b, worker_reply(b), 6));
    }

    #[test]
    fn same_machine_different_attempt_invalidates_metrics_and_keeps_selection() {
        let mut m = Model::new(Route::Project(2));
        let key = MachineKey { scope: Scope::Project(2), id: 7 };
        assert!(m.select(key, None));
        assert!(m.start(Lane::Guest).is_none());
        assert!(m.select(key, Some(41)));
        let a = m.start(Lane::Guest).unwrap();
        assert!(m.finish(Lane::Guest, a, worker_reply(a), 10));
        let late = m.start(Lane::Guest).unwrap();
        assert!(m.select(key, Some(42)));
        assert_eq!(m.selection, Some((key, Some(42))));
        assert!(m.visible(Lane::Guest, 11).is_none());
        let b = m.start(Lane::Guest).unwrap();
        assert!(!m.finish(Lane::Guest, late, worker_reply(late), 12));
        assert!(!m.finish(Lane::Guest, b, worker_reply(a), 12));
        assert!(m.finish(Lane::Guest, b, worker_reply(b), 13));
    }

    #[test]
    fn superseded_or_duplicate_reply_cannot_update_cache() {
        let mut m = Model::new(Route::Machines(1));
        assert!(!m.select(MachineKey { scope: Scope::Project(1), id: 9 }, Some(1)));
        let first = m.start(Lane::Rows).unwrap();
        let next = m.start(Lane::Rows).unwrap();
        assert!(!m.finish(Lane::Rows, first, worker_reply(first), 17));
        assert!(m.finish(Lane::Rows, next, worker_reply(next), 20));
        assert!(!m.finish(Lane::Rows, next, worker_reply(next), 21));
        assert_eq!(m.visible(Lane::Rows, 6_020), Some((worker_reply(next), false)));
        assert_eq!(m.visible(Lane::Rows, 6_021), Some((worker_reply(next), true)));
        let cancelled = m.start(Lane::Rows).unwrap();
        assert_eq!(m.cancel(Lane::Rows), Some(cancelled));
        assert!(!m.finish(Lane::Rows, cancelled, worker_reply(cancelled), 6_022));
    }
}
```

## 5. Пакеты, совместимость и проверка

| Когда | Файлы относительно `vmcrate/` | Приёмка и стоп-условие |
|---|---|---|
| **U1-A первым, только он** | Новые `src/application/{mod,project}.rs`, `src/lib.rs` для регистрации, узкий read adapter в `src/commands/project/lifecycle.rs`, `tests/project_observation_ux.rs`. | Fixture no-run/not-applied, exact known, absent/stale, scope disagreement, no create/write/lock/log. Свежий proof обязателен только для новых claims; если отсутствует, report unknown. Никаких правок renderer/аргументов/provider/wire/мутаций. |
| **U1-B после A** | `src/cli.rs`, `src/commands/project.rs`, `src/commands/project/{lifecycle,format}.rs`, `tests/project_cli_ux.rs` и его snapshots. | Old `plan/status --json`, `stats` always-JSON и `logs` проходят byte/fields+exit golden где детерминированно (timestamps нормализовать). Rich W0 output только под явным `-o human/json`; `--json` остаётся legacy v1, не переопределять. Не использовать legacy `binding_verified` как authority; исправление его внешней семантики только явным compatibility decision. Usage `2` stderr; доменные ошибки прежние, JSON stdout один объект и LF, no ANSI. Не включать watch/NDJSON/exec changes. |
| **U1-C после B** | `src/{cli,main}.rs`, `src/commands/{mod,tui}.rs`, `src/commands/tui/{model,shell}.rs` (новые), `src/commands/project/lifecycle.rs` (удалить второй loop после parity), `tests/project_tui_ux.rs`/fixtures. | Оба маршрута у одного Shell, «Машины/Проекты» без неявного проекта. Guard rollback/TUI no-TTY/TTY/no-color, worker cancellation/stale, project route no writes до Ctx. Inventory флаги и доступ к логам сохранены, self-CLI palette не зовёт `current_exe`. Если нет безопасного read seam, карточка unavailable с причиной; никакого CLI fallback. |

**Проверки:** (1) production entry `CARGO_BIN_EXE_vmcrate` с fake state/runner: `validate/plan/status/stats` legacy shape/codes и rich consistency, `--vm + --file` usage `2`, неверный manifest не проходит в Inventory, временный проект state dir отсутствует до/после, нет вызовов mutation port; (2) pure fixtures: одинаковое имя в разных scopes, A→B→A, switch attempt/superseded/cancel, поздний worker не обновляет cache; (3) snapshot 120×30/80×24/40×12 и monochrome: фокус по ID, lagging read отмечен как stale, ownership unknown отмечен текстом; (4) PTY с shim: `Tab`, `r`, `q/Esc/Ctrl-C`, ошибка после включения raw mode, terminal restored, тот же Shell из двух argv; `stdin/stdout` через pipe → отказ **до** guard. Без живых ВМ и привилегий. CLI/adapter assertions не называть native verification.

```sh
# Из корня vmcrate; после U1-A, с уже подготовленным toolchain/cache.
cargo fmt --all -- --check
cargo clippy --all-targets --locked --offline -- -D warnings
cargo test --locked --offline --test project_observation_ux
env -u VMCRATE_E2E cargo test --locked --offline
cargo check --locked --offline --target x86_64-pc-windows-msvc --all-targets
```

## 6. Текст для ZCode UI/CLI

Этот текст передавать **после решения владельца начать реализацию**; документация сама не даёт разрешения менять код. Результат текущего задания — только новый companion и standalone test.

```text
Работай в /Users/zvladimir/Dev/Infra/bewray. Прочитай vmcrate/AGENTS.md,
vmcrate/docs/plan/bewray-unified-interfaces-implementation.md и
vmcrate/docs/plan/bewray-cli-tui-design.md. У ведущего возьми снимок занятого
checkout; не запускай Git, если AGENTS запрещает. Не затирай чужие правки.
Реализуй только U1-A: crate-private project read model и узкий адаптер
существующего status read path. Разрешены ровно:
vmcrate/src/application/mod.rs, vmcrate/src/application/project.rs,
vmcrate/src/lib.rs, vmcrate/src/commands/project/lifecycle.rs,
vmcrate/tests/project_observation_ux.rs. Не вставляй reducer U1-C сейчас.
Сохрани legacy JSON/exit и флаги. Unknown и Missing различай; не подставляй
ожидаемый attempt как наблюдённый, не превращай running в bound-ready.
Fake registry/clock/provider, без новых мутаций, guest/host доступов, запуска
ВМ, изменения зависимостей, vmicro, чужих файлов и публичного контракта.
Проверь штатный read-only entry и fmt/Clippy/targeted+offline workspace tests
без VMCRATE_E2E; cross-check отметь отдельно. Если seam требует изменение
вне списка, останови эту ветку, покажи точный блокер, продолжай независимые
тесты. Не commit/push; U1-B/U1-C не начинай. Доложи файлы, тесты и пробелы.
```
