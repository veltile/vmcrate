# Bewray: реализация функционального аналога Firecracker на трёх хостах

**План реализации Astra 6.3 Max, 15 декабря 2026.** Срез: локальные рабочие деревья `vmcrate cd833157` и `vmicro c7f8b582`, включая правки поверх HEAD. Предыдущий аудит: [vmicro-firecracker-parity.md](vmicro-firecracker-parity.md). Требования безопасности: [native-beta-security-test-plan.md](native-beta-security-test-plan.md). В этом задании меняется только этот документ. Все блоки кода ниже проектируемые, не внедрённые; первый Rust-блок самодостаточен, остальные явно помечены как интеграционные примеры.

## 1. Что именно строим

**Один продукт, три нативных исполнения:** единый CLI/TUI, проект и контракт жизненного цикла Bewray; гостевой Linux через VZ на macOS, upstream Firecracker/KVM на Linux и сначала Hyper-V на Windows. OpenVMM/WHP сравниваем на одном стенде только после рабочего Windows baseline. Один рецепт образа, разные артефакты по CPU/движку. Образ — код загрузки; диск — данные; память и устройства — состояние конкретного провайдера. Это три различных ресурса.

- **Первый профиль `linux-minimal`:** запуск Linux, гостевые команды и метрики, приватный диск, запрет сети/TTY/монтирования хоста по умолчанию, остановка и очистка только своих ресурсов. Обычный restart сохраняет диск и заново грузит ядро.
- **Функциональный паритет:** проверяем поведение операций, а не одинаковые гипервизор, производительность или внутренний формат.
- **Совместимость Firecracker API:** отдельный адаптер выбранной версии и поднабора для конкретного клиента; не часть первой поставки. На Linux уже используется upstream API как клиент, это не выдаёт Bewray совместимый сервер.
- **Не делаем в этом раунде:** свой VMM, перенос ring/virtio между ОС, Promise одинаковой производственной изоляции, снапшоты памяти между разными движками/архитектурами, Windows/macOS-гостей в micro-профиле, Compose как ядро, мультимашинный кластер хостов. Полноразмерные VM остаются в отдельном треке vmcrate. Три ОС здесь — три варианта **хоста**, не три гостевые ОС.

## 2. От чего отталкиваемся

| Участок | Есть в текущем дереве / проверялось | Чего пока не обещаем |
|---|---|---|
| Apple Silicon VZ | Прежний живой smoke: две временные Linux/arm64 VM, явный policy deny, exec с сохранением argv и кода, TUI/метрики, stop/flush, сохранение overlay при restart, destroy. `vmicro/crates/vmicro/src/main.rs:1466–1581`, `vmicro/helpers/vz-micro/Sources/VZMicro/main.swift:51–139`, `VZMicroKit/VMEngine.swift:17–54`. | Это не доказательство аварийного восстановления, current dirty bundle или Intel Mac. Нет memory snapshot, project transfer, interactive TTY, сетевого профиля. |
| Lifecycle/безопасность | Уже есть `RunProof`, `validate_run_proof`, `classify_lifecycle`, запись Rust stop receipt, allowlist purge, отдельные IDs, новые проверки сокета. Делегация теперь передаёт `attempt_id`, включая документированную совместимость по generation; в синтетических тестах пробуются категории proof. | Не заводить второй несовместимый reducer. Довести этот контракт до единственной точки принятия решения. `lifecycle.rs:373–385` всё ещё принимает `Starting + absent` как вариант Start; `observe_delegated_detail` допускает legacy без attempt; сверить чтение квитанции до/после cleanup в реальном Rust→Swift контракте. Не объявлять прошлый дефект делегации открытым: теперь нужен сквозной тест, а не повторная запись поля. |
| Guest protocol | `micro-rpc` и `vmagent` уже имеют negotiation, EXEC2, STATS, FLUSH_ROOT. `sec3_deadline_budget.rs`, `sec3_decode_properties.rs` и `project_features.rs` проверяют чистые кодеки, бюджет и capability bits. C `commands/remote.rs:140–218` уже сверяет host metadata владельца/attempt. | Обязательное новое покрытие: точная привязка у раннера в момент RPC, отсутствие downgrade у проекта, end-to-end через native bridge. Существующие property-тесты не дублировать. |
| Linux | Есть клиент Firecracker API, планы jailer и сеть через отдельный namespace; проверялись код/фикстуры. `vmicro/crates/vmicro/src/firecracker.rs:20–52,111–228,336–388`. | Живой KVM не доказан. Layout jail, guest-initiated vsock, токен процесса, workspace при повторном старте и проектный host gate надо состыковать. |
| Windows | Есть план Hyper-V Gen2 и мост, код host и гостя; старый cross-check был зелёным. `vmicro/crates/vmicro/src/hyperv.rs:56–101,149–179,184–297`. | Cross-check не boot. VMId, firmware, pipe, Linux hv_sock ABI, status и detached start не подтверждены. Windows и Linux не включать до live conformance. |
| Release | Уже есть pinned `workflow_dispatch` с двумя SHA, `--require-clean`, `--verify-only`, загрузка/повторная проверка комплекта. No-clobber writer и обязательная проверка helper в сборщике существуют. | Self-hosted live gate пока комментарий; не доказана работоспособность pinned pipeline из свежих чистых checkout. Проверить происхождение ядра и публикуемых байтов, разделить ad hoc entitlement от подписи издателя. |

Штатный путь сейчас: `bewray.yaml → vmcrate → vmicro spawn (JSON stdin) → движок → Linux → vmagent`. На Mac helper — долгоживущий процесс ВМ; он настраивает CPU/RAM, один block-диск, диагностику serial и vsock. Агент как PID 1 ставит минимальные /proc, /sys, /dev, обслуживает дочерние процессы. В проекте CLI не запускает SSH и не предполагает наличие `sh`. Гостевой RPC и управляющий API хоста не смешивать.

## 3. Границы модулей и единый контракт

| Владелец | Ответственность | Чего не делает |
|---|---|---|
| vmcrate: `project`, CLI/TUI, политика | Разрешённые операции, план, стабильная идентичность проекта/машины, лимиты проекта, агрегированное наблюдение | Не посылает сигналы, не трогает файлы диска напрямую, не открывает служебный socket движка |
| vmicro: `lifecycle`, `store`, `provider` | Локальные попытки, резерв, вид операции, disk/stop proof, временные ресурсы, platform adapter | Не принимает правила из гостя, не расширяет политику и не переиспользует слоты по одному имени |
| vmagent + micro-rpc | Версионный канал гостевых операций: exec, stats, flush, при разрешении файловые операции | Не управляет хостовой политикой, произвольными путями хоста, placement, сетью проекта |
| Нативный helper/движок | ВМ, журнал устройства, настоящий platform handle, транспорт | Не принимает решение, что отсутствие marker означает завершение |

**Идентичность:** `ProjectId` (стабильный scope), `MachineId` (идентификатор слота, имя отдельно), `MachineEpoch` (устойчивая привязка инкарнации слота, старое поле `generation`), `DiskId` (жизнь одного диска), `RunAttemptId` (одна попытка запуска), `OperationId` (одна идемпотентная мутация). В рабочей реализации генерировать непрозрачные ID системным CSPRNG, не из PID или времени. Сохранять legacy JSON aliases, но не заполнять недостающий proof догадкой. `ProviderHandle`: Linux VMM process identity, macOS helper process identity, Windows VM GUID от API + отдельная идентичность bridge. Не читать эти значения от гостя.

**Протокол хостового CLI:** не вводить daemon как предварительное условие. Сначала сделать `vmicro spawn/status/stop/purge` точной версионированной границей (структурированные ответы, stdout только данные, stderr диагностика). Затем при наличии потребителя добавить `vmicrod` на приватном Unix socket / Windows pipe над тем же доменом. Библиотека между репами не обязательна: один утверждённый набор JSON fixtures и совместимые парсеры в обеих репах. Не переписывать уже существующие `vmicro capabilities` и status v2 сразу: добавить `lifecycle_contract`, `provider_id` и проверяемые поля, а строгий проект включать только после договорённой проверки версии. Legacy используется только для диагностики/разрешённых старых операций; отсутствие поля не разрешает мутацию. Host, provider и agent сообщают раздельные capability sets; для действия нужен их пересекающийся подтверждённый набор, а не один флаг `running`.

## 4. W0-A: точный результат операции и безопасное восстановление

Сначала согласовать существующие типы `RunProof/ProofVerdict`, не плодить «новую архитектуру» параллельно старому коду. Схема фаз: `Empty → CreatingDisk → ReadyToBoot → Starting → Running → Stopping → Stopped → Deleting → Deleted`. Из каждой неоднозначной ветки возможен `NeedsReconciliation`, не переход в `Create`. `Resume` открывает только тот же диск, но создаёт **новый attempt**, когда подтверждён конец старого. `Paused` появляется позднее только для провайдеров с доказанной поддержкой.

| Операция | До эффекта | Что подтверждает успех | Что делает повтор |
|---|---|---|---|
| Create | Зарезервировать свободный слот, ID, образ и операцию; создать диск эксклюзивно | Провайдер подтвердил принадлежащий диску ID, VMId/процесс и гостевой handshake | Возобновить ту же подготовку или диагностировать неизвестное; не присваивать чужой слот |
| Resume | Проверить предыдущую попытку, неизменный `DiskId`, owner, digest и тип образа | Та же привязка диска + новый attempt + свежий handshake | Новую попытку не создавать без terminal proof старой; не форматировать существующее |
| Stop | Зафиксировать требование flush, привязку и operation; верифицировать процесс/VM до операции | Гость подтвердил flush, если требовался; провайдер подтвердил остановку именно этой попытки; квитанция устойчива | С квитанцией вернуть результат или завершить оставшийся marker. Без proof сохранить состояние и объяснить причину |
| Destroy | Явное подтверждение, pin точного плана, проверка диска/гостя/резерва и списка артефактов под общим provider lock | Запись удаления вне слота и подтверждённое отсутствие только принадлежащих ему артефактов | Дочищать только записанный список для прежнего слота; не удалять новые/unknown файлы |

Ниже **самодостаточный `rustc --test`**, чистая модель решения, не файловый код. `Attempt` содержит только проверенную привязку текущей записи, `Dead` означает наблюдение платформы, `Absent` — отсутствие **после** верификации реестра. Выполняющая сторона заново сверяет tuple под lock до любой мутации. Упрощённые `u64` в тестовом примере — фиктивные ID, не формат хранения.

<!-- standalone-rust lifecycle -->
```rust
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Attempt {
    owner: u64,
    machine_epoch: u64,
    disk_id: u64,
    attempt_id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Runtime {
    Absent,
    Live(Attempt),
    Dead(Attempt),
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Flush {
    Confirmed,
    Skipped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Receipt {
    binding: Attempt,
    provider_confirmed_stop: bool,
    flush: Flush,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StopAction {
    BeginFlush,
    RequestShutdown,
    FinishMarkerCleanup,
    AlreadyStopped,
    Refuse(&'static str),
}

fn plan_stop(
    expected: Attempt,
    runtime: Runtime,
    receipt: Option<Receipt>,
    flush_required: bool,
) -> StopAction {
    match runtime {
        Runtime::Unknown => return StopAction::Refuse("runtime_unknown"),
        Runtime::Live(binding) | Runtime::Dead(binding) if binding != expected => {
            return StopAction::Refuse("foreign_attempt");
        }
        _ => {}
    }
    let receipt = match receipt {
        Some(item) if item.binding == expected => {
            if !item.provider_confirmed_stop {
                return StopAction::Refuse("stop_not_confirmed");
            }
            if flush_required && item.flush != Flush::Confirmed {
                return StopAction::Refuse("flush_not_confirmed");
            }
            Some(item)
        }
        // Старый документ не даёт полномочий на текущую попытку.
        _ => None,
    };
    match (runtime, receipt) {
        (Runtime::Absent, Some(_)) => StopAction::AlreadyStopped,
        (Runtime::Dead(_), Some(_)) => StopAction::FinishMarkerCleanup,
        (Runtime::Live(_), Some(_)) => StopAction::Refuse("conflicting_observations"),
        (Runtime::Live(_), None) if flush_required => StopAction::BeginFlush,
        (Runtime::Live(_), None) => StopAction::RequestShutdown,
        _ => StopAction::Refuse("terminal_proof_missing"),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResumeBlock {
    DiskNotProven,
    PriorAttemptUnconfirmed,
    SameAttempt,
}

fn authorize_resume(
    previous: Attempt,
    requested_attempt_id: u64,
    observed_disk_id: Option<u64>,
    prior_runtime: Runtime,
    prior_receipt: Option<Receipt>,
    require_confirmed_flush: bool,
) -> Result<Attempt, ResumeBlock> {
    if observed_disk_id != Some(previous.disk_id) {
        return Err(ResumeBlock::DiskNotProven);
    }
    if requested_attempt_id == previous.attempt_id {
        return Err(ResumeBlock::SameAttempt);
    }
    if plan_stop(previous, prior_runtime, prior_receipt, require_confirmed_flush)
        != StopAction::AlreadyStopped
    {
        return Err(ResumeBlock::PriorAttemptUnconfirmed);
    }
    Ok(Attempt { attempt_id: requested_attempt_id, ..previous })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUN: Attempt =
        Attempt { owner: 1, machine_epoch: 4, disk_id: 9, attempt_id: 15 };
    const RECEIPT: Receipt = Receipt {
        binding: RUN,
        provider_confirmed_stop: true,
        flush: Flush::Confirmed,
    };

    #[test]
    fn completed_stop_can_resume_marker_cleanup_without_a_second_flush() {
        assert_eq!(
            plan_stop(RUN, Runtime::Dead(RUN), Some(RECEIPT), true),
            StopAction::FinishMarkerCleanup
        );
        assert_eq!(
            plan_stop(RUN, Runtime::Absent, Some(RECEIPT), true),
            StopAction::AlreadyStopped
        );
    }

    #[test]
    fn unknown_runtime_is_not_absence_even_with_a_receipt() {
        assert_eq!(
            plan_stop(RUN, Runtime::Unknown, Some(RECEIPT), false),
            StopAction::Refuse("runtime_unknown")
        );
    }

    #[test]
    fn stale_receipt_never_authorizes_resume_of_a_new_attempt() {
        let current = Attempt { attempt_id: 16, ..RUN };
        assert_eq!(
            authorize_resume(current, 17, Some(9), Runtime::Absent, Some(RECEIPT), true),
            Err(ResumeBlock::PriorAttemptUnconfirmed)
        );
    }

    #[test]
    fn skipped_flush_and_incompatible_disk_fail_closed() {
        let skipped = Receipt { flush: Flush::Skipped, ..RECEIPT };
        assert_eq!(
            plan_stop(RUN, Runtime::Absent, Some(skipped), true),
            StopAction::Refuse("flush_not_confirmed")
        );
        assert_eq!(
            authorize_resume(RUN, 16, Some(10), Runtime::Absent, Some(RECEIPT), true),
            Err(ResumeBlock::DiskNotProven)
        );
    }

    #[test]
    fn resume_changes_attempt_not_disk_and_requires_cleanup_to_finish() {
        assert_eq!(
            authorize_resume(RUN, 16, Some(9), Runtime::Dead(RUN), Some(RECEIPT), true),
            Err(ResumeBlock::PriorAttemptUnconfirmed)
        );
        assert_eq!(
            authorize_resume(RUN, 16, Some(9), Runtime::Absent, Some(RECEIPT), true),
            Ok(Attempt { attempt_id: 16, ..RUN })
        );
    }
}
```

**Интеграция записи:** резерв, marker и квитанции должны сверять один tuple, а защита резерва должна переживать удаление слота. Раннер хранит запись операции вне слота, durable после единичной атомарной замены с проверяемым revision; записи синхронизировать до возврата успешного ответа. На Unix проверять отдельно fsync файла и каталога на поддерживаемой FS; на Windows валидировать долговечность через платформенный адаптер и тест внезапного прекращения процесса в стенде. Не обещать доказанную power-loss durability только по rename. Не держать глобальный lock во время RPC/старта ядра: короткие блокировки охраняют журнал и смену владельца; сохранённая операция и её tuple не дают другому attempt начать мутацию между шагами.

**Один владелец финализации:** помощник вправе закрыть свои fd при выходе, но не стирает последнее доказательство. Если закрывает marker, он сначала сохраняет согласованное terminal event. Если сам не объясняет flush, оставляет marker/receipt для раннера. Квитанция включает schema, binding, stop reason, flush outcome, sequence; при остановке проекта старая квитанция не заменяется более слабой. Для чистых контролируемых запусков durable журнал позволяет переснять outcome после потери ответа. При частичном destroy сохранённый список артефактов или quarantined slot под тем же ID позволяет продолжить без циклической зависимости от удалённого `disk.json`; случайный оставшийся каталог не принимается за доказательство.

**Совместимость:** обычный повтор stop после подтверждённого табличного результата пропускает уже завершённую машину и продолжает остальные. Старую запись без attempt читать как `legacy_unverified`, не перепривязывать и не удалять автоматически. План миграции: только после положительной сверки owner/provider, аварийное обслуживание отдельно. Сигнал/гипервизорная команда, выдача exec, получение метрик, destructive cleanup используют один строгий bound-контракт. Наблюдение и проектные мутации протоколируют разные факты: `Unavailable` — не `Absent`, `Alive` — не `GuestReady`.

## 5. W0-B: видимость запуска, гостевые операции, CLI и TUI

**Первый результат для оператора:** `status` ясно отвечает «движок стартовал, ядро видно, но агент не отвечает», а не «ВМ запущена» по одному PID. Сохранять события: `admitted → image_verified → disk_attached → provider_started → boot_observed → agent_negotiated → ready`; опциональный `boot_observed` возникает из подтверждённого события консоли/провайдера, не выводится из `provider_started`. При неуспехе сохранить `last_successful_stage`, `error_code`, `retryable` и короткую безопасную подсказку; ошибки хоста, несовместимости и политического запрета видны отдельно.

- `vmcrate project plan --json`: чистое чтение, проверяет манифест, capabilities, pinned inputs и все VM **до** преднамеренной мутации. Возвращает проект, машинный ID, действие, blockers и fingerprint; план не авторизация. Apply заново сверяет этот план под защитой scope. Backend error не поглощать в «пустой список».
- `project status --json`: версия, lifecycle phase, provider state, agent readiness, age, last stage, отсутствие/наличие образа и отдельный признак `binding_verified`. Сохранить текущие колонки/коды; новый JSON выдавать явно или аддитивно. `info` показывает предпочтения, `doctor` в режиме read-only проверяет зависимости, не устанавливает и не стартует их.
- `project logs <machine>`: разделить provider log, boot log и agent log. Сохранять ограниченный хвост; не печатать секреты, управляющие символы или stdout гостевой команды в чужой поток. Raw stdout/stderr у явного CLI exec сохраняется, TUI и диагностический журнал безопасно отображают текст.
- `project stats <machine> --json`: `guest` и `host` отдельными объектами; поля `sampled_at` / `age_ms`; `Unsupported`, `Unreachable`, `Stale`, `NotReady` нельзя заменить на 0. Гость даёт ticks, RAM, uptime; host provider отдельно даёт RSS/workset, host CPU, disk footprint и счётчики, если доказано. I/O/pressure/processes — позже. ТUI обновляет список фоновым ограниченным пулом, рисует только последний принятый sample, отменяет ожидание для сменившейся попытки; quit не ждёт сеть или ВМ. Лог окружения не монтируется в гостя.

Интеграционный Rust-блок для `vmcrate/src/metrics.rs` и view model в `src/commands/project/lifecycle.rs`. Расчёт на двух пробах, без ложного пика после restart:

```rust
#[derive(Clone, Copy)]
struct CpuCounterSample {
    attempt: u128,
    captured_monotonic_ms: u64,
    total_ticks: u64,
    busy_ticks: u64,
}

#[derive(Debug, Eq, PartialEq)]
enum CpuRate {
    PercentTenths(u16),
    Unknown,
    Stale,
}

fn guest_cpu_percent(
    before: CpuCounterSample,
    after: CpuCounterSample,
    now_monotonic_ms: u64,
    max_age_ms: u64,
) -> CpuRate {
    let Some(age) = now_monotonic_ms.checked_sub(after.captured_monotonic_ms) else {
        return CpuRate::Unknown;
    };
    if age > max_age_ms { return CpuRate::Stale; }
    if before.attempt != after.attempt
        || before.captured_monotonic_ms >= after.captured_monotonic_ms
    {
        return CpuRate::Unknown;
    }
    let Some(total_delta) = after.total_ticks.checked_sub(before.total_ticks) else {
        return CpuRate::Unknown;
    };
    let Some(busy_delta) = after.busy_ticks.checked_sub(before.busy_ticks) else {
        return CpuRate::Unknown;
    };
    if total_delta == 0 || busy_delta > total_delta {
        return CpuRate::Unknown;
    }
    let tenths = 1000 * u128::from(busy_delta) / u128::from(total_delta);
    CpuRate::PercentTenths(tenths as u16)
}
```

**Гостевой канал.** Использовать нынешний `GuestReadiness::from_negotiation`, не создавать второй codec. Для проекта требуются v2 и подтверждённый flush; EXEC2 обязателен, когда разрешён exec. Привязку проверить до dial и перед первым stateful RPC. В `remote::exec_project_named` передаём owner/attempt раннеру; проверка `instance.conf` в C остаётся дополнительной, но не заменяет сверку с настоящим runtime record. Одни монотонные часы на stdin → наблюдение → negotiation → request/response; ограничить длину frame и общий объём, не отправлять второй exec при неопределённом исходе первого. Обратная совместимость v1 допустима только явно для standalone. Снижение разрешения в манифесте должно запретить новый exec сразу, повышение — только после apply; политика не передаёт секреты в argv/guest env. `cancel`: позже выдавать отдельный host-issued operation ID, привязанный к attempt; не принимать числовой ID процесса гостя за ID полномочия.

Интеграционный Rust-блок: централизованная проверка того, что `observed` действительно даёт право на действие. Это форма целевого домена, парсер старого wire JSON переиспользует `AgentCapabilities`.

```rust
#[derive(Clone, Copy)]
struct NegotiatedAgent {
    protocol: u16,
    can_flush: bool,
    can_exec2: bool,
    can_stats: bool,
}
#[derive(Clone, Copy)]
enum GuestOperation { Ready, Exec, Stats }
#[derive(Debug, Eq, PartialEq)]
enum GuestPermission { Allowed, UnverifiedAttempt, Unsupported, PolicyDenied }

fn admit_guest_operation(
    current_attempt: u128,
    observed_attempt: Option<u128>,
    agent: NegotiatedAgent,
    operation: GuestOperation,
    exec_allowed: bool,
) -> GuestPermission {
    if observed_attempt != Some(current_attempt) {
        return GuestPermission::UnverifiedAttempt;
    }
    if matches!(operation, GuestOperation::Exec) && !exec_allowed {
        return GuestPermission::PolicyDenied;
    }
    if agent.protocol < 2 || !agent.can_flush {
        return GuestPermission::Unsupported;
    }
    match operation {
        GuestOperation::Exec if !agent.can_exec2 => GuestPermission::Unsupported,
        GuestOperation::Stats if !agent.can_stats => GuestPermission::Unsupported,
        GuestOperation::Ready if exec_allowed && !agent.can_exec2 => {
            GuestPermission::Unsupported
        }
        _ => GuestPermission::Allowed,
    }
}
```

**Swift seam.** Не переносить проектную политику в Swift. Вынести диагностику из `VMEngine.boot` и VZ callback в типизированные события с ограниченным объёмом, owner/attempt и временем, но не маркировать provider event как гостевую готовность. Вызов lifecycle helper не меняет количество виртуальных устройств. Пример ниже не обращается к выдуманному SDK; событие Ready добавляет runner после RPC, не VZ callback.

```swift
// Интеграционный пример для VZMicroKit; событие передаётся в приватный log sink.
enum BootObservation: String, Encodable {
    case configurationValidated
    case providerStarted
    case socketBridgeArmed
}

struct BootEvent: Encodable {
    let attemptID: String
    let observation: BootObservation
    let monotonicNanos: UInt64
}

func recordBootObservation(
    _ observation: BootObservation,
    attemptID: String,
    sink: (Data) throws -> Void
) throws {
    let event = BootEvent(
        attemptID: attemptID,
        observation: observation,
        monotonicNanos: DispatchTime.now().uptimeNanoseconds
    )
    try sink(JSONEncoder().encode(event))
}
```

## 6. W1: Linux — upstream Firecracker/KVM как эталон

Выбрать закреплённую пару Firecracker и jailer **одной версии** по upstream release + проверенные SHA/происхождение для архитектуры. На момент сверки официальный `releases/latest` указал [v1.18.0](https://github.com/firecracker-microvm/firecracker/releases/tag/v1.18.0): это кандидат для сверки, не утверждённый пин продукта. Не скачивать latest в production. Сопоставить [jailer](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md), [vsock](https://github.com/firecracker-microvm/firecracker/blob/main/docs/vsock.md) и [OpenAPI](https://github.com/firecracker-microvm/firecracker/blob/main/src/firecracker/swagger/firecracker.yaml) именно с выбранным тегом.

1. **Read-only preflight Linux/x86-64:** KVM доступен процессу, версия VMM и jailer совместимы, возможности cgroup и fs соответствуют выбранному профилю, format/arch/digest образа совпадают. Простой факт наличия `VMICRO_FC_BIN` не является готовностью. Опубликованный host doctor ничего не включает сам.
2. **Запуск:** изолировать один jail и журнал на attempt; использовать upstream `--chroot-base-dir` и layout `<base>/<exec>/<id>/root`; разместить kernel/rootfs/workspace внутри jail и передавать адреса в его пространстве имён. Не выводить process identity из PID вызывающего `vmicro`. Supervisor фиксирует handle действительно запущенного VMM и источник наблюдения. Не менять jailer/UID/seccomp по эвристике при отказе.
3. **Transport:** сохранить guest-initiated `vmagent --vsock`. Для каждого attempt локальный listener принимает пересылаемое Firecracker guest→host соединение на документированном `uds_path_<port>`. Сверху тот же framed RPC. Текущий двоичный `VsockDialer` не подключать к публичному UDS upstream Firecracker; не смешивать это с альтернативным host-initiated текстовым рукопожатием. Готовность объявляет согласованный RPC с текущей попыткой. Управляющий HTTP API VMM остаётся отдельным приватным socket, никогда не выдаётся гостю и не слушает TCP.
4. **Диск:** base read-only и единый per-machine workspace, который форматируют только в Create. Resume удостоверяет диск и открывает тот же файл; изучить/оговорить, переживает ли restart только `/workspace` или весь root. Не называть profiles одинаковыми, пока это расходится с VZ. Сформулировать общий persistence contract `workspace`, а writable-root VZ объявлять дополнительной возможностью; не переносить гостевые данные между ними автоматически.
5. **Lifecycle:** VMM status, readiness, graceful stop, bound cleanup и освобождение quota. Если stop/purge не подтверждены, сохранить запись и не переиспользовать имя. Не очищать произвольную сеть/каталоги по совпадению имени. Для первой проверенной версии профиль без NIC и port forwards. Прямого production Linux admission нет, пока не пройдена общая матрица и host/guest ownership.
6. **Live gate:** x86-64 на выделенном KVM-хосте; только после него отдельная проверка aarch64 с собственным образом. Две временные VM, argv/code, stats, deny, stop/тот же workspace/restart, уборка всех связанных ресурсов с сохранением base. Судить по наблюдённым результатам, не по созданию PID или JSON регистрации.

Интеграционный Rust-блок для `vmicro/src/firecracker.rs`: проверяемое отображение зарегистрированного attempt в известные пути. Он ничего не создаёт, не запускает jailer и не принимает произвольные имена из манифеста.

```rust
use std::path::{Path, PathBuf};

#[derive(Debug, Eq, PartialEq)]
struct FirecrackerLayout {
    jail_root: PathBuf,
    api_socket: PathBuf,
    guest_channel_base: PathBuf,
    guest_control_listener: PathBuf,
}

fn firecracker_layout(
    verified_base: &Path,
    pinned_executable_name: &str,
    attempt: &str,
    port: u16,
) -> Result<FirecrackerLayout, &'static str> {
    if !verified_base.is_absolute()
        || pinned_executable_name != "firecracker"
        || attempt.len() != 32
        || !attempt.bytes().all(|c| c.is_ascii_hexdigit())
        || port == 0
    {
        return Err("invalid_firecracker_layout");
    }
    let jail_root = verified_base.join(pinned_executable_name).join(attempt).join("root");
    let api_socket = jail_root.join("run").join("firecracker.socket");
    let guest_channel_base = jail_root.join("run").join("bewray-vsock");
    let guest_control_listener = jail_root.join("run").join(format!("bewray-vsock_{port}"));
    Ok(FirecrackerLayout { jail_root, api_socket, guest_channel_base, guest_control_listener })
}
```

Проверка syntactic layout не заменяет проверку владельца реального каталога, размера AF_UNIX пути и фактического API socket у закреплённого тега. Интеграция: функция строит план, scoped storage открывает его под проверенным корнем, supervisor подтверждает published handle. Контракт network = deny достигается отсутствием устройства NIC, а не просто отсутствием гостевой IP-конфигурации. Не обещать equivalence с VZ или Windows на основе названий функций.

## 7. W2: Windows — доказанный Hyper-V baseline, затем выбор OpenVMM

Начать с Windows x86-64 на выделенном локальном Hyper-V хосте. На первом этапе образ содержит bootable Gen2 Linux VHDX с явно собранным EFI boot path; если нужна отдельная ESP, проектируем и проверяем фактическое подключение и порядок boot. Текущий код лишь проверяет отдельный ESP. Разделить New-VM, Set-VMProcessor и другие операции согласно [New-VM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/new-vm) и [Set-VMProcessor](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmprocessor); не отправлять сырые командные строки манифеста в PowerShell. Использовать фиксированный локальный адаптер с типизированными параметрами или документированный provider API. Считать доступность прав и гипервизора, не менять политику хоста автоматически.

**Протокол:** Hyper-V Gen2 VM GUID получаем от провайдера и сохраняем как primary handle. На Windows bridge — `AF_HYPERV`, Linux-гость использует `AF_VSOCK/sockaddr_vm` с поддержанным драйвером `hv_sock` и согласованным service/port mapping ([Microsoft Hyper-V sockets](https://learn.microsoft.com/windows-server/virtualization/hyper-v/make-integration-service)). Windows pipe должен иметь ровно одного server owner, ACL оператора/сервиса и ограниченные операции ввода-вывода. Process handle моста отдельно: PID CLI не доказывает ни состояние ВМ, ни наличие peer. Макеты PowerShell argv проверяют форму, не загрузку Linux. Текущий non-Unix detached stub включать только после своей платформенной реализации и привязки к живому engine.

Интеграционный PowerShell-пример **только чтение**, вызывается supervisor после проверки известного GUID. Код иллюстрирует typed observation, а не запуск Windows VM; коды ошибок маппятся на `Unknown`, если провайдер недоступен.

```powershell
param([Parameter(Mandatory)][Guid]$MachineId)

$ErrorActionPreference = 'Stop'
$machine = Get-VM -Id $MachineId -ErrorAction Stop
if ($machine.Id -ne $MachineId) {
    throw 'observed_provider_id_mismatch'
}
[pscustomobject]@{
    schema_version = 1
    provider = 'hyperv'
    vm_id = $machine.Id.ToString('D')
    state = $machine.State.ToString()
} | ConvertTo-Json -Compress
```

**Контракт Windows parity:** проверить права, создать слой, загрузить известный гость, подтвердить настоящий agent handshake, exec/stats, stop, повторный boot с тем же disk ID, purge только подтверждённого GUID и bridge. Не считать `TurnOff` нормальным «сохранением приложения». Для forced semantics отдельный флаг и честные данные о flush. План: cross-check → fake cmdlet/device tests → нативный Windows test без гостя → живой нативный happy path. ARM64 не выводить из x64.

**OpenVMM — измеряемый spike**, не второй production backend параллельно. [Официальный OpenVMM guide](https://openvmm.dev/guide/user_guide/openvmm.html) описывает несколько системных гипервизоров, включая WHP в Windows. Выбрать закреплённый commit/сборку, зафиксировать фактически поддержанные management interface, boot format, transport и ограничения профиля; не проектировать свой код на предположительном SDK. Те же тестовые гостевой payload и измерения, что Hyper-V baseline; сравнить p50/p95 cold/warm ready, рабочий набор и idle CPU, объём привилегий, сложность поставки, crash cleanup, поддержку дисков/снимков, устойчивость интерфейса. Решение принимать после конформанса и измерений. Если равенство поведения не достигнуто или стабильный API отсутствует, Hyper-V остаётся поддерживаемым путём, OpenVMM — experimental.

## 8. W3: данные, образы, правила, сеть и snapshots

### 8.1 Образы и сохранность данных

Добавить к существующему `vmicro image add|resolve` версию `ImageManifest` и явный `BootArtifactKind`. Хешировать и проверять **байты исполнения**, не вывод команды или исходный путь. Метаданные: `publisher/key_id` (если есть проверенная подпись), `image_digest`, `kernel_digest`, `disk_digest`, `agent_digest`, `guest_os=linux`, `arch`, `boot_kind=disk_uefi|linux_direct`, `compatible_providers`, проверенный `agent_proto_min/max`. Content-addressed staging не меняет доверенный опубликованный объект при повторе. Хранить trust/pins отдельно от bundle. Локальный image с правильным ожидаемым SHA равен пину оператора, но не равен подписи издателя; произвольный guest ACK не доказывает честность произвольного гостя.

Данные машины принадлежат `DiskId`, а не каталогу по имени. Один stable workspace contract `/workspace`, provider-specific writable-root capability отдельно. Для live snapshot гостевое приложение должно уметь остановить записи; FLUSH_ROOT подтверждает sync корневой ФС, **не** обещает сохранение RAM, всех отдельных томов или открытых сетевых соединений. Ввести отдельно:

1. `export workspace`: файловый переносимый артефакт с проверенным manifest, не снапшот ВМ.
2. `disk checkpoint`: согласованный диск при остановленной машине или доказанной provider snapshot policy. Он переносим не автоматически: format, boot arch и преобразование образа проверяются; не переиспользовать одно хранилище разными провайдерами без согласия.
3. `machine snapshot`: RAM + vCPU + состояние устройств + диск/связь с exact disk snapshot. Рестарт через `resume_existing_disk` и восстановление `restore_machine_snapshot` имеют разные команды и ID. Снимок хранится приватно, как потенциальный секрет. Никогда не восстанавливать чужой или неподписанный/непроверенный снимок из недоверенного импорта.

Порядок: **Firecracker first** по [официальному snapshot support](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md) с тестом pause/create/load, CPU/compatibility и повторным подключением агента. Для Apple API [saveMachineStateTo](https://developer.apple.com/documentation/virtualization/vzvirtualmachine/savemachinestateto%28url%3Acompletionhandler%3A%29) подтверждает наличие SDK API, но не поддержку конкретного гостя или VZ-конфигурации; проверять validation на минимальной целевой OS/SDK отдельно. Для Windows использовать только нативный checkpoint/сохранение после доказанной семантики, не обещать идентичность Firecracker. Для каждого backend сквозной manifest и hash, fixture без ценных данных, сравнение before/after и отрицательный тест несовместимой цели.

Интеграционный Rust-пример: первое правило для snapshot v1 намеренно строже, чем потенциальные будущие исключения отдельных провайдеров.

```rust
#[derive(PartialEq, Eq)]
struct SnapshotCompatibility<'a> {
    provider: &'a str,
    provider_version: &'a str,
    architecture: &'a str,
    cpu_profile: &'a str,
    device_layout_digest: &'a str,
    image_digest: &'a str,
    disk_checkpoint_digest: &'a str,
}

fn validate_memory_restore(
    captured: &SnapshotCompatibility<'_>,
    actual: &SnapshotCompatibility<'_>,
) -> Result<(), &'static str> {
    if captured.provider != actual.provider
        || captured.provider_version != actual.provider_version
        || captured.architecture != actual.architecture
    {
        return Err("snapshot_engine_incompatible");
    }
    if captured.cpu_profile != actual.cpu_profile
        || captured.device_layout_digest != actual.device_layout_digest
    {
        return Err("snapshot_machine_incompatible");
    }
    if captured.image_digest != actual.image_digest
        || captured.disk_checkpoint_digest != actual.disk_checkpoint_digest
    {
        return Err("snapshot_artifacts_mismatch");
    }
    Ok(())
}
```

### 8.2 Манифест и правила

Первая поставка сохраняет существующий `bewray.dev/v1alpha1`. Параметры именовать говорящими доменными словами (`memory_mib`, `disk_limit_bytes`, `guest_ready_timeout_ms`), JSON единицы и обратную совместимость не менять молча. Пример формы, **imageDigest заменить реальным значением**:

```yaml
apiVersion: bewray.dev/v1alpha1
kind: Project
machines:
  - name: worker
    mode: micro
    driver: micro
    image: ./image
    imageDigest: "sha256:<64-hex>"
    resources: {cpu: 2, memory_mib: 512}
    readiness: agent
    policy:
      exec: {mode: allow}
      transfer: {mode: deny}
      tty: {mode: deny}
      network: {mode: deny}
```

Не перехватывать смысл уже существующих `ttl`, `profile` и `disk_gb`, которые строгий проект может не поддерживать. Следующая версия отдельно добавляет `diskLimitBytes` / `limits` / `networkProfile`, с миграцией и `validate --json`. Operator policy ограничивает проектный spec, а не расширяется им; manifest сообщает желаемое, effective rule является пересечением локального решения и доказанной возможности. Пропущенный/непонятный grant, скрытый host mount, интерактивный TTY и network fallback — отказ. Квоты берутся до старта всех машин данного plan, освобождаются только после доказанной остановки. Учесть disk sparse allocation и actual bytes used отдельно; guest cgroup `pids.max` — дополнительный лимит, не host guarantee.

### 8.3 Сеть и лимиты

**MVP strict:** нет Ethernet/NIC, общий host fs не подключается, нет прямого host socket forward. Vsock — узкий управляющий канал, не сеть общего назначения. После приёмки опциональный `managed-egress`: явно включённое устройство с проверенным изолированным gateway, default-deny destination policy, bounded DNS, quotas/модель отзыва, без скрытого перехода на NAT/bridge при отказе. У VZ отдельная поддержка ограничений не выводится из наличия SDK network device. У Firecracker rate limiter устройства не заменяет сетевую политику; документировать реальные enforcement points. У Windows не считать `Disconnect-VMNetworkAdapter` единственной доказательной проверкой типового профиля. Не открывать API сокеты провайдера наружу.

Интеграционный Rust-пример: провайдер выдаёт только те флаги, которые измерены, а профиль, который не удалось обеспечить, отклоняется **до** mutating plan. Изолированные тесты работают с фейком плана, не атакуют живые сети.

```rust
enum RequestedNetwork { Deny, ManagedEgress }
enum NetworkPlan { NoDevice, IsolatedGateway }
struct NetworkCapabilities {
    absent_device_verified: bool,
    isolated_gateway_verified: bool,
    destination_rules_verified: bool,
}

fn plan_network(
    requested: RequestedNetwork,
    caps: NetworkCapabilities,
    operator_allows_egress: bool,
) -> Result<NetworkPlan, &'static str> {
    match requested {
        RequestedNetwork::Deny if caps.absent_device_verified => Ok(NetworkPlan::NoDevice),
        RequestedNetwork::Deny => Err("network_deny_not_enforceable"),
        RequestedNetwork::ManagedEgress if !operator_allows_egress => {
            Err("network_policy_denied")
        }
        RequestedNetwork::ManagedEgress
            if caps.isolated_gateway_verified && caps.destination_rules_verified =>
        {
            Ok(NetworkPlan::IsolatedGateway)
        }
        RequestedNetwork::ManagedEgress => Err("managed_egress_unavailable"),
    }
}
```

## 9. W4: измерения, CI, доставка и совместимость

**Проверять одинаковую функциональность на каждом заявленном хосте.** Контрактный тест на fake доказывает состояние и эффекты; host probe доказывает наличие платформы; native live доказывает поведение именно указанного артефакта. Нет статуса «работает на Linux» на основании Mac или Windows-кроссчека. CI live — только отдельные доверенные стенды с KVM/Hyper-V/VZ, короткоживущие каталоги и гостевые фикстуры, без пользовательских ВМ и production credentials. Обычные PR запускают ограниченные tests/fake и compile matrix, не исполняют недоверенный PR-код на privileged runner. Ниже команды для **будущего** исполнения ответственным, в этом ревью их не запускаем.

```sh
# Из корня каждой Rust-репы, зависимости предварительно подготовлены.
cargo fmt --all -- --check
cargo clippy --offline --locked --workspace --all-targets -- -D warnings
cargo test --offline --locked --workspace

# vmicro: только проверка компиляции целевых платформ, не live.
cargo check --offline --locked --target x86_64-pc-windows-msvc -p vmicro --bin vmicro
cargo check --offline --locked --target aarch64-unknown-linux-musl --tests
cargo check --offline --locked --target x86_64-unknown-linux-gnu --tests

# Swift на macOS: scratch принадлежит job, не рабочему дереву.
swift test --package-path helpers/vz-micro --scratch-path "$SWIFT_SCRATCH"
```

**Live artifact gate:** зафиксированный source tuple + kernel/agent + helper release signature/entitlement + SHA фактического комплекта. Убедиться, что release workflow использует реально доступный pinned kernel из источника с provenance, а не локальный артефакт из ignored state. Проверить SHA на staged output и после скачивания. Не подменять unattended signed publisher identity локальной ad hoc подписью. Развёртывать с `experimental` capability по backend/profile, не автоматически переносить состояние старых проектов. Новая версия пути сохраняет старый код/артефакт и приватную резервную копию метаданных. Downgrade не применяем к изменённому несовместимому state; выпускаем tool диагностики и явно описываем, когда требуется ручное согласование. Restart только по запросу оператора или при явно согласованной политике проекта с верхней границей, не автоматический rebuild диска.

Рекомендуемая обязательная приёмка: из точного артефакта 2 VM с одним pinned образом, разными attempt и отдельными overlay. Сохранить результаты read-only plan, boot stages, explicit deny, разрешённый argv и код выхода, данные после штатного restart, guest stats, preview и destroy. Закрыть доказательство no residual VM/bridge/overlay и base bytes unchanged. Аварийные ветки проверяются детерминированными фейками; любые отдельные живые испытания согласовывать и изолировать от существующих VM.

**Benchmark:** публиковать отдельно время provision, provider start, guest handshake, exec RTT, clean stop и disk restore. Свежий процесс без прогретого образа отдельно от reuse storage; одинаковый workload, CPU/mem и режим сети. Обязательные измерители: p50/p95 с числом попыток и ошибками, host memory рабочего набора относительно baseline, объем написанных байтов, idle CPU; не смешивать host process RSS с Linux guest RAM. Для начального baseline не менее 30 cold и 50 warm запусков на каждом стенде, с фиксированным режимом. Поздние цели порогов определить по разбросу на фактическом железе; общий release gate «нет неизвестных фаз и неубранных ресурсов» важнее маркетингового `boot < 125 ms`. Предыдущий одиночный замер из `guest/micro/README.md:49–54` не годится как сравнение с Firecracker.

Интеграционный Rust-пример для утилиты агрегации. Таймауты считаются отдельно как неуспехи; отчёт не маскирует их «быстрыми успешными p95».

```rust
#[derive(Debug, Eq, PartialEq)]
struct ReadinessReport {
    count: usize,
    failures: usize,
    p50_ms: Option<u64>,
    p95_ms: Option<u64>,
}

fn readiness_report(attempts: &[Option<u64>]) -> ReadinessReport {
    let mut ok: Vec<_> = attempts.iter().filter_map(|value| *value).collect();
    ok.sort_unstable();
    fn percentile(sorted: &[u64], pct: u8) -> Option<u64> {
        if sorted.is_empty() || !(1..=100).contains(&pct) {
            return None;
        }
        let rank = ((sorted.len() as u128) * u128::from(pct)).div_ceil(100);
        sorted.get((rank - 1) as usize).copied()
    }
    ReadinessReport {
        count: attempts.len(),
        failures: attempts.len() - ok.len(),
        p50_ms: percentile(&ok, 50),
        p95_ms: percentile(&ok, 95),
    }
}
```

### Совместимость для реального потребителя

Если нужен Firecracker-клиент, начать с адаптера в **отдельном слое**, не заменять lifecycle. Выбрать тег OpenAPI и контрактные сценарии пользователя. Кандидаты: базовый `boot-source`, машина, диск, vsock, `InstanceStart` и status. Одни и те же операции ошибаются на несовместимом провайдере честным `Unsupported`, не меняют сетевую политику и не включают лишние устройства. Обратные ответы прежнего CLI и пользовательские JSON golden fixtures сохраняются. Совместимость snapshots, API MMDS, balloon, rate limits и версия устройства заявляются только после индивидуальной проверки; native control не получает доступный извне TCP endpoint. Хостовая оркестрация позднее может добавить локальный supervisor и journal service, но не нужна для W0/W1.

## 10. Пакеты исполнителей и порядок мержа

Обозначения: C = `vmcrate`, M = `vmicro`. Каждый исполнитель получает список путей и одну проверяемую цель. Файлы пересекаются **только** у последовательно выполняемых пакетов; итоговые линии сверять с текущей веткой перед началом. В первую волну не редактировать/не сносить чужие рабочие изменения. Никаких коммитов/публикаций от имени исполнителя без отдельного решения ведущего.

| Пакет | Scope и реальные точки вызова | Зависимости | Done и стоп-условие |
|---|---|---|---|
| **W0-A1 (первый, Luna): модель + fake recovery** | M `crates/vmicro/src/main.rs`, предлагаемая вырезка `lifecycle.rs`, `tests/instance_cli.rs`; C пока не менять. Прикрепить чистый reducer к существующим `validate_run_proof / classify_lifecycle`, закрепить fixture CLI v2/contract metadata. | Нет. | Тесты identity/receipt/partial purge работают на фейках. Для unknown, stale attempt, несогласованной записи — 0 сигналов, dial, unlink и освобождений текущего резерва. Никакого поведения нового хоста. Если форматы расходятся — сначала совместимый fixture, не два протокола. |
| **W0-A2 (Luna): VZ durability** | M `helpers/vz-micro/Sources/VZMicro/main.swift`, `VZMicroKit/{StateStore,VMEngine}.swift`, `HelperTests.swift`, Rust stop glue в `main.rs` после A1. Один durable terminal proof, exact attempt на очистке, безопасный маркер удаления вне слота. | A1. | Повтор с квитанцией при оставшемся marker и после его снятия; если proof не записан, marker/доказательства сохраняются. Unit/fake checkpoints; штатный VZ smoke запускает только ведущий на стенде. |
| **W0-B (Luna): project binding и наблюдаемость** | C `src/{api,metrics}.rs`, `src/backends/micro.rs`, `src/commands/project/lifecycle.rs`, `src/commands/remote.rs`, `tests/{project_beta,project_recovery,tui_background}.rs`. Стык: `observe_project_run_detail` и `remote::exec_project_named`. | Schema fixture A1; мутации принимаем после A2. | Read-only plan/status не пишут в state. TUI/JSON различают этапы и stale metrics, policy deny даёт 0 операций, `exec` использует тот же exact attempt. Legacy-совместимость делегации не переводить в strict проект без отдельного теста настоящего CLI и fake helper. |
| **W0-C (Luna): выпуск и conformance fixtures** | C `scripts/{build-native-beta,check-project-vz}.sh`, CI обеих реп и docs/support-matrix; не трогать domain code. | Можно параллельно W0, живое подтверждение после W0-A2/B. | Чистая закреплённая пара, provenance ядра, staged SHA, проверка подписи, проверяемый macOS smoke. Если pinned artifact не доступен на чистом runner, job красный; не fallback на latest/dirty. |
| **W1 (Luna + владелец KVM): Linux provider** | M `crates/vmicro/src/firecracker.rs`, новый supervisor/bridge по согласованному seam, `main.rs` dispatch, tests; C Linux host gate только после conformance. | A1, предпочесть после W0-A2. | Официальный jailer-layout/transport, подтверждённый VM handle, неизменный workspace, native KVM x86-64 happy path с двумя VM. Без KVM результат остаётся experimental, не объявлять Live. |
| **W2 (Luna + владелец Hyper-V): Windows provider** | M `crates/vmicro/src/hyperv.rs`, `crates/guest-agent/src/hypervsock.rs`, `micro-rpc/src/named_pipe.rs`, `main.rs` и фикстуры. C non-Unix detached path отдельным изменением. OpenVMM spike ведёт другой исполнитель с отдельным каталогом. | Contract A1 и промежуточный опыт W1; Windows fixture-spike возможен параллельно, не менять общий dispatch одновременно. | Настоящая Gen2 EFI Linux boot, VMId, рабочий bridge, stop/restart/destroy, x86-64 conformance. Нет живого стенда — блокер, не ставить галочку по cross-check. |
| **W3/W4 (после трёх базовых путей): расширения** | Images/checkpoints/metrics/network типы и provider capabilities, одна способность на PR, отдельный адаптер Firecracker API по запросу. | W0, W1, W2 или явная маркировка single-backend. | Portable workspace, не portable RAM; withheld capability если нет доказуемого enforcement. У каждой функции конкретный тест и наблюдаемое обещание. |

**Первая исполнимая волна:** W0-A1 + независимый W0-C. W0-A1 — один проверяемый патч: 1) извлечь существующее решение proof, 2) заменить bool/Option неоднозначности на явные состояния только вокруг bound stop, 3) пропустить тот же тип в fake storage/CLI, 4) закрыть тесты повторов с одинаковым и чужим attempt, 5) передать совместимый JSON fixture W0-B. Не переписывать provider paths, не включать новые хосты и не обещать полной безопасности. Следом W0-A2 и W0-B, затем Release conformance на точном артефакте. Только после этого старт W1 как первый новый хост.

### Выходной чек-лист исполнителя

- Короткий diff поведения: что было, что стало, где улучшен инвариант, какие поля API затронуты.
- Матрица доказательств: фаза и backend, тип проверки, точный артефакт/версия/архитектура, команда, сколько тестов, пропуски, блокеры.
- Что не тестировалось живьём: пометить явно. Ссылки на структурированные issue/тесты вместо скриншотов без проверки. Никаких запускаемых PoC, непроверенных SDK, секретов, разрушительных тестов на пользовательском state. В сценариях тестовых отказов проверять сохранность и отсутствие эффекта через фейки.
- Для reviewers: открыть список файлов, fixture schema и повторить user entry point. Публиковать только после независимой приёмки той же сборки.

**Основные источники:** [официальная архитектура Firecracker](https://firecracker-microvm.github.io/), [Jailer](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md), [Virtio-vsock](https://github.com/firecracker-microvm/firecracker/blob/main/docs/vsock.md), [Firecracker OpenAPI](https://github.com/firecracker-microvm/firecracker/blob/main/src/firecracker/swagger/firecracker.yaml), [Firecracker Snapshotting](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md), [Apple Virtualization](https://developer.apple.com/documentation/virtualization), [Microsoft Hyper-V Cmdlets](https://learn.microsoft.com/en-us/powershell/module/hyper-v/), [Microsoft Hyper-V Sockets](https://learn.microsoft.com/windows-server/virtualization/hyper-v/make-integration-service), [OpenVMM Guide](https://openvmm.dev/guide/user_guide/openvmm.html). Их текущее содержание подтверждает перечисленные интерфейсы, не подтверждает работоспособность незапущенного provider Bewray.
