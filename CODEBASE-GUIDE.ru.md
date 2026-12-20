# Карта кода vmcrate для нового контрибьютора

Гайд по текущему дереву релиза. Каждое утверждение опирается на
код: рядом с модулем указан файл (и, где уместно, идентификатор), который это
доказывает. Пользовательское поведение описано в [README.md](README.md)
([по-русски](README.ru.md)) и в [wiki](wiki/README.md); архитектурный обзор с
инвариантами — в [ARCHITECTURE.md](ARCHITECTURE.md); как собрать и что гейтит
коммит — в [CONTRIBUTING.md](CONTRIBUTING.md). Ничего в этом дереве не
проверено на живой ВМ: о честности утверждений говорит
[docs/support-matrix.md](docs/support-matrix.md) с её метками свидетельств.

## Что это за проект сейчас

vmcrate — Rust-CLI (с TUI-панелью) для декларативных VM-проектов. Релиз
имеет **одну** поверхность: `vmcrate project
<validate|plan|apply|status|exec|stats|logs|tui|stop|destroy>` поверх
манифеста `apiVersion: veltile.dev/v1alpha1`, `kind: Project`
([src/cli.rs:52](src/cli.rs), enum `ProjectAction`). Всё остальное
(императивный менеджер ВМ, compose-совместимые алиасы, песочный маршрут)
удалено ещё на уровне парсера аргументов — гвард: [tests/legacy_removed.rs](tests/legacy_removed.rs).

Профилей ровно три, и они совпадают всей четвёркой (хост, архитектура, режим,
драйвер) — [src/application/profile.rs:16-20](src/application/profile.rs),
константа `CLAIMED`:

| Профиль | Хост | Драйвер | Гость |
|---|---|---|---|
| `macos/arm64 full/tart` | macOS, Apple Silicon | утилита `tart` (закреплена 2.42.x) | `linux/arm64` |
| `macos/arm64 micro/micro` | macOS, Apple Silicon | внешний бинарник `vmicro` (Apple Virtualization) | `linux/arm64` |
| `linux/arm64 micro/micro` | arm64 Linux | внешний бинарник `vmicro` (Firecracker/KVM) | `linux/arm64` |

Всё остальное — Windows-хосты, x86-64, `vetu` (удалён), Hyper-V (не драйвер
проекта: его адаптер остаётся в дереве, недостижимым из поставляемой
поверхности, для будущей Windows-работы), `avf`/`qemu` (зарезервированы),
незаданные оси, не-linux/arm64
гость — это типизированный отказ `unsupported` (код выхода 3) до любого
обращения к провайдеру ([src/application/profile.rs:132-205](src/application/profile.rs)).

micro-драйвер — не зависимость, а **закреплённый внешний бинарник**: контракт
CLI/stdin/кодов выхода описан в [docs/micro/contract.md](docs/micro/contract.md) —
байт-в-байт копия `docs/contract.md` парного репозитория `vmicro`, обновляемая
копированием при выпуске. Граница — решение
[ADR-0006](docs/adr/0006-micro-runtime-boundary.md), поверхность кандидата —
[ADR-0015](docs/adr/0015-release-candidate-surface.md).

---

## Слои и карта модулей

Принцип прежний: **слои, и ничто не перепрыгивает через слой**. Цепочка
команды:

```
src/main.rs            — тонкий бинарник: разбор, диспетч, один принт ошибки
  └─ src/cli.rs        — вся поверхность как типы clap (Cmd, ProjectAction)
      └─ src/commands/ — диспетчер + семейство project (+ remote, tui)
          └─ src/application/ — контрактный слой: коды выхода, stdout, профили
              └─ src/project.rs / src/api.rs — манифест и вход к провайдерам
                  └─ src/backends/   — tart, micro (и fail-closed заглушки)
```

Публичен только корень библиотеки ([src/lib.rs](src/lib.rs)); всё внутреннее —
`pub(crate)`. Правило из документации wgpu: «если реализацию можно спрятать —
её нужно спрятать».

### Точка входа и командная плоскость

- [src/main.rs](src/main.rs) — `run()` возвращает `i32`, ошибка печатается в
  одном месте ([src/main.rs:19-28](src/main.rs)). Две ветви: скрытый
  network-holder подкомандой **до построения любого контекста**
  ([src/main.rs:32-35](src/main.rs); идентификатор — `HOLDER_SUBCOMMAND`,
  [src/backends/tart.rs:874](src/backends/tart.rs)) и `project`, который
  строит read-only контекст (`Ctx::from_env_read_only`,
  [src/ctx.rs:20-24](src/ctx.rs)) и один раз фиксирует локаль
  ([src/i18n.rs](src/i18n.rs), `init`).
- [src/cli.rs](src/cli.rs) — `Cli` с глобальными `-v`/`-q`; док-комменты
  становятся текстом `--help`. Surface-тест на уровне парсера лежит рядом:
  [src/cli.rs:167](src/cli.rs).
- [src/commands/project.rs](src/commands/project.rs) — диспетчер семейства
  ([src/commands/project.rs:148-159](src/commands/project.rs)); здесь же
  `validate` и `report_failure` — граница контрактных кодов: с `-o json`
  неудача без документа это ровно один `veltile.dev/error/v1`
  ([src/commands/project.rs:106-117](src/commands/project.rs)).
- [src/commands/project/lifecycle.rs](src/commands/project/lifecycle.rs) —
  декларативный жизненный цикл: допуск машины (`decide_machine`,
  [566](src/commands/project/lifecycle.rs)), статичный план
  (`static_plan`, [2275](src/commands/project/lifecycle.rs)), apply/stop/destroy
  ([1086](src/commands/project/lifecycle.rs), [1482](src/commands/project/lifecycle.rs),
  [1617](src/commands/project/lifecycle.rs)), наблюдение и status
  ([1896](src/commands/project/lifecycle.rs)), exec/stats/logs
  ([2015](src/commands/project/lifecycle.rs), [2091](src/commands/project/lifecycle.rs),
  [2122](src/commands/project/lifecycle.rs)).
- [src/commands/project/lifecycle/tart.rs](src/commands/project/lifecycle/tart.rs) —
  ветка полного профиля: собственная запись машины `instance.conf`,
  производное имя в реестре Tart, идентичность процесса в ядре, бюджеты фаз
  ([20-39](src/commands/project/lifecycle/tart.rs)).
- [src/commands/project/format.rs](src/commands/project/format.rs) — рендеры:
  одна и та же наблюдаемая фактура кормит строки, таблицу и JSON;
  `StatusFacts::is_steady` определяет единственные два «устойчивых» состояния
  ([30-40](src/commands/project/format.rs)).
- [src/commands/tui.rs](src/commands/tui.rs) + [model.rs](src/commands/tui/model.rs) +
  [shell.rs](src/commands/tui/shell.rs) — дашборд проекта; вход только через
  `project tui -f <манифест>` ([src/commands/tui.rs:320-325](src/commands/tui.rs)).
  Превью реестра рисуется до любых обращений к провайдеру, число проб и
  размер чтения ограничены
  ([src/commands/project/lifecycle.rs:2413-2454](src/commands/project/lifecycle.rs)).
- [src/commands/remote.rs](src/commands/remote.rs) — `project exec` micro-ветки:
  один монотонный `Deadline` на всю команду, зарезервированные коды 126–130
  отображаются в именованные отказы
  ([30-56](src/commands/remote.rs), [src/application/exec.rs:53-95](src/application/exec.rs)).

### Контрактный слой `src/application/`

- [exit.rs](src/application/exit.rs) — одна таблица кодов выхода на все
  команды проекта ([12-27](src/application/exit.rs) в док-комментарии модуля):
  0 успех, 1 invalid, 3 unsupported, 4 denied, 5 busy, 6 uncertain, 7 provider,
  2 — ошибка командной строки, 200 — управленческая неудача `project exec` в
  прозрачном режиме. Вид отказа едет рядом с сообщением (`CommandError`),
  `exit_code` проходит всю цепочку ошибок, так что вид переживает `context`
  ([141-172](src/application/exit.rs)).
- [out.rs](src/application/out.rs) — единственный путь в stdout. Rust игнорирует
  `SIGPIPE`: закрытый читатель — не провал; читающая команда просто
  заканчивается, мутация завершает эффекты и сообщает итог в stderr (`rescue`)
  ([1-15](src/application/out.rs)).
- [profile.rs](src/application/profile.rs) — заявленные профили и
  типизированный `Unsupported` для всего остального.
- [exec.rs](src/application/exec.rs) — статус гостя — это данные
  (`GuestExit`: код или 128+сигнал), управленческие отказы — отдельные типы.
- [project.rs](src/application/project.rs) — read-only порт запросов и
  DTO наблюдения: `ProjectScopeKey`, `MachineKey`, `RunKey`, вердикты
  `Binding` (Verified/Missing/Invalid/Unknown), общий `ProbeBudget`
  ([10-159](src/application/project.rs)). Готовая фаза в реестре никогда не
  подделывает attempt-проверенную привязку — это закреплено юнит-тестами порта
  ([363-536](src/application/project.rs)).

### Манифест `src/project.rs`

Пайплайн `load` строго read-only: один YAML-документ → строгий декодер,
отказывающий неизвестные поля с именем поля и позицией
([src/project.rs:153-192](src/project.rs)) → слоистая валидация `PolicyLayer`
(host → profile → project → machine → invocation; нижний слой может только
сужать, [21-40](src/project.rs) и `narrow_scalar`
[1147](src/project.rs)). Диагностика несёт путь поля, машиночитаемый код и
слой — никогда значения, токены или аргументы
([46-60](src/project.rs)). Порядок запуска уважает `dependsOn`, независимые
машины идут **по имени** ([1099-1118](src/project.rs); тест
[1356](src/project.rs): ожидание `[0, 2, 1]`). Схема шире исполняемого
подмножества релиза: `profile`, `ttl`, `disk_gb`, не-agent readiness,
transfer/tty, `routes` — отказ с типизированной причиной
([src/commands/project/lifecycle.rs:573-605](src/commands/project/lifecycle.rs));
полевой справочник — [docs/project-schema.md](docs/project-schema.md).

### Состояние и безопасность

- **Владелец проекта — канонический путь манифеста**: owner = `p` + 24 hex из
  SHA-256 пути, состояние — `<state>/p/<owner>`
  ([src/commands/project/lifecycle.rs:384-390](src/commands/project/lifecycle.rs)).
  Внутри: реестр `project.json` (0600, атомарно,
  [457-463](src/commands/project/lifecycle.rs)), слот Тарт-машины
  `<state>/full/<масшин>/` с `instance.conf`/`runtime.json`/`holder.conf`/`tart.log`
  ([src/commands/project/lifecycle/tart.rs:20-27](src/commands/project/lifecycle/tart.rs)),
  слот micro `<state>/micro/<имя>/` с `instance.conf`, `rpc.sock`, `disk.json`
  ([src/backends/micro.rs:134-147](src/backends/micro.rs)), журналы в
  `logs/`.
- **Привязка записи**: Tарт-запись адресуется только при совпадении
  `OWNER_RUN_ID` и `GENERATION` с проектом и совпадении `TART_NAME` с
  производным именем `veltile-p<16-hex>-<машина>` — иначе отказ, никогда не
  усыновление ([src/commands/project/lifecycle/tart.rs:146-172](src/commands/project/lifecycle/tart.rs),
  [src/backends/tart.rs:449-465](src/backends/tart.rs)). Хранящиеся
  `generation`/`attempt_id` обязаны быть 32 hex — записи без валидной попытки
  не конвертируются, а отказывают
  ([src/commands/project/lifecycle.rs:443-454](src/commands/project/lifecycle.rs)).
- **Идентичность в ядре**: живая Тарт-машина — это процесс `tart run`,
  опознаваемый парой pid + время старта процесса (`ProcessIdentity`) —
  переиспользованный pid не пройдёт
  ([src/backends/tart.rs:377-444](src/backends/tart.rs)); расхождение ядра и
  реестра провайдера — ошибка, а не догадка
  ([src/commands/project/lifecycle/tart.rs:190-218](src/commands/project/lifecycle/tart.rs)).
- **Права**: корень состояния 0700 и проверяется при каждом открытии
  ([src/state.rs:167-185](src/state.rs), [345-373](src/state.rs)); записи —
  0600 через атомарную запись с `O_NOFOLLOW`-временником, fsync файла и
  каталога ([src/fsx.rs:38-115](src/fsx.rs)). Не-Unix хосты отказывают.
- **Локи**: мутации держат эксклюзивный лок проекта всю команду;
  файлы локов постоянны, владение — кернельный лок на открытом файле,
  порядок захвата лексический, таймаут — типизированный `Busy` (код 5)
  ([src/operation_lock.rs:17-51](src/operation_lock.rs), [71-115](src/operation_lock.rs)).
- **Имена**: каждый пользовательский токен проходит белый список
  ([src/security.rs:32](src/security.rs)); имя машины проекта — ещё и
  строчное, ≤24 байт, не из зарезервированного набора
  ([src/commands/project/lifecycle.rs:528-541](src/commands/project/lifecycle.rs)).

### Провайдеры

- [src/backends/mod.rs](src/backends/mod.rs) — HAL: `BackendKind` и парсинг
  имён ([51-66](src/backends/mod.rs)); удалённые имена (`openvmm`, `microvm`,
  `micro-vm`, `microsandbox`) отказывают с указанием на проект vmicro
  ([85-93](src/backends/mod.rs)); `select` — единственная точка допуска.
  **Каждый вызов провайдера ограничен**: запросы 30 с, мутации 120 с
  ([233-237](src/backends/mod.rs)); `run_bounded` запускает ребёнка в своей
  процессной группе с приватными файлами вывода и убивает группу по дедлайну
  ([263-378](src/backends/mod.rs)).
- [src/backends/tart.rs](src/backends/tart.rs) — драйвер полной ВМ: отказ на
  любом Tart ≠ 2.42.x до первого эффекта (`verified_tart`,
  [508-531](src/backends/tart.rs)); листинг только `--format json` (текстовый
  локализован, [533-559](src/backends/tart.rs)); `pinned_image_cached` — apply
  никогда не скачивает ([564-568](src/backends/tart.rs)); клон с отказом на
  существующее имя ([587-613](src/backends/tart.rs)); отдельные запуски
  возвращают идентичность ребёнка ([628-646](src/backends/tart.rs)); гостевой
  доступ — агент гостя через ограниченный exec
  ([816-834](src/backends/tart.rs)).
- [src/backends/micro.rs](src/backends/micro.rs) — адаптер vmicro: спецификация
  запуска только на stdin ([13-15](src/backends/micro.rs)); дайджест бинарника
  сверяется с `VMCRATE_MICRO_SHA256` до вызова
  ([182-258](src/backends/micro.rs)); перед использованием проектом vmicro
  обязан заявить контракт проекта — generation-bound spawn, project-flush и
  хелперы process_identity/disk_id/intent
  ([856-904](src/backends/micro.rs)); остановка по связке требует чека по
  generation **и** attempt ([1160-1214](src/backends/micro.rs)).
- [src/isolated_network.rs](src/isolated_network.rs) — сеть «запрет по
  умолчанию»: единственное сетевое присоединение машины — гостевой конец
  датаграммной пары через `--net-fd`; хост-конец держит и осушает отдельный
  процесс-holder, у которого нет ни пересылок, ни NAT, ни DNS, ни fallback
  ([1-5](src/isolated_network.rs), [57-117](src/isolated_network.rs)).
  Явный `network: allow` едет на общем NAT Тарта
  ([src/backends/tart.rs:720-752](src/backends/tart.rs)); у micro-профилей
  сетевого устройства нет, и грант отказывается на допуске
  ([src/commands/project/lifecycle.rs:606-612](src/commands/project/lifecycle.rs)).
- [src/guest_transport.rs](src/guest_transport.rs) — трейт ограниченного
  гостевого канала (`GuestTransport`/`ExecLimits`) и его Тарт-реализация;
  файловых операций и TTY в контракте нет.
- [src/api.rs](src/api.rs) — единственный вход команд к провайдерам: наблюдение
  допущенного запуска с привязкой generation/attempt, связанные вызовы
  жизненного цикла, гостевые метрики, ограниченные чтения статуса
  ([1-14](src/api.rs)); допуск гостевой операции перепроверяет привязку и
  возможности агента ([47-69](src/api.rs) `admit_guest_operation`).

### Сквозные модули

[src/config.rs](src/config.rs) (`VMCRATE_*` поверх встроенных умолчаний и
никакого файла конфигурации — `config.toml` старого менеджера не читается;
в релизе оставлены только ключи поверхности проекта),
[src/ctx.rs](src/ctx.rs), [src/state.rs](src/state.rs) (включая
symlink-безопасное чтение записей, [50-119](src/state.rs)),
[src/fsx.rs](src/fsx.rs) + [fsx/unix.rs](src/fsx/unix.rs) +
[fsx/windows.rs](src/fsx/windows.rs) (платформенный шов; Windows — fail
closed), [src/platform.rs](src/platform.rs), [src/i18n.rs](src/i18n.rs)
(каталоги en/ru), [src/logging.rs](src/logging.rs) (`tracing` в stderr +
аудит; каждая строка через фильтр красации),
[src/secrets.rs](src/secrets.rs) (реестр значений для красации хвоста
журнала; хостовое хранилище секретов удалено вместе с легаси-поверхностью),
[src/metrics.rs](src/metrics.rs) (типизированный гостевой сэмпл: отсутствие
поля — не ноль), [src/ui.rs](src/ui.rs) (`[vmcrate]`-префикс),
[src/testutil.rs](src/testutil.rs).

---

## Как что-то добавить

### Новый профиль

1. Вариант в `Profile`, ярлык `label`, рука в `resolve` и строка в `CLAIMED` —
   [src/application/profile.rs](src/application/profile.rs). Профиль входит в
   список только с записанным живым прогоном той же пары артефактов.
2. Маппинг бэкенда в допуске — [src/commands/project/lifecycle.rs:647-650](src/commands/project/lifecycle.rs).
3. Ветка жизненного цикла по образцу `tart.rs` (запись, наблюдение, запуск,
   стоп, destroy) — [src/commands/project/lifecycle/tart.rs](src/commands/project/lifecycle/tart.rs).
4. Тесты:_surface-тесты профилей в [src/application/profile.rs:218-278](src/application/profile.rs),
   интеграционные — через фейк провайдера в [tests/common/mod.rs](tests/common/mod.rs).
   Строка в [docs/support-matrix.md](docs/support-matrix.md) появляется только
   у лида и только с свидетельством.

### Новый CLI-флаг/действие

1. Вариант/поле в `ProjectAction` — [src/cli.rs](src/cli.rs); док-коммент
   станет текстом `--help`.
2. Развилка в `commands::project::dispatch`
   ([src/commands/project.rs:148-159](src/commands/project.rs)) и в
   `lifecycle::run` ([src/commands/project/lifecycle.rs:2183](src/commands/project/lifecycle.rs)).
3. Решить, участвует ли действие в `-o json` (`json_requested`,
   [src/commands/project.rs:82-95](src/commands/project.rs)); если да — один
   версионированный документ и `veltile.dev/error/v1` при неудаче.
4. Золотые тесты и снапшоты — [tests/project_cli_ux.rs](tests/project_cli_ux.rs)
   и [tests/project_cli_ux_snapshots/](tests/project_cli_ux_snapshots).

### Новое поле JSON-документа

Документы собираются на месте через `serde_json::json!`: validate
([src/commands/project.rs:28-36](src/commands/project.rs),
[62-67](src/commands/project.rs)), plan
([src/commands/project/lifecycle.rs:1795-1807](src/commands/project/lifecycle.rs)),
status ([src/commands/project/format.rs:71-102](src/commands/project/format.rs)),
exec ([src/commands/project/lifecycle.rs:2027-2036](src/commands/project/lifecycle.rs)),
stats ([2101-2106](src/commands/project/lifecycle.rs)), ошибка
([src/application/exit.rs:182-192](src/application/exit.rs)).
Правила: поле не раскрывает хост-пути, значения секретов или «сырые»
структуры; обнови золотой тест/снапшот; потребители документов описаны в
пользовательских доках ([docs/README.md](docs/README.md)) — их чинит своя
команда, но ломать их форму молча нельзя.

---

## Тестовая обвязка

Все интеграционные тесты гоняют **настоящий бинарник** против **фейковых
провайдеров** — [tests/common/mod.rs](tests/common/mod.rs); ни один тест не
поднимает настоящую ВМ.

- **Фейковый `tart`** ([39-125](tests/common/mod.rs)) — поверхность CLI 2.42:
  реестр в файлах (`$FAKE/names` — локальные ВМ, `$FAKE/images` — кэшированные
  OCI-ссылки, которые принимает `clone`), состояние — `$FAKE/state.<имя>`,
  каждый argv — в `calls.log`. `tart run` — настоящий процесс: живёт, пока
  «гость» не выключится (команда poweroff касается `$FAKE/poweroff.<имя>`),
  поэтому вызывающий видит настоящую ядровую идентичность процесса.
  Ручки: `$FAKE/run-refuses` (запуск сразу падает), `$FAKE/run-crashes`
  (процесс умирает через 2 с, агент не отвечает), `$FAKE/procfs` (сэмпл для
  метрик), `FAKE_TART_VERSION` (версия для проверки `verified_tart`).
- **Фейковый `vmicro`** ([154-367](tests/common/mod.rs)) — контрактная шима:
  spawn-спека падает в `$FAKE/spawn-spec.json`, статусы и чеки моделируются
  переменными `FAKE_MICRO_*`: `FAKE_MICRO_EXIT`, `FAKE_MICRO_SPAWN_EXIT`,
  `FAKE_MICRO_STATUS_EXIT`, `FAKE_MICRO_STOP_EXIT`, `FAKE_MICRO_PURGE_EXIT`,
  `FAKE_MICRO_DELEGATED_SPAWN`, `FAKE_MICRO_PROJECT_FLUSH`,
  `FAKE_MICRO_HELPER_PROCESS_IDENTITY/_DISK_ID/_INTENT`, `FAKE_MICRO_EXEC2`,
  `FAKE_MICRO_FLUSH`, `FAKE_MICRO_STATS_STATUS`, `FAKE_MICRO_SPAWN_STATE`,
  `FAKE_MICRO_STOP_RECEIPT` (`none`/`matching`/`mismatching`/`failed`/`legacy`/`skipped`),
  `FAKE_MICRO_FLUSH_REFUSE`, `FAKE_MICRO_LEGACY_STATUS`,
  `FAKE_MICRO_CONTRADICTORY_ABSENCE`, `FAKE_MICRO_EXEC_SLEEP`,
  `FAKE_MICRO_MUTATE_ON_STATUS`.
- **Изоляция**: `Env::run` выставляет собственные `HOME`,
  `XDG_CONFIG_HOME`, `VMCRATE_STATE_DIR`, `VMCRATE_TART_BIN`,
  `VMCRATE_FAKE_DIR` на каждый вызов ([379-413](tests/common/mod.rs)).
  Корень кладётся под `$HOME`, а не в системный temp: macOS режет путь
  AF_UNIX-сокета на ~104 байта, а путь `rpc.sock` входит в этот лимит.
- **Рецепт дайджеста бандла** — `canonical_bundle_digest`
  ([519-529](tests/common/mod.rs)).
- Что где лежит: [tests/legacy_removed.rs](tests/legacy_removed.rs) (гвард
  удаления), [tests/cli.rs](tests/cli.rs) (поверхность через шимы),
  [tests/project_cli_ux.rs](tests/project_cli_ux.rs) (золотые случаи, коды
  выхода, сломанный пайп, 200 у exec),
  [tests/project_admission_fence.rs](tests/project_admission_fence.rs)
  (допуск без гипервизора), [tests/project_recovery.rs](tests/project_recovery.rs)
  (прерванные фазы, чеки, диски), [tests/project_beta.rs](tests/project_beta.rs),
  [tests/project_observation_ux.rs](tests/project_observation_ux.rs),
  [tests/micro_integrity.rs](tests/micro_integrity.rs) (дайджест-гейт),
  [tests/operation_locks.rs](tests/operation_locks.rs) (межпроцессные локи),
  [tests/guest_transport.rs](tests/guest_transport.rs),
  [tests/project_tui_ux.rs](tests/project_tui_ux.rs) +
  [tests/tui_background.rs](tests/tui_background.rs).

Важно: **шим-тест — не живое доказательство**. Он проверяет логику решений,
коды выхода и формы документов. Метки свидетельств и их значения — в
[docs/support-matrix.md](docs/support-matrix.md); живой прогон по рецепту —
[docs/e2e.md](docs/e2e.md).

### Как прогнать гейт

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked --all-targets --no-fail-fast
python3 -I scripts/check-docs.py
```

Всё зелёное или коммита нет. Детали и стиль коммитов —
[CONTRIBUTING.md](CONTRIBUTING.md).

---

## Конвенции

- **Fail closed.** Неопределённость — это отказ, а не «как получится».
  Метки свидетельств точны: `implemented (shim-tested)`, `offline-fake`,
  `live-run-<дата>`; шим-тест никогда не живое доказательство
  ([docs/support-matrix.md](docs/support-matrix.md)).
- **Строгие структуры.** Всё, что разбирается из файлов/JSON, объявляет
  `deny_unknown_fields` и отказывает незнакомые ключи: реестр проекта
  ([src/commands/project/lifecycle.rs:34-90](src/commands/project/lifecycle.rs)),
  запись идентичности процесса и конфиг holder'а
  ([src/backends/tart.rs:375-380](src/backends/tart.rs),
  [src/isolated_network.rs:199-209](src/isolated_network.rs)); манифест
  проверяет строгий рукописный декодер
  ([src/project.rs:153-192](src/project.rs)).
- **Неудачи типизированы** через [src/application/exit.rs](src/application/exit.rs):
  вид отказа едет в ошибке, а не восстанавливается парсингом текста.
- **Весь stdout — через `application::out`**; итог мутации при закрытом
  читателе спасается в stderr (`rescue`).
- **Состояние — 0700/0600**, атомарные записи, отказ на симлинках
  ([src/state.rs](src/state.rs), [src/fsx.rs](src/fsx.rs)).
- **Каждый вызов провайдера ограничен** дедлайном и бюджетом вывода
  ([src/backends/mod.rs:233-237](src/backends/mod.rs)); ни один waiter не ждёт
  вечно.
- **Read-only команды не трогают провайдера и не пишут ничего**; только
  мутации берут лок и создают состояние.
- **Оси поддержки не смешивать**: платформа (macOS/Linux/Windows),
  архитектура (arm64/x86-64), режим (full/micro) — проверка профиля всегда
  до мутаций состояния.
- **Ничего не «поддержано» сверх свидетельств** матрицы; не описывай
  планируемое как выпущенное. Источник правды — `src/`, тесты и фактический
  вывод CLI; [wiki](wiki/README.md) объясняет поддерживаемое использование.
- **Английская и русская документация синхронны** при изменении видимого
  поведения.
- Никаких хостовых маунтов, гостевых секретов и сети «по умолчанию»:
  сеть — грант (`allow` только у полного профиля), изоляция — holder
  ([src/isolated_network.rs](src/isolated_network.rs)). Эти правила не
  ослаблять «по ходу».

### Что проверяет ревьюер

1. Не вышел ли патч за пределы своей задачи/списка файлов; маленькие,
   логически цельные коммиты.
2. Контракты: коды выхода, формы JSON-документов, тексты diagnostics —
   не изменились ли без явной задачи; не появился ли путь в обход
   `application::out`/`application::exit`.
3. Безопасность: каждый новый ввод прошёл `check_vm_name`; новое состояние —
   0700/0600 и атомарно; новый вызов провайдера — ограничен; отказ важнее
   догадки при прерванной фазе.
4. Тесты: изменение покрыто; шим-ручки не «подгонены» под ожидаемый ответ;
   негативные случаи (чужая привязка, прерванная фаза, отсутствие чека)
   присутствуют.
5. Гейт реально прогнан и его вывод приложен; красный гейт не коммитится.
6. Документация не расходится с кодом; `python3 -I scripts/check-docs.py`
   остаётся зелёным.

---

## Пять Rust-приёмов, на которые стоит посмотреть

1. **Трейт как интерфейс** ([src/backends/mod.rs](src/backends/mod.rs)):
   `Backend`/`GuestTransport` — полиморфизм без наследования; `api.rs` работает
   с «каким-то бэкендом».
2. **`Result<i32>` вместо исключений**: ошибки через `anyhow` и `?`,
   печать — ровно в одном месте ([src/main.rs:22-27](src/main.rs)), вид
   отказа — в значении ([src/application/exit.rs](src/application/exit.rs)).
3. **`#[cfg]`-швы** ([src/fsx.rs](src/fsx.rs), [src/platform.rs](src/platform.rs)):
   платформенный код в двух файлах, Windows-сторона отказывает, а не молчит.
4. **RAII-гарды**: `OperationLocks` держит кернельные локи, пока жив guard
   ([src/operation_lock.rs:59-64](src/operation_lock.rs)); `TempOutput`
   убирает временные файлы в `Drop`
   ([src/backends/mod.rs:425-431](src/backends/mod.rs)).
5. **Ограниченные операции как идиома**: дедлайны передаются параметром и не
   продлеваются (`ProbeBudget`, `Deadline`, `wait_for_starting_guest` —
   «отложенный ответ не перезапускает бюджет»,
   [src/commands/project/lifecycle.rs:993-1053](src/commands/project/lifecycle.rs)).

Удачной прогулки. Почти у каждого файла есть `//!`-комментарий в первой
строке — compiler и `cargo doc` покажут их разом.
