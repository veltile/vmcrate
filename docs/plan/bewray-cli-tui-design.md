# Bewray: проектирование CLI и TUI оркестратора

**Статус:** Proposed, 15 декабря 2026. Это дизайн следующей итерации, не описание уже выпущенных команд. Срез локальных деревьев: vmcrate `cd83315` / vmicro `c7f8b58` с изменениями поверх HEAD. Решение развивает [ADR 0013](../adr/0013-declarative-machine-lifecycle.md), [ADR 0009](../adr/0009-observability-sources.md) и W0-B из [blueprint vmicro](vmicro-firecracker-implementation.md). [ADR 0014](../adr/0014-firecracker-microvm-parity.md) определяет различия провайдеров, а не обязанность CLI имитировать Firecracker API.

## 1. Главное решение

Пользователь выбирает **что** он контролирует, а интерфейс отвечает **что сейчас происходит, откуда это известно и что безопасно сделать дальше**.

- **`vmcrate project <действие>`** — работа с декларативным проектом из `bewray.yaml`. Имя машины даётся там, где нужно выбрать ровно одну. Операции уровня проекта явно показывают весь scope.
- **`vmcrate tui`** без проекта — Inventory зарегистрированных standalone VM и существующих run-записей в текущем профиле состояния. Без неявной привязки к манифесту и без кнопки «остановить всё». **`vmcrate project tui`** — один проект; предлагаемый `vmcrate tui --file FILE` открывает тот же экран только по явному пути. Заголовок всегда сообщает scope.
- **Standalone full VM и специальные run/lease workflows** сохраняют текущие команды. Не переносить их в `vm <действие>` ради симметрии; вернуться к этому только по результату теста обнаруживаемости и отдельного решения о совместимости. Микро-VM, созданная отдельно, остаётся standalone, а не автоматически частью проекта.
- CLI, скрипты и TUI получают одну типизированную модель состояния, причин и допустимых операций. TUI не вызывает парсер CLI как сервис, не запускает второй `vmcrate` и не повторяет правила допуска или остановки.
- Бета остаётся локальной. Нет Compose, фонового reconcile-демона, нового удалённого API, изменений политик по умолчанию, обещания GUI/TTY/SSH внутри native microVM, кластеров или новых провайдеров.

| Грамматика | Один путь на примере builder | Сильная сторона | Почему так / не так |
|---|---|---|---|
| Глагол → объект: `vmcrate get machine ‹scope›` | `vmcrate get machine builder --project ./bewray.yaml` | Одинаковый `-o` и быстрые bulk-запросы в [kubectl](https://kubernetes.io/docs/reference/kubectl/). | Понадобятся типы объектов и матрица «глагол × ресурс». Для одной локальной машины слишком легко спутать inventory, проект и именованный run. |
| Ресурс → действие: `vmcrate project status [MACHINE]` | `vmcrate project status builder` | Вся работа с проектом под одной подсказкой `project --help`; соответствует текущему входу. | **Выбор.** Тот же scope для плана, метрик и диагностики. Явная разница между project и standalone важнее единообразия ранних legacy-команд. |
| Короткие глобальные `up/down/ssh/logs` с поиском проекта | `vmcrate up; vmcrate logs builder` | Быстро в простом dev-каталоге, знакомо по контейнерным CLI. | Неочевидно, какие диски сохраняются, какой проект был выбран и не пересеклась ли ВМ с чужой. Не вводим `up/down` и не возвращаем `compose`. |

От [Terraform plan](https://developer.hashicorp.com/terraform/cli/commands/plan) берём предварительный показ и защиту от применения устаревшего плана, от [машинного UI Terraform](https://developer.hashicorp.com/terraform/internals/machine-readable-ui) — явный тип событий. Не копируем содержимое секретов в файл плана, глобальный удалённый state или автоматическое одобрение при наличии файла.

**Критерий качества.** В типовых задачах из раздела 3 оператор находит нужный путь через `project --help`, не читая внутренней документации. На первом экране за один взгляд различимы две вещи: `builder  BOOTING  Kernel observed · waiting for agent (2.1s)` и `BLOCKED · ownership unknown · no action taken`. В любой момент у ошибки есть короткая причина и следующий безопасный шаг, а отказ не выдаётся за пустой вывод.

## 2. Точный CLI: сохранённое поведение и добавления

Сокращения в таблице: `P = vmcrate project`, `F = [-f, --file FILE]`, `O = [-o, --output FORMAT]`, `M = MACHINE`. Если `O` указан, доступные форматы перечислены отдельно. Номера волн см. в разделе 9; **без флага** старые формы не меняют вывод, коды или границы в W0. Короткие `-v`/`-q` остаются существующими флагами бинарника; не обещаем их наличие после любой подкоманды. CLI не меняет имя бинарника с `vmcrate` на `bewray`.

| Задача | Сейчас (подтверждённый вход) | Проектируемая форма и совместимость |
|---|---|---|
| Начать проект | Пишут `bewray.yaml` вручную. Верхний `vmcrate init [--driver DRIVER]` настраивает standalone backend и SSH-ключ, не проект. | U2: `P init F --name M --image DIR --image-digest SHA256 [--print]`. Генерирует строго допустимый безопасный шаблон с deny; атомарно не заменяет существующий файл. `--print` — YAML в stdout, ни записи, ни импорта, ни запуска. |
| Узнать поля/проверить YAML | `P validate FILE [--json]`, без `-f`, проверка структуры/слоёв, не план допуска. | U2: `P validate [FILE \| -f FILE] [-o human\|json]`. Конфликт, если указаны оба; без них только `./bewray.yaml`. Сохраняются `validate FILE` и прежний JSON по `--json`; явный `-o json` может иметь новый документированный envelope. Добавить `P schema`, вывод JSON Schema только в stdout. |
| План проекта | `P plan F`: текстовые действия; снимает пробы, проверяет image/digest/state, не пишет state. | U2: `P plan F [-o human\|json]`. Явный rich-вывод показывает действия, изменения прав, retained диски, blockers и plan ID при проверяемом плане. Новый рендер сначала без флага не вмешивается в tabular-вывод. |
| Применить | `P apply F`, без замены VM и без plan-ID флага. | U3: `P apply F [--expect-plan ID] [-o human\|json\|ndjson]`. Старый вызов сохраняется; новая форма для скриптов/карточки TUI переоценивает план под защитой, хранит результат по машинам. Для apply нет скрытых `--replace/--prune/--yes`. |
| Видеть состояние / одну машину | `P status F`, нет позиционного имени и JSON; табы состояние + phase, выводит только допущенные записи. Standalone `info NAME [--json]` отдельно. | U1: `P status [M] F [-o human\|json]`. Rich-список показывает desired ∪ recorded и разные причины; позиционное имя открывает detail. Старая форма без `-o` и имени — тот же вывод и код. U2: добавить `--watch [-o human\|ndjson]`. |
| Смотреть диагностические события | `P logs M F` — только ограниченный хвост одного файла. Верхние `events`/`logs NAME` относятся к текущему standalone/run inventory, не ищут проект. | U2: `P events [M] F [--since DURATION] [--limit N] [--operation ID] [--follow] [-o human\|json\|ndjson]`. Проектный журнал/фильтр, не лог произвольной гостевой команды. |
| Снять журнал источника | `P logs M F`, предел чтения 32 KiB, удаляются управляющие символы; нет `--follow`, структуры и выбора источника. | U2: `P logs M F [--source runtime\|boot\|provider\|agent] [--tail N] [--follow] [-o human\|json\|ndjson]`. По умолчанию `runtime` (общий журнал), другие источники только при наличии раздельных подтверждённых записей. `--follow -o json` — ошибка аргументов. |
| Снять метрики | `P stats M F` — **JSON всегда**, без `--json`; гостевые счётчики. Верхний `stats NAME [--via-ssh] [--json]` следует собственному контракту. | U1: `P stats M F [-o human\|json]`. Без `-o` выдавать тот же JSON v1 независимо от TTY; явный `-o json` для нового envelope. U2: `--source guest\|host\|orchestrator` (по умолчанию guest) и `--watch` отдельно; отсутствующие collector/данные видны как unsupported/unavailable. |
| Объяснить правила | В проекте правила в YAML и проверяются при apply/exec; нет отдельной команды. Верхние `policy validate --file FILE [--json]` / `policy explain --file FILE --host HOST --method METHOD --path PATH [--json]` работают с JSON broker-политикой, не с проектом. | U2: `P policy M F [--action exec\|network\|transfer\|tty] [-o human\|json]`. Только объяснение версии проекта, admitted/desired/capabilities; никаких правок, grants или сетевых запросов. Старые broker-команды не трогать. |
| Гостевой argv | `P exec M F [--timeout SECONDS] -- ARGV...`; 30 s по умолчанию, 1–300; gated EXEC2, без PTY, сохраняет guest stdin из pipe по текущей реализации. | U3: та же raw-форма, структурный outcome для TUI; не принимать `-o`, чтобы не смешивать протокол с raw bytes. Уточнить область end-to-end deadline и достоверность отмены без изменения старых кодов. Интерактивные `--tty/--interactive` и structured capture вне W0. |
| Диагностика всего проекта | `vmcrate doctor --name NAME` — проверка standalone VM; project-проверки разбросаны по plan/status. | U2: `P doctor [M] F [-o human\|json]`. Режим только наблюдения: замечания handoff образа/host/support, bindings и какой наблюдатель устарел; ничего не чинит. Может дать рекомендации даже если manifest не разобрался; не подменяет `validate`. |
| Остановить и оставить данные | `P stop F [--force]` действует на все owned project records. `--force` пропускает flush, но не проверку владения. | U3: `P stop F [--machine M \| --all] [--preview \| --force] [-o human\|json]`. `--preview` нельзя с `--force`; список действий и удерживаемые диски, без записи. Старый вызов всё ещё весь проект; экран/новые примеры выбирают `--all` или точную машину. |
| Удалить диски | `P destroy F` — preview удаления всех project disks, может взять lock/создать служебное состояние. `P destroy F --confirm` — legacy commit только на остановленных owned машинах. | U3: новый no-write preview, `P destroy F [-o human\|json]` → plan ID и последствия; `P destroy F --confirm-plan ID [-o human\|json]` → новая привязанная форма, отдельная от legacy `--confirm` (взаимный конфликт). В W0 только весь проект, без wildcard/селекторов. Legacy не используется из TUI и не рекламируется как новый workflow. |
| Открыть интерфейс | `P tui F` — проект; `vmcrate tui [--vm NAME] [--refresh SECONDS] [--no-color]` — inventory/run logs. | U1: тот же `P tui F`, адаптер общего project report. U2: `P tui F [--machine M] [--refresh SECONDS] [--no-color]` и `vmcrate tui -f FILE` как явный маршрут; `--file` и старый `--vm` взаимоисключающие у верхнего TUI. `-o` для TUI всегда ошибка. |
| Standalone VM / agent runs | `vmcrate create NAME` (alias `new`), `start`/`stop`/`restart`/`rm`/`ps`/`info`/`ssh`/`exec`, `runs`, `run`, `attach`, `delegate`. | Не переименовывать и не маршрутизировать по cwd. TUI inventory пользуется отдельным query для этих записей; project-объекты никогда не передаются в standalone action. Замену внутреннего старого `:` Command prompt см. в разделе 7. |
| Compose / глобальные up/down | Публичной команды нет (ADR 0013 и `Cmd`; старые `compose/*`, ADR 0004, wiki и отдельные тесты исторические). | Не добавлять ни алиасов, ни чтения/импорта файла. Разъяснить в help: «для проекта: `vmcrate project …`». |

`-f/--file` всегда листовой флаг пути. `-o` — единственное рекомендуемое сокращение формата; не добавляем повсеместный `--json`, но сохраняем где уже принят. `--watch` означает серию измерений/status, `--follow` — хвост событий/логов, не запуск гостя. Форматы `json` и `ndjson` не взаимозаменяемы. Опечатка имени: выдать ближайшие корректные варианты только в текущем scope; никакой мутации, автоподстановки и выбора «первого». Предельные значения W0: `--tail 1..2000` (по умолчанию 200, плюс байтовый cap), `--limit 1..1000` (100), `--refresh 1..60` секунд (3) наследует верхний TUI. Не вводим небезопасные glob/bulk селекторы.

## 3. От пустого каталога до диагностики и остановки

**Рабочий сценарий сегодня.** На Apple Silicon с согласованным проверенным локальным VZ-комплектом, APFS и локальным доверенным Linux ARM64 образом; не скачивать образ при отсутствии. `image` ниже — уже подготовленная директория `vmlinux` + `rootfs.ext4` с совместимым `/vmagent`. [Инструкция по локальному комплекту](../native-beta.md). Пример не выполнялся в рамках дизайна.

```sh
mkdir bewray-demo && cd bewray-demo
# Положите в этот каталог уже подготовленный локальный ./image.
# Только если сознательно пополняете локальный cache, текущий способ узнать digest:
vmicro image add --path "$PWD/image"
# Создайте ./bewray.yaml из примера ниже, вставив фактический проверенный SHA-256.
vmcrate project validate bewray.yaml --json
vmcrate project plan
vmcrate project apply
vmcrate project status
vmcrate project logs builder
vmcrate project stats builder
vmcrate project tui
# Остановка сохраняет запись и рабочий диск:
vmcrate project stop
vmcrate project status
# Если диски больше не нужны, preview. Для сохранения данных здесь остановиться.
vmcrate project destroy
# После проверки списка, отдельное явное действие прежнего CLI:
# vmcrate project destroy --confirm
```

Если нужна команда в госте, только по осознанно разрешённой политике: поменять `policy.exec.mode` на `allow` и повторить `project plan`/`apply`. Затем, если образ содержит `/bin/uname`, `vmcrate project exec builder -- /bin/uname -m`. В минимальном образе только vmagent; наличие shell/пакетов не предполагаем. Права по умолчанию остаются deny. Для повторного старта на том же диске `project apply` после подтверждённого `stop`; это не restore памяти.

**Предлагаемый UX после U1–U3.** Идентификатор плана из реального вывода, не буквальное значение примера. `DIGEST` — отдельно проверенный пин, `PLAN_ID` — ID только что проверенного оператором плана.

```sh
vmcrate project init --name builder --image ./image --image-digest "$DIGEST"
vmcrate project validate -f ./bewray.yaml -o human
vmcrate project plan -o human
vmcrate project apply --expect-plan "$PLAN_ID" -o human
vmcrate project status builder -o human
vmcrate project doctor builder -o json
vmcrate project events builder --since 10m --limit 50 -o human
vmcrate project logs builder --source runtime --tail 80
vmcrate project stats builder -o human
vmcrate project policy builder --action exec -o human
vmcrate tui --file ./bewray.yaml
vmcrate project stop --all --preview
vmcrate project stop --all -o human
vmcrate project destroy -o human
# Только для осознанного удаления: vmcrate project destroy --confirm-plan "$DESTROY_PLAN_ID"
```

В CI предпочесть абсолютный путь с `-f`, версию бинарника/комплекта, `-o json`, проверку exit + `schema_version/kind`, потом поле `outcome`/`conditions`. Для capture гостевого скрипта вообще не добавлять `-o`: `… exec builder -- /bin/uname -m >guest.out 2>exec.err`. Не парсить таблицу, цвет и локализованное объяснение. Примеры help показывают эти два workflow отдельно; полные флаги и autocomplete не должны делать скрытых runtime-запросов.

## 4. Источники истины, правила и идентичность

Манифест в VZ-подмножестве **сегодня**. `replace-with-verified-digest` — намеренная заглушка, валидатор её обязан отклонить. Схема шире того, что runtime может допустить; не копировать общий `profile/ttl/disk_gb` пример из [project schema](../project-schema.md) в native starter.

```yaml
apiVersion: bewray.dev/v1alpha1
kind: Project
machines:
  - name: builder
    mode: micro
    driver: micro
    image: ./image
    imageDigest: sha256:replace-with-verified-digest
    resources: {cpu: 2, memory_mib: 512}
    readiness: agent
    policy:
      network:  {mode: deny}
      exec:     {mode: deny}
      transfer: {mode: deny}
      tty:      {mode: deny}
```

1. **Desired:** файл держит намерение, не текущее состояние. Строгие один YAML-документ/API/типы/поля; нет `.env`/template eval, автоконвертации Compose или inline секретов. Отсутствующее правило и явно пустое различаются. Для ошибок путь поля/код/слой, без его произвольного значения. Отдельная JSON Schema для подсказок редактора, валидатор в Rust остаётся истиной; тест полноты accepted/rejected fixtures. Локальные image paths от каталога манифеста, проверка фактических bytes и пина. `init` не тянет образ и не трогает состояние оркестратора; хранить манифест в VCS можно, provider state и ключи не включать.
2. **Admitted:** последняя успешно допущенная спецификация из приватного project store, отдельно от наблюдения. Не переписывать `project.json` новым форматом ради красивого UI. При дрейфе показывать какой аспект отличается. Семантика правила exec сейчас: effective allow только если **и** admitted, **и** текущий манифест разрешают, **и** остальные gates пройдены. Ужесточение срабатывает до apply, новое разрешение — только после apply. Неразборчивый/отсутствующий манифест не даёт разрешить; host deny → enforced capability/profile ceiling → admitted project/machine → invocation может только сузить. В W0 не добавляем профили, сетевые допуски и переопределение правил.
3. **Observed:** фаза из journal/store, проверенная процессная/VMM запись, гостевой handshake и метрики имеют разные timestamps и источники. `status` в rich-режиме объединяет `desired ∪ recorded`: строка нового имени = `NOT APPLIED`, исключённое из YAML admitted имя = `REMOVED FROM MANIFEST / RETAINED`. Нечитаемый файл — отдельный blocker; при уже привязанном scope можно показать сохранённый read-only record «manifest invalid» без новой авторизации и без fallback к другому пути. Не усыновлять старые Compose или standalone VM.
4. **Выбор:** по умолчанию только `./bewray.yaml`, не искать по родителям. Scope определяется каноническим путём как сейчас, при наличии соседних проектов TUI не меняет его сам. Машина = `ProjectId + MachineName` либо standalone/run ID в другом enum scope. `Generation` (запись lifecycle), `AttemptId` (конкретный старт), `DiskId` (остаётся при возобновлении), `OperationId` (вызванное действие) — разные типы. Обновление/сортировка/фильтр не передвигают фокус с одного ID на другой. Смена attempt сбрасывает устаревшие выводы и открытые подтверждения, но сохраняет выбор той же машины по MachineId. Если она исчезла, показать «selection removed», а не автоматически нацелиться на соседнюю. Короткие ID только display, не аргумент мутации и не доказательство. Перенос пути — явная операция будущего, сейчас сначала разбираться со старым owner.
5. **История:** desired/revision — VCS и digest, admitted — атомарное приватное состояние, действия — проектный ограниченный append/journal в scope. U2 проецирует уже доказуемые записи, историю событий W0 начинает с новых наблюдений/квитанций; не дорисовывает «с какой секунды загрузилось» из mtime. События: `operation_id`, `MachineId`, `attempt_id?`, `seq` (порядок в одном журнале), `observed_at`, `event_type`, `reason_code`, `source`, `result`. Фиксация lifecycle событий только из writer событий, чтения/TUI/`plan` не пишут event journal. Ротация bounded, наружу только redacted данные. Audit и stop/purge receipts принадлежат lifecycle и не ротируются UI. Никакой histories для argv/env/секретов; export поддержки — позже с отдельным preview.

## 5. Что считать наблюдением и как остановить безопасно

Критерий `ready` не выводится из PID, статуса VMM или записи прежней попытки. В detail показываем чекпоинты с временем, источником и причиной; не рисуем «загрузка 80%». Раздельные шкалы: admission (можно/почему отказ), ownership (доказано/нет/невозможно проверить), runtime (факт сейчас), readiness (сигнал), permissions (что разрешено). [Kubernetes Pod Conditions](https://kubernetes.io/docs/concepts/workloads/pods/pod-condition/) — ориентир для причины и привязки наблюдения к ревизии, без переноса API Kubernetes.

| Чекпоинт | Засчитываемый практический сигнал | Чего сигнал не доказывает |
|---|---|---|
| Admit → image verified | Admission принял нормализованный VZ subset; прочитанные kernel/rootfs bytes совпали с digest, проверена совместимость закреплённого runner/helper. Plan показывает предварительный verdict, отдельное recheck внутри apply. | Даже совпавший digest не гарантирует старт или неизменность исходников после preview. |
| Disk ready | Для Create доказана новая private disk binding; для Resume подтверждены тот же `DiskId`, owner и завершение прежней попытки. Источник — runtime record/receipt из W0-A. | Существование файла или совпадение имени не доказывают, что он наш или подключён к активной попытке. |
| VMM started | Проверенный provider callback/probe, связанный с owner/generation/attempt. VZ callbacks: `VMEngine.swift:258–272,420–434`. Отдельный helper bind сообщает «socket armed». | PID/socket/код запуска не доказывают, что ядро загрузилось. Если provider callback лишь в свободном тексте без binding — unknown. |
| Kernel observed | Опциональное событие от привязанного boot/serial источника с распознанным сигналом старта ядра. Диагностика, не криптографическая аттестация. | Не выводить из старого лога, attach console, handshake или запуска VMM; без источника «unknown / not observed». Это не blocker для agent-ready. |
| Agent ready | Свежий результат согласования v2/FLUSH_ROOT по узкому каналу точного attempt. При допущенном exec требуется EXEC2. `waiting_for_agent / capability_missing / malformed_peer / timed_out / binding_unconfirmed` различаются. | Признак `running` и handshake не доказывают, что приложение готово. В старом статусе `running` даже при malformed reply (`vmicro/crates/vmicro/src/main.rs:2204–2221`). |
| App ready | W1+: отдельно настроенный поддерживаемый probe со своей политикой/сроком/определением успеха. | В W0 только agent, `app: not_configured`. Никакого фонового shell/HTTP check или авторазрешения сети. |

**Достоверность и время.** Стадии: `not_started/waiting/observed/unknown/unsupported/failed`; последнее событие остаётся в истории, текущее наблюдение может быть `stale`. Три признака: источник существует, привязан к попытке и свеж. Чужой attempt отбрасывается; старый sample той же попытки можно показать как last known с возрастом, без actionable-флага. JSON время UTC RFC 3339 / возраст ms; для свежести и дедлайнов monotonic clock внутри процесса. W0: после 2 интервалов без обновления (по умолчанию 6 s, либо меньший явный срок) UI метит `stale`; неизвестный wall clock не даёт принять результат за свежий. Для `waiting 2.1s` таймер от наблюдаемого начала ожидания, без обещания сколько осталось.

**Следующее безопасное действие:** «Image mismatch → проверь локальный образ; см. `project plan`», «VMM started, agent unreachable → `project logs builder`, не запускать второй VMM», «Kernel unknown; Agent ready → детали загрузки недоступны, управляющий канал готов», «Ownership unknown / no action taken → `project doctor builder`, диск оставлен», «Stopped; flush confirmed; disk retained → можно применить проект снова после проверок». «Нет файлов» ≠ «удалено», «процесс не ответил» ≠ «подтверждённо остановлен».

### План, применение, остановка, удаление

- **Preview/revalidation.** PlanReport содержит `intent` (apply/stop/destroy), версию алгоритма, scope, manifest revision, упорядоченные точные цели и нормализованные действия, pinned inputs, доказанные binding tuple/состояния и capability verdicts. `plan_id` — fingerprint этих полей, без timestamps, локализованных строк и секретов. Нельзя использовать short ID или клиентский файл плана как полномочие. Если preflight не доказал безопасность, `plan_id: null` и blockers. U2 может показать preview до готовности применять по ID, кнопка тогда недоступна.
- **Apply** в U3 с `--expect-plan` и из TUI: перечитать и переоценить под защитой проекта **до** первого эффекта, сравнить canonical scope/desired/plan/lease и пин реально используемых bytes. Не держать lock, пока оператор читает диалог. При изменении `plan_out_of_date`, новое рассмотрение; не исполнять пересчитанное автоматически. В W0 нет замены и удаления при apply. Отличать create/resume/admit rules/keep/recover, новое permission видно отдельной строкой.
- **Stop** показывает какие guest/attempt будут остановлены, какой flush требуется, какой диск остаётся. После проверки scope/owner/attempt требовать итог от lifecycle, не возврат signal или исчезновение socket. `--force` = ручной legacy skip flush, может потерять buffered writes, не bypass owner. TUI не повторяет с force. Unknown/invalid/foreign/stale proof блокирует signal/dial к неподтверждённому runtime, unlink и release резерва. `Missing` и `Unknown` остаются разными; только доменный verified absence с нужной квитанцией позволяет соответствующий переход. Ошибка после отправки = «результат неизвестен», не «ничего не сделано».
- **Destroy** preview перечисляет scoped writable disks, что останется (manifest, base image, cache, logs), размер лишь если измерен (`physical bytes` ≠ виртуальный размер). Не stop-ит автоматически и блокирует unknown owner, неподтверждённый stop и незавершённую операцию. `--confirm-plan` и диалог адресуют точный набор; приложение lock + recheck каждого disk/attempt по receipt до эффекта. Повтор по записи удаления, не по исчезновению файла. В TUI короткая фраза с видимым scope и focus на Cancel, не Enter по умолчанию. Смена scope, набора, revision или attempt гасит подтверждение. Новые TUI-mutations ждут gate W0-A2/B/C и точного attempt; до этого только preview/CLI подсказка.
- **Частичный результат:** по машине `applied/kept/stopped/destroyed/blocked/not_attempted/unknown`, operation ID и что сохранено. Первые успешно обработанные машины видны, не пытаться «откатить» ещё удалением. Прекращение ожидания отдельно от подтверждённой отмены или stop receipt. При неизведанном исходе сначала status/doctor, не слепой retry. «No action taken» допустимо, только если эффекта доказуемо не было.

## 6. Вывод, TTY, exit codes и автоматизация

| Режим | stdout | stderr / поведение |
|---|---|---|
| `human` | Один отчёт или итог с ясным scope и сортировкой. Строки `NAME  PHASE  WHY  AGE`. `--watch` в pipe печатает отдельные снимки без cursor control. | Прогресс/предупреждения/краткая ошибка. Никакого prompt при stdin/stdout не TTY. Обычный stdout при pipe не становится сам JSON. |
| `json` | Один UTF-8 JSON документ + LF, без ANSI, заголовка, спиннера или guest stdout. `schema_version` и `kind` в новых rich документах. Доменные ошибки после parse тоже дают одну redacted запись. | Диагностика для оператора, скрипты её не парсят. Usage/Clap до выбора рендера по-прежнему `2` + stderr, пустой stdout. Нет prompt. `--watch`/`--follow` требуют human или ndjson. |
| `ndjson` | Один UTF-8 object + LF, `stream_start`, затем snapshot/item/delta/diagnostic, при штатном завершении/обработанной ошибке `stream_end`. `seq` монотонный в одном потоке; клиент допускает новые event types. | Без перерисовок и prompt. Нет гарантии terminal event при SIGKILL/разрыве. При broken pipe остановить read-only probes, не считать операцию отменённой или откатывать эффект. |
| `exec` raw | Только гостевые stdout bytes. Не обещаем real-time streaming: W0 RPC может буферизовать. | Гостевой stderr bytes; локальные ошибки с фиксированным префиксом. Никакого `-o`, JSON поверх raw или выдачи ошибки запуска за завершение гостя. |
| TUI | Требует TTY stdin+stdout, `TERM=dumb`/CI без терминала: отказ до raw и подсказка `project status -o human` или `-o json`. | Во время захвата сообщения в UI, не поверх экрана через stderr. Restore raw/cursor/alternate на успех, ошибку setup/draw и unwind, в том числе частичный setup. SIGKILL не обещаем пережить. |

**JSON контракт**, отдельный от манифеста и wire schema vmicro. Стабильные enum/code и единицы (snake_case, `*_bytes`/`*_ms`/`*_ticks`), редактируемое human объяснение. Сортировка по имени, при равенстве по ID. Секреты/argv, приватный абсолютный state path, полный process record и необработанный provider stderr не попадают в диагностику. `null` + причина вместо 0 для отсутствующих данных. v1 развивается аддитивно; неизвестный enum в boundary допуска трактуется fail closed. Пример rich status, не ожидаемый вывод существующего бинарника:

```json
{
  "schema_version": 1,
  "kind": "ProjectStatus",
  "outcome": "ok",
  "scope": {"kind": "project", "project_id": "p:example", "manifest_display": "./bewray.yaml"},
  "observed_at": "2026-12-15T12:10:00Z",
  "machines": [{
    "id": "project:p:example:builder", "name": "builder",
    "mode": "micro", "driver": "micro", "provider": "apple_vz",
    "recorded_phase": "starting", "display_phase": "booting",
    "binding": {"status": "verified", "attempt_id": "example-attempt"},
    "conditions": [
      {"type": "kernel", "status": "observed", "source": "boot_console", "age_ms": 2100},
      {"type": "agent", "status": "waiting", "source": "guest_rpc", "reason_code": "guest_not_ready"},
      {"type": "app", "status": "not_configured", "source": null}
    ]
  }],
  "diagnostics": []
}
```

`outcome: ok` значит «отчёт построен», не «гость готов». Для действий `ok/blocked/partial/unknown` с operation ID и per-target result. Коды причин, например `manifest_invalid, runtime_incompatible, ownership_unconfirmed, plan_out_of_date, policy_denied, guest_not_ready, collector_unsupported, deadline_exceeded, partial_operation`. Строгая схема и новые поля — в golden tests. Пример NDJSON; stream sequence и lifecycle journal order — разные счётчики:

```ndjson
{"schema_version":1,"kind":"stream_start","seq":0,"command":"project.apply","operation_id":"op-example"}
{"schema_version":1,"kind":"stage","seq":1,"machine":"builder","event_type":"image_verified","source":"admission"}
{"schema_version":1,"kind":"stream_end","seq":2,"operation_id":"op-example","outcome":"blocked","reason_code":"ownership_unconfirmed"}
```

**Коды выхода.** `0` успешный запрос/подтверждённый эффект, `1` доменный отказ/частичный результат/unknown или нынешний неготовый статус, `2` usage и синтаксический отказ YAML в `project validate` (schema violations = `1`). Сейчас `project status` для пустой/остановленной/готовой записи может вернуть `0`, неправильная phase или наблюдение дают `1` (`lifecycle.rs:825–860`). Rich-режим сохраняет смысл, а готовность читают из conditions. Watch: при штатном завершении итог последнего status; технический отказ самого потока `1`. Для `project plan` blocker = `1`, no-op = `0`. `project stats` `0` если доступен sample, `1` если отказ/unavailable/unsupported. Предложенный `project policy` allow/deny как объяснённое решение оба `0`, error `1`. `project doctor` `0` если отчёт оформлен даже при известных blockers, `1` если его получить нельзя: CI анализирует данные. Ctrl-C в новых watch/follow = прекращение ожидания (`130`, если перехвачен), не стоп VM. Для `blocked/partial/stale` скрипты используют исход, а не новые numeric codes. `q` завершает TUI со штатным `0`.

**Exec отдельно.** Legacy raw exit сохраняется; у vmicro guest `0..125`, `126` protocol, `127` transport, `128` guest/runner deadline, `129` instance absent, `130` cancel. Wrapper watchdog может вернуть `124`, который также может быть exit гостя. Отказ до старта может дать `1`, как и гостевая команда. У standalone SSH собственные статусы OpenSSH, в т.ч. `255`. Новый typed результат: `GuestExit / LocalDeadline / GuestDeadline / Transport / LocalDenied / WaitInterrupted / CancelConfirmed`, происхождение по одному legacy code не угадывать. W0 не обещает `exec cancel ID` и PTY: opcode ≠ приёмка безопасной cancel-операции. После `--` передаётся literal argv, не host shell; legacy piped stdin сохраняется, TTY stdin не становится потоком для vmagent. В новой форме TUI argv по ячейкам, stdin пуст, streams разделены и ограничены. Гостевой shell возможен только при явном выборе и наличии в образе. Целевой deadline один monotonic на scope/lock/alive/prepare/RPC/drain, cleanup отдельно; сейчас `Deadline` создаётся в `remote.rs:165` уже после предпроверок project, до U3 end-to-end не обещаем. Если timeout/Ctrl-C прекратил только local wait, так и сообщить.

**Цвет.** `--no-color` совместимого human/TUI = `--color never`, `--color` в future допускает auto/always/never для human UI. Эти два явных флага взаимоисключающие. Без явного выбора соблюдаем непустой [NO_COLOR](https://no-color.org/), auto не красит pipe. JSON/NDJSON без цвета независимо от флагов; raw exec передаёт байты гостя сам не окрашивая. `>`, `!` и labels дают тот же смысл в monochrome.

## 7. TUI: экраны, действия и клавиатура

**Композиция:** слева цель, справа причина/next action. Только реальный signal; красный цвет не обязан быть доступен. В Inventory заголовок `Inventory / LOCAL / read-only`, группировка `Standalone full`, `Standalone micro`, `Agent runs`; проект открывается только явным путём. Новые экраны Project имеют один header с областью, provider, коротким ID, статусом свежести и общим notice, где он нужен. Нельзя получить кнопку «apply к inventory». Wireframes показывают **цель после U3**, а не уже доступные клавиши; до соответствующего пакета кнопка находится в справке как unavailable, не инициирует операцию.

**Обзор, 92+ столбцов.** Пример веток boot и ownership, где важно показать этап, а не накопление цифр.

```text
 BEWRAY / PROJECT  ./bewray.yaml [p:5d79b2]          macOS arm64 / VZ   2s ago
 2 machines | 1 booting | 1 blocked             [!] No destructive actions
 +----------------------------------+----------------------------------------+
 | NAME      MODE   NOW        AGE  | builder / micro / Linux arm64         |
 | > builder micro  BOOTING    2s   | Kernel observed; waiting for agent     |
 | ! tester  micro  BLOCKED    9s   | Disk retained: d:73c2  Attempt: a:9e31  |
 |                                  | CPU 2 vCPU  Memory 512 MiB [requested]  |
 |                                  | Next: open Boot to see the last event  |
 +----------------------------------+----------------------------------------+
 j/k Move  Enter Details  / Filter  p Plan  r Refresh  ? Help  q Quit
```

Пустой проект отображает либо допущенный valid manifest без применённых машин (`NOT APPLIED` + Plan), либо честную ошибку загрузки/empty state с безопасной подсказкой. Никаких авто-apply, авто-добавления отсутствующих образов и тайного SSH probe. `BLOCKED` поднимаем в summary; стабильная сортировка, выделение остаётся по ID.

**Machine detail / Boot & Events.** Последнее полезное наблюдение сверху, источник и timing раскрываются. При неразобранной консоли поле kernel остаётся `UNKNOWN / not observed`; нижний сценарий не доказательство для каждой ВМ.

```text
 PROJECT p:5d79b2 > builder    BOOTING           attempt a:9e31 | disk d:73c2
 [1 Overview] [2 Boot] [3 Logs] [4 Metrics] [5 Policy]
 12:10:00.005  Image verified     admission       sha256:66f9...
 12:10:00.019  Disk ready         storage proof   existing, retained
 12:10:00.031  VMM started        Apple VZ        callback / bound attempt
 12:10:00.087  Kernel observed    boot console    diagnostic observation
 12:10:02.200  Agent pending      guest RPC       waiting for handshake
               App                not configured in this project
 Last known: VMM started; no agent reply (2.1s) | Next: 3 Logs / r Refresh
```

История группируется по operation/attempt; старый attempt можно читать через явный History UI, нельзя перепутать с текущим. Если источник старого лога смешанный и attempt отсутствует, заголовок `legacy runtime log; attempt unbound`, не использовать для readiness. Все сообщения CLI/TUI из одного структурированного event, включая negative reason; локализовать только display.

**Logs и Metrics.** При наличии источника можно следить за файлами без guest shell. Гостевые и хостовые значения никогда в одной шкале «RAM VM». Смена target чистит предыдущий sparkline и follow.

```text
 builder / Logs    source: runtime (mixed)    attempt: a:9e31    FOLLOW: OFF
 12:10:00 VZ started
 12:10:00 vsock listener armed
 12:10:02 agent handshake pending
 [last 3/80 lines; older lines omitted]  f Follow  PgUp/PgDn Scroll  2 Boot

 builder / Metrics     guest vs host     attempt: a:9e31     2s since sample
 GUEST / agent     [FRESH]        HOST / runtime    [UNSUPPORTED]
 CPU  12.4% (two samples)         CPU  --  collector not offered for VZ
 RAM  312 MiB available           RSS  --  no measured host sample
      / 480 MiB guest total       I/O  --  not collected
 Uptime  03m 16s                  ORCHESTRATOR  apply 2.1s [journal]
 2 Boot  3 Logs  Tab Source  r Refresh   -- means unavailable, never zero
```

Метрики W0: guest CPU busy/total ticks, uptime, mem available/total из collector (проекция `src/metrics.rs`). CPU % только из двух валидных samples того же attempt и источника, с монотонным временем, возрастающими total, `busy_delta <= total_delta`, обработкой counter reset/overflow. Пока пары нет: «waiting for second sample». Guest RAM «total» не `memory_mib` запроса и не RSS host. Host process/VM CPU/RSS, дисковый footprint, network counters и app-level метрики только из отдельного измерителя с идентичностью и единицами, не угадывать. Смена источника меняет название и масштаб. Шкалу CPU гостя не экстраполировать на vCPU allocations. `UNSUPPORTED` (capability нет), `UNREACHABLE` (есть, но не ответил), `STALE [age]`, `ABSENT`, `RECORD_ERROR`, `UNKNOWN` и `not_collected` различимы. `--via-ssh` не делать скрытым fallback. Watch показывает catch-up/truncated при потере данных. Новому query не читать private workspace или argv для статистики.

**Plan / Apply, policy, exec и stop.** `p` всегда preview; подтверждение в отдельной карточке. Policy explain показывает что он проверил, не разрешает прав. Каждая клавиша только для текущего показанного объекта. Ошибки не активируют альтернативную кнопку автоматически.

```text
 Project p:5d79b2 / Apply preview     plan 7c831...   no changes yet
 + builder   Resume retained disk d:73c2   image verified
 ~ tester    Exec deny -> allow (permission change; review YAML)
   Keep source images and project disks. No replacement or pruning.
 [Cancel] [Apply this plan]   expires on evidence change; no lock in dialog

 Project p:5d79b2 / Policy > tester / exec
 Manifest: allow        Last admitted: deny      Effective: DENY
 Reason: pending explicit apply + capability checks | layer: admitted project
 Network: denied/no NIC      Transfer: unsupported      PTY: unsupported
 [Back] [Preview project plan]      No direct "Grant" button.

 Project p:5d79b2 / Exec > builder   attempt a:9e31   policy: ALLOW
 Program  [/bin/uname]   argv [[-m]]  timeout [30 s]   stdin [none]
 Transport: agent EXEC2, no TTY. No host shell. No argv history.
 [Cancel] [Run argv]   stdout [aarch64]  stderr [empty]  Guest exit [0]

 Project p:5d79b2 / Destroy preview  2 stopped bound disks  irreversible
 builder d:73c2   tester d:017e      keep manifest / image / logs
 Type [destroy p:5d79b2] to confirm exact displayed plan.
 [Cancel] [Destroy these 2 disks]    Unknown proof disables this action.
```

У stop отдельная карточка `Stop / Flush required / Retain disk`, никаких стирающих пунктов в ней. В экране exec `Run argv` никогда не фокус по умолчанию; текст аргументов не журналируется и не возвращается в историю palette. До U3 экран Exec показывает только eligibility, policy reason и синтаксис CLI без запуска. Для TUI raw вывод гостя всегда безопасно отображать текстом с визуальным разделением stdout/stderr, скрывать/экранировать управляющие последовательности. Для логов `Follow` переключается без подачи ввода гостю; пропуск строк/байтов явно помечен. `f` — follow **только** внутри Logs/Events, не force. Сессия пишет историю действий и результат без argv/контента guest stdout.

| Клавиши | Результат и ограничения |
|---|---|
| `j/k`, ↑/↓, PgUp/PgDn; `/` | Moves/filter внутри scope; фильтр только отображение, ни один action не означает «все отфильтрованные». Очищение Escape. |
| `Enter`, `Tab`/`Shift+Tab`, `1..5` | Вход в выбранный detail, перевод фокуса/закладки. Enter в списке не exec/stop. Если цель исчезла/привязка изменилась, закрыть подтверждение. |
| `b/l/m/g`, `r` | Boot/Logs/Metrics/Events, повторный read sample. На медленном backend во время refresh «collecting», клавиши не ждут provider. |
| `p`, `s`, `d`, `x` | Plan, stop preview, destroy preview, exec form. Никакой мутации без дополнительного явного выбора и общей доменной проверки. Когда прав/данных нет — вывести reason, не скрыть узкую причину. |
| `f`, `?`, `Esc`, `q` | Follow в Logs/Events; короткая контекстная справка; назад/отмена формы; выход из наблюдения. Не трактовать уход со страницы как отмену гостя. |
| Ctrl-C, `:` | В modal сначала отмена его ввода; активный guest/operation: предложение продолжить просмотр или прекратить ожидание с честным исходом и Operation ID, если это поддержано. Не обещать detached lifecycle без supervisor. `:` в целевом inventory/project только типизированная palette с перечисленными действиями, не произвольная строка для запуска CLI/host shell. |

**Маленький терминал и ввод.** Цель: 92×24+ split view, 60–91 столбец single-pane с tabbar, 40–59×12+ компактная одна колонка; менее 40×12 — безопасный экран «увеличьте терминал, q выйти» и никакого скрытого подтверждения. Использовать ширину ячейки, а не длину bytes/chars, grapheme-safe truncate/scroll; без обрезания предупреждения или ключевой части scope. Для plain tmux/SSH terminal не менять tmux options, не делать side effects из guard. `--no-color` не отменяет навигацию и marker `>`. Mouse optional, полный доступ с клавиатуры; на несколько строк ключи доступны через `?`. Batch escaping и локализованные строки не занимают непредсказуемую ширину в confirmation, nowrap для action ID, полный path в отдельном scrollable field. Нет авто-copy/OSC-подстановок из guest log.

```text
 BEWRAY Project p:5d79b2  [2s]
 > builder  BOOTING
   Kernel seen; wait for agent
 ! tester   BLOCKED
   Ownership unknown; disk kept
 [Enter] Details  [?] Keys  q Quit
```

## 8. Rust seam: один application API, два адаптера

Зависимости по `AGENTS.md`: `cli → commands → application/domain (через src/api.rs) → backends`. `cli.rs` только Clap + syntactic flags. `src/commands/project.rs` нормализует ввод, адаптер выводит `Write`, `src/commands/tui.rs` или проектный view получает те же reports. Новые `src/application/{mod,project}.rs` crate-private, не обещаем внешнего Rust ABI. Начать с извлечения текущей project query; lifecycle хранение/admission остаются существующими под тем же защитным слоем. Не превращать `lifecycle.rs` в место для TUI render. Provider seam уже в `api::observe_project_run_detail`, `api::vm_guest_stats`, `backends/micro.rs` и vmicro контрактах. Проводник в provider может вызывать закреплённый `vmicro` или другой native adapter; запрет shell-out относится к пути **TUI → CLI vmcrate**, а не к выполнению поставщика за typed seam.

```rust
// Проектируемый эскиз, не продуктовый патч. Идентификаторы opaque newtypes.
enum Scope {
    Project { id: ProjectId, manifest: CanonicalManifestPath },
    Inventory { state: StateScopeId },
}

struct MachineKey { project: ProjectId, name: MachineName }
struct RunKey { machine: MachineKey, generation: Generation, attempt: AttemptId }
enum Binding { Verified(RunKey), Missing, Invalid(ReasonCode), Unknown(ReasonCode) }
enum Observation<T> {
    Fresh { run: RunKey, source: ObservationSource, observed_at: UtcInstant, value: T },
    Stale { run: RunKey, source: ObservationSource, age_ms: u64, last_known: T },
    Unknown(ReasonCode),
    Unavailable(ReasonCode),
    Unsupported(ReasonCode),
}

trait ProjectQueries {
    fn status(&self, request: StatusQuery) -> Result<ProjectReport, Diagnostic>;
    fn plan(&self, request: PlanQuery) -> Result<PlanReport, Diagnostic>;
    fn logs(&self, request: LogQuery) -> Result<LogTail, Diagnostic>;
    fn stats(&self, request: StatsQuery) -> Result<StatsReport, Diagnostic>;
    fn explain_policy(&self, request: PolicyQuery) -> Result<PolicyDecision, Diagnostic>;
}

trait ProjectActions {
    fn apply(&self, request: ApplyRequest, observer: &mut dyn OperationObserver) -> OperationReport;
    fn stop(&self, request: StopRequest, observer: &mut dyn OperationObserver) -> OperationReport;
    fn destroy(&self, request: ConfirmedDestroy, observer: &mut dyn OperationObserver) -> OperationReport;
    fn exec(&self, request: ExecRequest, io: &mut dyn GuestIo) -> ExecOutcome;
}
```

`MachineKey` — стабильная цель и route. `RunKey` — proof boundary и ключ samples; no attempt → никакого `Verified` из generation. Report: desired/admitted, conditions, actions availability/diagnostics, typed error и metadata. `ActionAvailability::Disabled(reason)` — **display only**. Authorize при submit из одной службы, отдельно от shape/snapshot; `ConfirmedDestroy` несёт именно выбранный PlanId, но не является привилегией. `ExecRequest` принимает scoped target, expected attempt, argv, deadline; raw IO и TUI capture реализуют `GuestIo` по-разному. CLI rich render не сериализует `anyhow::Error` (причины нормализуются на входе). PolicyDecision объясняет effective decision по тому же правилу, что и runtime, а UI не выводит allow из bool-флага манифеста.

**Проекция и loop.** `app::update(model, message) → effects` чистая; `view(model, width, height)` чистая раскладка; `TerminalSurface` отображает клетки/текст и получает клавиши. Worker принимает только typed requests/replies с `scope + machine + expected attempt + request_seq`. Для безопасных local-only фактов отсутствие attempt допустимо; live guest sample без bind unusable. Worker сбрасывает reply если scope/выбор/attempt/новейший запрос поменялись. После повторного check не «переименовывать» sample в новый attempt. Revalidation умеет получить bound proof независимо от TUI. [Ratatui TEA](https://ratatui.rs/concepts/application-patterns/the-elm-architecture/) — модель событий, **не** зависимость в W0: Cargo содержит [crossterm 0.29](https://docs.rs/crossterm/0.29.0/crossterm/terminal/index.html). Существующие guard/workers переиспользовать как идеи и тесты, исправив rollback при частичном enter. Пересмотреть Ratatui отдельным PR только если нужна надёжная cell-width/layout, терминальные snapshots и cost меньший, чем поддержка собственного renderer; не обвязывать domain его типами.

**Ограничения перерисовки и проб.** Базовый tick 3 s, не запускать полное наблюдение на каждое нажатие. Bounded pool проекта (начать с 2 worker slots, один pending refresh coalesced; выбранная строка приоритетна), queue capped, две независимые категории: data refresh и эффекты lifecycle. Медленная или зависшая safe probe с дедлайном не блокирует клавиши, quit и другие строки; отображаем partial snapshot. Цель acceptance в fake стенде: обработка keyboard event без ожидания worker и health-check cache (p95 <100 ms на референсном Mac при контролируемом фейке, записать параметры), render 10–20 fps max при изменениях, максимум один outstanding metric request выбранного run. `r` coalesce, не span N parallel probes. `Esc/q` не join-ят read-only work синхронно. Для незавершённых мутаций независимый outcome/receipt, окно TUI не источник истины. Python/Rust PTY тест терминала только там, где есть безопасный узкий вход; fake state без privileged setup и без реальных гостевых RPC.


## 9. Порядок реализации, приёмка и handoff

U1–U3 — части **W0-B** для интерфейса. `U1` не зависит от готовности lifecycle для мутаций: отсутствующее доказательство рисуем unknown. Новые actions не подключать до exact-attempt provider contract W0-A1/A2, W0-B binding и release gate W0-C ([blueprint: пакеты](vmicro-firecracker-implementation.md#10-пакеты-исполнителей-и-порядок-мержа)). Если уже начата работа по тем же файлам, сначала договориться о точке интеграции; не вести два пересекающихся патча одновременно.

| Пакет | Единственная цель и границы | Done и остановка |
|---|---|---|
| **U1-A: shared read model (первым)** | `vmcrate/src/application/{mod,project}.rs` (новые), `src/lib.rs` (регистрация), короткая связка из `src/commands/project/lifecycle.rs`, `tests/project_observation_ux.rs`. MachineKey/RunKey, Binding, sample freshness, read-only ProjectReport. Инъекции fake registry/provider/clock, переиспользовать из `api.rs` без правки runtime-контракта. | Unit/fixture чистого projection, same MachineKey при reorder, attempt mismatch/отсутствие остаются unknown, отсутствие state/log/lock после чтения. Без новых флагов, TUI/keymap, filesystem схемы и provider/permissions. Если API не даёт доказательства attempt, отразить blocker, а не маппить generation в attempt. |
| **U1-B: project CLI report** | После A: `vmcrate/src/cli.rs`, `src/commands/project.rs`, `src/commands/project/{lifecycle,format}.rs`, `tests/project_cli_ux.rs` и точные golden fixtures. Только `status [M] -o human/json` и `stats M -o human/json`; не трогать exec/apply/stop/destroy. | Legacy без флага неизменен, bare project stats прежний JSON и exit. Доказаны parse/TTY/no-ANSI/streams/unknown, путь к шаблону из demo docs. Без изменений exit map legacy и схемы state. |
| **U1-C: project TUI read-only** | После A/B: `vmcrate/src/commands/project/{lifecycle,dashboard}.rs`, `tests/project_tui_ux.rs`, снимки `tests/fixtures/project_ux/`. Crossterm, экраны Summary/Detail, переключение на уже доступные raw tail и guest stats через общие query; tabs unavailable по источникам. | Двухколоночный/узкий/no-color snapshots, живые клавиши при заблокированной fake probe, refresh по `r`, stable selection и восстановление TTY. Ни отправки commands, ни нового dependency, ни изменения верхнего Inventory в U1. |
| **U2: диагностика и вход** | После U1, отдельные последовательные патчи: init/validate/schema, plan/doctor/policy explain, наблюдатели/logs/events/metrics watch, явно `tui -f`. `vmcrate/src/project.rs` только parser/schema surfaces, `application/project.rs` и `commands/project/`, `cli.rs`, согласованные тесты и docs. Структурные lifecycle events после проектирования sink; вначале имеющиеся доказуемые события. | История не изобретена; формат/limits/streams пройдены. Нет runtime writes в preview или query, нет auto-fix, CLI/TUI причины совпадают. Пользователь может пройти read-only сценарий при недоступном провайдере, видя unsupported. |
| **U3: безопасные действия** | После proof+release gates, отдельное ревью `application/project.rs`, `commands/project/`, `commands/remote.rs` и `src/api.rs`, scoped tests. Shared preflight/apply/stop/destroy/exec, точные PlanId, confirmation/revalidate, per-target outcomes, typed exec sink. | Отказ и stale plan не порождают эффектов, ошибку/partial не отображаем как success. Старый CLI сохраняется, TUI без force/unsafe fallback. Если контракт receipt/retry/cancel не подтверждён, оставить кнопку недоступной. |
| **U4/later: Inventory и расширения** | После сравнения feedback: `src/commands/tui.rs` и inventory typed read router, заменить старую `:` форму на типизированную palette, сохранить `tui --vm` как legacy inventory routing. В U1 текущий Inventory оставляем нетронутым; целевой TUI больше нигде не вызывает self CLI. Хостовые collectors, app probes, полноценный guest PTY, snapshots, full-VM project admissions, standalone `vm` namespace — независимые решения после совместимости и нативных доказательств, не один PR. | Только конкретные backend capabilities, без новых разрешений. Test help usability: операторы находят list/info/stop без `vm` namespace; менять namespace лишь при доказанной проблеме. |

**Тесты с данными-заглушками, не живые негативные эксперименты.**

1. **Domain/unit/property.** Машина с одним именем в разных проектах и отдельная standalone запись не пересекаются. Поздний/чужой/stale reply не заменяет текущий. `Verified` требует exact attempt, `Unknown≠Missing`, no-op нельзя синтезировать из отсутствующих доказательств. Ни runtime `running`, ни старый marker, ни «подключён socket» не дают Ready без guest gates. CPU sample reset/overflow/out-of-order/source switch → null/unknown, не всплеск. Правила `manifest deny + admitted allow`, `manifest allow + admitted deny`, unsupported и parsed invalid лишены права exec.
2. **Golden CLI.** Запуск обычного бинарника через `CARGO_BIN_EXE_vmcrate` и fake state/runner, не только тестирование helper. Снимки текущего `--help`, legacy `project validate FILE --json` и `project stats M`, табы legacy status. Новые: `status M -o json` one document с UTF-8/LF, no ANSI, code/outcome, `--watch -o json` usage reject, runtime invalid/partial result на no-TTY, фильтр exact name, output truncation, проект и inventory не попадают в один scope по cwd. Красные причины в JSON детерминированны, а безопасные help hints не включают приватный путь или секрет.
3. **Shared authority/zero effects.** Fake provider/clock/file store с журналом calls: `validate` не вызывает provider и не создаёт state; `plan/status/stats` не делают write/spawn/signal/unlink/release, допускают только доказуемые для конкретного запроса observation probes. Fake clock/state tick между preview и commit: mismatch → 0 новых эффектов. Unknown/invalid → не идти к необоснованному guest dial, не добавлять force. Ожидаемый `stop confirmed → сохранить disk ID` и отказ между несколькими машинами с точным отчётом completed/pending. Эти тесты не имитируют реальное нарушение, проверяют API-инварианты на типизированных состояниях.
4. **TUI snapshots и PTY.** Pure screen model: 120×30, 80×24, 40×12 и ниже минимума, ANSI off, utf8/широкие символы, scopes, resize, empty/blocked/stale states, фокус/масштаб и клип предупреждений. Fake reply появляется после смены target и не применён; таймер, ручной refresh и busy/no new probes. PTY на shim: `q/Esc/Ctrl-C`, падение draw и ошибка второй стадии enter восстанавливают tty; кнопка preview меняет страницу, не lifecycle. После add/remove строки selection определяется ID. Raw output/diagnostics не меняют терминал при обработке данных из fake provider.
5. **Exec и streams.** Unit/fake guest stub для literal argv с пробелами, ведущим дефисом и обычными Unicode-символами, stdin bytes, distinct stdout/stderr, capped output и штатный guest 0/1/7/124. Deadline spent in preflight/transport/drain, transport vs guest exit, cancel requested vs confirmed. Нет live terminal payloads и отключения политики. STREAM/PTY/cancel отделить до отдельного native gate.
6. **Platform/release.** W0 UX тесты не используют реальный KVM, Hyper-V, VZ или SSH, локальная матрица fake/cross-check. Ведущий отдельно повторяет **обычный** двухмашинный smoke точного pinned чистого VZ bundle после новых действий: validate/plan, запуск, отказ по policy, read-only status/PTY dashboard, exec/guest metrics, stop/flush и сохранение на повторном старте, destroy preview/итог и пустые owned runtime/disk slots в свежем scratch. Ничего не обещать по сбоям питания, публичному распространению или другой платформе по этому smoke.

```sh
# Исполнитель, корень vmcrate, подготовленный toolchain/cache; не live gate
cargo fmt --all -- --check
cargo clippy --locked --offline --all-targets -- -D warnings
env -u VMCRATE_E2E cargo test --locked --offline
cargo check --locked --offline --target x86_64-pc-windows-msvc --all-targets
# После соответствующего пакета, новые целевые tests (файлы перечислены в таблице)
cargo test --locked --offline --test project_observation_ux
cargo test --locked --offline --test project_cli_ux
cargo test --locked --offline --test project_tui_ux
```

Не устанавливать отсутствующий target/dependency без решения ведущего: «не проверено по такой-то причине» лучше ложного статуса. Для работы только по U1-A обязательна его одна новая suite, не требовать будущие файлы. Cross-check подтверждает build, не поведение. Приёмка task: Блокер виден без цвета; unknown не превращается в free slot; все разные outcomes видны, когда VM нет, она грузится или не готов агент; выбор по ID; stderr/JSON и TTY соблюдены; ни одна операция TUI не обходит тот же API.

## 10. Подтверждённая база и пределы отчёта

| Область | Текущая реализация и ссылки | Чего этот дизайн не подтверждает |
|---|---|---|
| CLI | [`src/cli.rs:312,330–386,585–667`](../../src/cli.rs#L585), [project validate dispatch](../../src/commands/project.rs#L12), [`main.rs:13–49`](../../src/main.rs#L13). Проверен доступный `target/debug/vmcrate project --help` и leaf help для validate/stats/stop/exec/tui; отдельный `project validate dist/native-beta/demo/bewray.yaml --json` ответил `{"machines":2,"valid":true,"violations":[]}`, exit 0; заданный ещё не существовавший state dir не создан. `tests/project_beta.rs:10–19` содержит тест отсутствия Compose entry point. | Старый бинарник помогает проверить текущий UX, но не доказывает совпадение с любым артефактом и не проверяет проектируемые команды. Показывать отдельно compile/shim/live. |
| Project scope, proof | [`lifecycle.rs:34–73,107–179`](../../src/commands/project/lifecycle.rs#L34), [admission и plan](../../src/commands/project/lifecycle.rs#L210), [apply/Ready checks](../../src/commands/project/lifecycle.rs#L419), [stop/destroy](../../src/commands/project/lifecycle.rs#L675), [exec/stats/logs](../../src/commands/project/lifecycle.rs#L862). Нынешний detail observer принимает owner/generation и совместимый lease fallback (`backends/micro.rs:959–1021`), а показанный `vmicro status` payload не несёт attempt (vmicro `main.rs:2180–2257`). Exec ещё отдельно сверяет project/instance markers; версия не тождественна bound host observation. | Не считать текущее `running` точным подтверждением нужного attempt для нового UI. U1 не «чинит» lifecycle и не сигналит. Не гарантируем W0-A stop/destroy/lease gate. |
| TUI и метрики | [Standalone guard/workers](../../src/commands/tui.rs#L370); [self-CLI legacy palette](../../src/commands/tui.rs#L1195). Проектный экран ещё по числовому индексу; надпись `r refresh` есть, key handler без `r`; state probe синхронный на видимых строках ([`lifecycle.rs:986–1086`](../../src/commands/project/lifecycle.rs#L986)). [Метрики](../../src/metrics.rs#L6) — typed guest status и ticks; [SSH только явно](../../src/api.rs#L193). [Локальный broker inspector](../../src/commands/policy.rs#L27) не выдаёт новых прав. | Старые `stats` и TUI не доказывают host telemetry, live proof повторно не проводили. Наличие raw guest log не даёт boot stage именно новой попытки. |
| Apple Silicon VZ micro | Нативный проект допускается только macOS aarch64 ([gate](../../src/api.rs#L101)) с подходящим signed helper и Linux/arm64. [Локальный smoke из предыдущего приёмочного ревью](native-beta-acceptance-astra.md#подтверждено): две временные VM, deny, exec/stats/TUI, данные после штатного restart, teardown. PTY TUI использовал **терминал хоста**, не PTY guest exec. | Не доказывает аварийный recovery, новые предложенные флаги, публичный чистый release или поддержку любых Linux ARM64 образов. Текущий [native beta doc](../native-beta.md) верно не называет disabled CI live stage доказательством для иного артефакта. |
| Standalone full | [Матрица](../support-matrix.md#host--backend--guest--gui--mode-matrix): на Tart/macOS есть прежний живой lifecycle Linux guest smoke, функции SSH/managed network/mount отдельно проверять. Vetu/Linux и full Hyper-V/Windows — реализация/shims на указанном срезе. GUI/pinned SSH только там, где есть доказуемый capability. | Full VM `mode=full` и micro `mode=micro` не взаимозаменяемы; Windows/ Linux host compilation не означает запуск, macOS-гость в micro не обещан. Старые строки Compose в support docs не публичный парсер. |
| Другие micro providers | Firecracker/KVM Linux и Hyper-V Windows/OpenVMM — отдельные этапы и доказательства в [ADR 0014](../adr/0014-firecracker-microvm-parity.md). Не выводить «доступно в Project» из наличия кода, probe или target check. | Нет новой platform admission, native smoke, снапшотов или guest GUI из этого документа. |

**Короткие первоисточники по UX:** [kubectl scope и output](https://kubernetes.io/docs/reference/kubectl/), [Kubernetes readiness conditions](https://kubernetes.io/docs/concepts/workloads/pods/pod-condition/), [Terraform plan](https://developer.hashicorp.com/terraform/cli/commands/plan) и [машинные сообщения](https://developer.hashicorp.com/terraform/internals/machine-readable-ui), [Docker exec flags](https://docs.docker.com/reference/cli/docker/container/exec/) — раздельность interactive и PTY, без заявления что Bewray уже имеет их; [Crossterm 0.29](https://docs.rs/crossterm/0.29.0/crossterm/terminal/index.html), [Ratatui: model-update-view](https://ratatui.rs/concepts/application-patterns/the-elm-architecture/), [NO_COLOR](https://no-color.org/). Это образцы конкретных решений, не требования совместимости.

## 11. Готовый текст для ZCode UI или CLI

Откройте обычную сессию ZCode в общем каталоге Bewray и передайте текст ниже. Флаги запуска ZCode не предполагаются. Передавать один пакет, начать с U1-A. Этот prompt не запускает ни ZCode, ни гостя.

```text
Работай в /Users/zvladimir/Dev/Infra/bewray, код этой работы только vmcrate.
Прочитай vmcrate/AGENTS.md (для чтения sibling контрактов также vmicro/AGENTS.md),
vmcrate/docs/plan/bewray-cli-tui-design.md, vmcrate/docs/adr/0013-declarative-machine-lifecycle.md,
vmcrate/docs/plan/vmicro-firecracker-implementation.md (W0-B) и фактические точки
вызова. Возьми у ведущего снимок грязного дерева/занятых файлов. Не запускай
Git, если AGENTS запрещает. Не перезаписывай уже существующие изменения.

Сделай ТОЛЬКО U1-A: внутренний report для read-only status проекта и безопасное
сопоставление MachineKey/AttemptId, общий для будущих CLI/TUI. One source of
truth: recorded, observed, binding, freshness, capability/diagnostics. Никакой
новой готовности, если observer не даёт exact attempt. Missing и Unknown
разные. На fake registry/clock/provider проверь not applied, ready fixture,
unknown proof и stale/late sample; для read-only запросов ноль mutations.

Разрешённые пути U1-A: vmcrate/src/application/mod.rs,
vmcrate/src/application/project.rs, vmcrate/src/lib.rs,
vmcrate/src/commands/project/lifecycle.rs (узкая адаптация status read seam), и
vmcrate/tests/project_observation_ux.rs. Сначала выясни что уже есть, извлеки
существующее решение, не реализуй ещё один lifecycle или парсер. Если seam
требует изменения API/provider/схемы, останови только этот шаг, назови точный
блокер и предложи следующий малый патч; не подставляй default allow/false empty.

Не трогай vmicro, Cargo/lock, policy defaults, flags/exit codes, lifecycle
mutation, release scripts, Compose, сеть, хостовый shell, работающие VM,
пользовательские диски и файлы вне списка. Не меняй установки/зависимости,
не коммить, не пушь. Не запускай живой smoke, VMCRATE_E2E или guest workload.
Тесты только fake/unit/fixture; начинай с обычной точки входа где безопасно,
не делай воспроизведений уязвимостей и сетевых запросов из гостя.

Сдай патч, таблицу "сейчас -> стало", тесты и точные команды/результаты,
что не проверил. Используй подготовленный toolchain/cache: fmt, строгий
locked offline Clippy, targeted project_observation_ux и workspace gate без
VMCRATE_E2E; указать cross-check отдельно. Не снимай gates если target нет.
По готовности ведущий назначает U1-B/U1-C последовательно при пересечении файлов;
не начинай их сам в том же checkout. Нет подтверждённого proof/receipt
контракта — изменения на действиях остаются закрыты, можно продолжать read-only.
```
