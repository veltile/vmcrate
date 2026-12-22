# vmcrate

<p align="center"><img src="docs/assets/kraken.png" alt="Маскот vmcrate — кракен" width="160"></p>

**vmcrate управляет декларативными VM-проектами для безопасной работы ИИ-агентов.**
Проект — это один манифест `apiVersion: veltile.dev/v1alpha1`, `kind: Project`,
в котором перечислены нужные машины. Одна командная поверхность управляет всем:

```
vmcrate project <validate|plan|apply|status|exec|stats|tui|logs|stop|destroy>
```

> [English version](README.md) · [Вики пользователя](wiki/README.md) · [Оглавление документации](docs/README.md)

[Кандидат 0.2.0-rc.2](docs/releases/0.2.0-rc.2.md) сохраняет интерфейс проектов версии 0.1.1. Прежний императивный
менеджер VM и его команды (`create`, `start`, `rm`, `compose`, `run`, `init`, …),
режим GUI-десктопа, хост-маунты, секреты, OAuth, песочницы, Sandboxfile, а также
драйвер vetu удалены; история релизов живёт в Git. Hyper-V — не драйвер проекта:
код его адаптера остаётся в дереве, недостижимый из поставляемой поверхности,
для будущей работы над Windows.

## Что даёт проект

- **Декларируйте машины, а не скрипты.** Манифест задаёт каждой машине режим, драйвер,
  пиннированный образ, ресурсы и политику. `project apply` запускает ровно то, что
  манифест допустил, в порядке `dependsOn` (машины, не зависящие друг от друга,
  стартуют в порядке имён) — без неявных подмен и без усыновления чужих VM.
- **Запрещено по умолчанию.** Машина не может ничего делать с хостом, пока манифест
  явно это не разрешит. `policy.exec: allow` — единственное, что открывает
  `project exec`; всё остальное — передача файлов на хост, TTY, гостевая сеть —
  в этом релизе запрещено или отклоняется.
- **Типизированные результаты.** Каждая команда завершается одним из
  документированных ниже кодов выхода и умеет печатать один версионированный
  JSON-документ вместо текста.
- **Статичное планирование.** `project plan` показывает, что сделает apply, не обращаясь
  к провайдеру, не пиша состояние и ничего не скачивая.

## Требования

| Профиль | Хост | Среда исполнения | Гость |
|---|---|---|---|
| `macos/arm64 full/tart` | Mac на Apple Silicon | [Tart](https://tart.run) 2.42.x | Linux arm64 |
| `macos/arm64 micro/micro` | Mac на Apple Silicon | пиннированный бинарник `vmicro` (Apple Virtualization) | Linux arm64 |
| `linux/arm64 micro/micro` | Linux-хост на arm64 | пиннированный бинарник `vmicro` (Firecracker/KVM) | Linux arm64 |

Всё остальное — хосты Windows, хосты x86-64, `vetu`, Hyper-V (не драйвер проекта),
любая другая пара
режим/драйвер — отклоняется типизированным `unsupported` (код выхода 3). Гости —
только Linux arm64. Поля `mode` и `driver` обязательны явно для каждой машины;
ничего не подставляется по умолчанию.

Драйвер `micro` использует отдельный пиннированный бинарник `vmicro`: укажите его
в `VMCRATE_MICRO_BIN`, а при желании — ожидаемый SHA-256 в `VMCRATE_MICRO_SHA256`,
тогда каждый запуск бинарника проверяется перед исполнением. Подробности — в
[контракте vmicro](docs/micro/contract.md).

## Установка предварительной версии ARM64

Выберите нужный тег на [странице релизов](https://github.com/veltile/vmcrate/releases).
Пока у RC.2 нет опубликованных файлов, кандидат доступен только в исходниках.
Для RC.2 скачайте архив для **хоста**, файл `SHA256SUMS` и уведомления о лицензиях своей платформы:

- macOS на Apple Silicon: `veltile-macos-arm64-0.2.0-rc.2-host-only.tar.xz`
- Linux ARM64: `veltile-linux-arm64-0.2.0-rc.2-host-only.tar.gz`

Положите архив и суммы в новую папку. Пример для macOS:

```sh
archive=veltile-macos-arm64-0.2.0-rc.2-host-only.tar.xz
awk -v name="$archive" '$2 == name { print; found=1 } END { if (!found) exit 1 }' SHA256SUMS > selected.sha256 &&
  shasum -a 256 -c selected.sha256 &&
  tar -xf "$archive"
```

Внутри распакованной папки `bin/vmcrate --version` показывает версию, не запуская
ВМ. Выбор движка и macOS helper описан в `INSTALL.md` в релизе. Ядро, гостевая
файловая система, Tart, Firecracker и jailer в архив не входят. В файле
`ACCEPTANCE.json` на странице конкретного тега перечислены проверенные бинарники,
гость и хост. Старый тест во вложенном KVM не подтверждает ни RC.2, ни запуск на
физическом Linux. Результаты по платформам приведены в [матрице поддержки](docs/support-matrix.md).

## Быстрый старт — полная VM на macOS (Tart)

Для существующего проекта сохраните исходный путь манифеста. Передавайте его через `-f` (для `validate` — позиционным аргументом). Перенос файла меняет идентификатор проекта. Имена уже зарегистрированных ВМ Tart сохраняются.

Сохраните как `veltile.yaml`:

```yaml
apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: dev
    mode: full
    driver: tart
    image: ghcr.io/cirruslabs/ubuntu
    imageDigest: sha256:9e9d40768b0ebc54a2f63077bfd248c69c9f9bf0246539aa3d8668f5d0b35723
    resources:
      cpu: 2
      memory_mib: 2048
    policy:
      exec: { mode: allow }
```

Имя репозитория не несёт тега; пин — поле `imageDigest`, и это должен быть дайджест,
который вы реально допускаете. `project apply` ничего не скачивает: сначала сами
положите пиннированную ссылку в локальный кеш Tart.

```bash
tart pull ghcr.io/cirruslabs/ubuntu@sha256:9e9d40768b0ebc54a2f63077bfd248c69c9f9bf0246539aa3d8668f5d0b35723
```

Затем запустите проект:

```bash
vmcrate project validate veltile.yaml
vmcrate project plan -f veltile.yaml
vmcrate project apply -f veltile.yaml
vmcrate project status -f veltile.yaml
vmcrate project exec -f veltile.yaml dev -- uname -m
vmcrate project stats -f veltile.yaml dev
vmcrate project stop -f veltile.yaml
```

`stop` сохраняет диск. Для Tart доступны первый `apply` и штатный `stop`.
Повторный `apply` оставляет работающую Tart VM без изменений только при точном
совпадении идентификатора процесса. Возобновление остановленной Tart VM и её
удаление запрещены как в CLI, так и в TUI. Проект не принимает под управление
и не удаляет ВМ по имени. Чтобы разрешить сеть, добавьте
`network: { mode: allow }` в профиле Tart: трафик гостя пойдёт через общую NAT-сеть Tart.

## Быстрый старт — microVM (macOS или Linux на arm64)

Микромашина работает из локального бандла образа — каталога с файлами `vmlinux`
и `rootfs.ext4` — пиннированного по дайджесту. Путь разрешается относительно каталога
манифеста.

```yaml
apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: sandbox
    mode: micro
    driver: micro
    image: images/micro-linux-arm64
    imageDigest: sha256:04cbad81b6c9f7b5608c8aeecddff57a3a836601169405847dc90f9aa03d6e3f
    resources:
      cpu: 1
      memory_mib: 512
    policy:
      exec: { mode: allow }
```

```bash
vmcrate project validate veltile.yaml
vmcrate project apply -f veltile.yaml
vmcrate project exec -f veltile.yaml sandbox -- /path/to/program
```

`imageDigest` в этом примере — иллюстрация; замените его дайджестом того бандла,
который вы реально запускаете. У vmcrate нет команды, вычисляющей дайджест бандла:
микробандлы публикуются content-addressed средствами vmicro
(`vmicro image add` / `vmicro image resolve`, см.
[контракт vmicro](docs/micro/contract.md)), поэтому берите дайджест у производителя
бандла или из записи о его публикации. У микромашины нет сетевого устройства;
`network: { mode: allow }` для неё отклоняется.

## Команды

| Команда | Действие |
|---|---|
| `vmcrate project validate FILE` | Проверить манифест по схеме; без провайдера и без записи состояния. |
| `vmcrate project plan` | Показать действия, которые выполнил бы локальный apply. Статичен по контракту. |
| `vmcrate project apply` | Запустить допущенные машины в порядке `dependsOn`; машины, не зависящие друг от друга, стартуют в порядке имён. |
| `vmcrate project status` | Наблюдаемое состояние машин проекта. |
| `vmcrate project exec MACHINE -- ARGV…` | Выполнить argv внутри допущенного гостя. Без shell-интерполяции. |
| `vmcrate project stats MACHINE` | Метрики гостевого агента одной машины. |
| `vmcrate project tui` | Живая панель состояния и гостевых метрик; `p` открывает тот же план, что CLI, без изменений; `a` показывает действия Apply, `s` готовит штатную остановку, `d` показывает удаление остановленных microVM. Подтверждение Apply/Stop — `y`, удаления — заглавная `Y`. Неоднозначные запуски не восстанавливаются автоматически. Клавиша `e` открывает ввод аргументов в виде массива JSON (например, `["/usr/bin/true"]`), после чего Exec для выбранного запуска требует явного подтверждения. Клавиша `l` открывает те же логи, что и CLI, с ограничением чтения и без изменений. Переключатель метрик (клавиша `m`) показывает ту же гостевую выборку, что `project stats`, для проверенного запуска выбранной машины. |
| `vmcrate project logs MACHINE` | Ограниченный хвост провайдерского лога одной машины. |
| `vmcrate project stop` | Остановить машины этого проекта; диски сохраняются. |
| `vmcrate project destroy` | Показать диски остановленных microVM; с `--confirm` удалить их после проверки владения. Для Tart команда недоступна. |

`plan`, `apply`, `status`, `exec`, `stats`, `tui`, `logs`, `stop` и `destroy` принимают
`-f FILE` (по умолчанию `veltile.yaml`). `exec` принимает `--timeout N` (секунды, 1–300,
по умолчанию 30) перед `--`. Глобальные флаги: `-v`/`-vv` поднимают уровень логов
на stderr, `-q` заглушает их. `validate`, `plan`, `status`, `exec` и `stats` принимают
`-o human` (явный текст) или `-o json`; `apply`, `stop`, `destroy`, `logs` и `tui`
не принимают `-o`.

## Вывод: строки или один JSON-документ

Без `-o json` команды печатают для терминала строки с табуляцией: `plan` — строки
`машина<TAB>действие`, `status` — `машина<TAB>runtime<TAB>фаза`, `validate` — одну
строку-вердикт или по строке `поле: код (слой)` на нарушение. Исключение — `stats`:
по умолчанию он печатает тот же JSON-документ `veltile.dev/stats/v1`, что и с `-o json`;
только `-o human` выводит выборку строками `имя<TAB>значение`.

С `-o json` на stdout попадает ровно один версионированный документ:

| Документ | Кто печатает |
|---|---|
| `veltile.dev/validate/v1` | `validate -o json` |
| `veltile.dev/plan/v1` | `plan -o json` |
| `veltile.dev/status/v1` | `status -o json` |
| `veltile.dev/exec/v1` | `exec -o json` |
| `veltile.dev/stats/v1` | `stats` (по умолчанию и с `-o json`) |
| `veltile.dev/error/v1` | любая команда, падающая под `-o json`, и `stats` всегда, когда его вывод не `human` (включая режим по умолчанию) |

## Коды выхода

| Код | Значение |
|---|---|
| 0 | Успех. Для `status`/`stats`: каждая допущенная машина в подтверждённом устойчивом состоянии. |
| 1 | Неверная спецификация, неизвестная машина или отказ до первого эффекта. Для `status`/`stats` также: машина не в подтверждённом устойчивом состоянии (в строках вывода видно, какая именно). |
| 2 | Ошибка использования командной строки. |
| 3 | Неподдерживается: кортеж (хост, режим, драйвер, цель) — не заявленный профиль. |
| 4 | Отказано политикой проекта. |
| 5 | Занято: проектный лок держит другой cooperating-процесс; ничего не произошло. |
| 6 | Таймаут или неопределённость: эффект мог произойти, исход неизвестен. |
| 7 | Сбой провайдера, о котором сообщил рантайм. |
| 200 | Только `exec` без `-o json`: сбой управляющего слоя. |
| иной | Только `exec`: собственный код выхода гостевой команды. |

## Лимиты ресурсов

Допуск требует 1–8 vCPU и 256–8192 МиБ ОЗУ на машину и не более 8 vCPU / 8192 МиБ
на проект суммарно. Опущенные значения по умолчанию — 1 vCPU и 512 МиБ. Поля
манифеста `profile`, `ttl` и `disk_gb` этим релизом отклоняются, как и `routes`
(ни один рантайм их не обслуживает) и любые разрешения `policy.transfer`/`policy.tty`.

Неудавшийся старт бывает двух видов, и выход из них разный; документ о
восстановлении различает их по выводу status: [docs/recovery.md](docs/recovery.md).

## Модель безопасности

- Запрещено по умолчанию: машина без явного `policy.exec: { mode: allow }` недоступна
  для `project exec`; `policy.network` выдаётся только профилю Tart.
- Проект владеет только созданными им машинами. VM в Tart называются
  `veltile-p<хеш проекта>-<машина>`, и никакая команда не усыновляет, не останавливает
  и не удаляет ничего сверх этого — обычная VM, чьё имя совпало с именем машины,
  никогда не адресуется.
- Состояние проекта лежит в каталоге состояния vmcrate в области, ключёванной
  каноническим путём манифеста. Обновление с прежнего релиза не трогает и не
  усыновляет старые VM, диски и состояние; автоматической конвертации нет.
- `plan` ничего не пишет и не обращается к провайдеру; `apply` перед первым эффектом
  заново проверяет весь допуск под проектным локом, поэтому манифест, изменившийся
  между `plan` и `apply`, проходит допуск заново, а не принимается на веру.

## Статус проверок

| Профиль | Что подтверждено и чего ещё нет |
|---|---|
| \`macos/arm64 full/tart\` | Исторический живой прогон: первый Apply, гостевые Exec/Stats и штатный Stop. Возобновление остановленной ВМ и Destroy сейчас намеренно не допускаются; сквозной прогон финального кандидата не подтверждён. |
| \`macos/arm64 micro/micro\` | Полный живой цикл Apple VZ через CLI/TUI на точном предыдущем host-only артефакте: гостевые Exec/Stats, сохранение данных после Resume, штатный Stop и удаление тестового диска. Это не подтверждает более позднюю сборку. |
| \`linux/arm64 micro/micro\` | Два цикла на вложенном Firecracker/KVM с root-контроллером и jailer, проверены метрики TUI и удаление только собственного тестового диска в исправленном стенде direct VZ. Нативный Linux, rootless и x86-64 не проверены. |
| \`macos/arm64 full/utm\` | Экспериментальный импорт остановленной ВМ и точный статус провайдера. Нет Apply/Start, гостевых Exec/Stats, штатного Stop или Destroy. |
| Хосты Windows и x86-64 | Не заявлены. CI на Windows не проверяет Hyper-V. |

Точные ревизии и границы проверок: [матрица поддержки](docs/support-matrix.md),
[E2E-рецепт](docs/e2e.md) и [заметки о релизе](docs/releases/0.1.1.md).
Маршруты между гостями пока не реализованы.

## Разработка

```bash
set -o pipefail
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked --all-targets --no-fail-fast 2>&1 | tee test-log.txt
python3 -I scripts/check-test-inventory.py tests/inventory.txt < test-log.txt
cargo check --locked --all-targets --target x86_64-pc-windows-msvc
python3 -I scripts/check-docs.py
```

Это локальный гейт, который должно проходить каждое изменение; каждая строка объяснена в
[CONTRIBUTING.md](CONTRIBUTING.md). CI ([.github/workflows/ci.yml](.github/workflows/ci.yml))
запускает все его строки, кроме Windows-кросс-проверки (она остаётся только локальной), и
добавляет: clippy и `cargo check` для кросс-целей Linux `aarch64-unknown-linux-musl` и
`x86_64-unknown-linux-gnu`, тесты генератора SBOM, вторую полную тестовую строку с
inventory-проверкой на ubuntu, rustdoc с `-D warnings`, `cargo deny check advisories`
и `typos`.

Тесты используют фиктивные бинарники провайдеров и временные каталоги состояния;
ни один тест не запускает настоящую VM. SBOM и отчёты о сторонних лицензиях
собираются офлайн через `scripts/sbom.py` и `scripts/check-licenses.sh` —
см. [docs/sbom.md](docs/sbom.md).

## Лицензия

Распространяется под MIT OR Apache-2.0, как заявлено в `Cargo.toml`; полные
тексты — в [LICENSE-MIT](LICENSE-MIT) и [LICENSE-APACHE](LICENSE-APACHE).
