# ADR 0013: Нативный декларативный проект Bewray

Статус: принято для локальной беты на Apple Silicon. Версионированный формат
— `bewray.yaml` (`bewray.dev/v1alpha1` — the former API group, renamed to
`veltile.dev/v1alpha1` in the release candidate (ADR-0015); `kind: Project`).
Публичный Compose CLI
убран без периода совместимости. Поддерживаемый сценарий: `project plan`,
`apply`, `status`, `exec`, `stats`, `tui`, `logs`, `stop` и
`destroy --confirm`. Подробности: [Native projects beta](../native-beta.md).
Примечание (release-кандидат): профиль full/tart теперь заявлен как
поддерживаемый — поверхность кандидата зафиксирована в ADR-0015.
Amended 2026-12-20 in the release candidate: the API group and the document
schemas are `veltile.dev/*`; see ADR-0015.

- Project принадлежит каноническому пути manifest и имеет своё пространство
  состояния; не усыновляет прежние записи Compose или одиночные ВМ.
- Machine хранит допущенную спецификацию и диск. MachineRun идентифицируется
  владельцем и новым поколением каждого запуска.
- План читается без записи. Применение проверяет образ и привязку под
  блокировкой перед изменением состояния. Смена машины требует явного
  stop/destroy; ограничение exec можно обновить без перезапуска.
- Остановка подтверждает flush гостевого диска, если оператор явно не выбрал
  `--force`. Неизвестная привязка не разрешает подмену или удаление.
- Контракты Tart, Hyper-V, Firecracker, TTL и планирование на нескольких хостах
  не считаются готовыми по результату VZ-проверки.

## Первоисточники

- [Kubernetes controllers](https://kubernetes.io/docs/concepts/architecture/controller/), [владение по UID](https://kubernetes.io/docs/concepts/overview/working-with-objects/owners-dependents/), [finalizers](https://kubernetes.io/docs/concepts/overview/working-with-objects/finalizers/).
- [KubeVirt VM/VMI](https://kubevirt.io/user-guide/architecture/architecture/), [runStrategy](https://kubevirt.io/user-guide/compute/run_strategies/).
- [Nomad: evaluation, allocation и проверка плана](https://developer.hashicorp.com/nomad/docs/concepts/scheduling/how-scheduling-works).
- [Incus: изоляция конфигурации и ресурсов проекта](https://linuxcontainers.org/incus/docs/main/explanation/projects/).

