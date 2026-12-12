# Встраивание `procs-core`

Практический сценарий для VPN- или прокси-клиента: пикер приложений, сохранённое правило и строки `PROCESS-NAME` / `PROCESS-PATH` для ядра. Справочник типов — [API.md](API.md).

## 1. Что библиотека делает и чего не делает

| Кто | Что делает |
|---|---|
| `procs-core` | Снимок приложений, список PID, иконки, сериализуемый `RuleSpec` |
| Ядро (mihomo/miray) | Само сопоставляет сокет с PID (`FindProcessName`) и применяет `PROCESS-NAME` / `PROCESS-PATH` |
| Клиент | Хранит правило и включает его: TUN, cgroup, WFP |

Библиотека выбирает приложение и готовит матчеры. Она не открывает TUN, не переносит процесс в cgroup и не ставит фильтр WFP. Эти три шага остаются в клиенте. Сопоставление «сокет → PID → имя процесса» остаётся в ядре: `procs` не подменяет `FindProcessName`.

## 2. Зависимость Cargo

Правила входят в обычную сборку `procs-core`. Отдельной feature для них нет. Минимальная версия Rust библиотеки — 1.75.

Локальный checkout:

```toml
[dependencies]
procs-core = { path = "../procs/crates/procs-core" }
serde_json = "1"
```

Git после слияния контракта в `main` (до слияния укажите ветку, в которой уже есть `RuleSpec`):

```toml
[dependencies]
procs-core = { git = "https://github.com/rityak/procs", branch = "main" }
serde_json = "1"
```

`serde_json` нужен клиенту, чтобы записать правило. Сама библиотека зависит от `serde` и уже выводит `Serialize` / `Deserialize`.

Feature `control` выключена по умолчанию (`default = []`). Она добавляет `terminate_process`. Пикеру и экспорту правил она не нужна. Включайте её только если клиент сам завершает процессы:

```toml
procs-core = { path = "../procs/crates/procs-core", features = ["control"] }
```

## 3. Сценарий пикера

Один `ProcsMonitor` живёт всё время работы пикера. Повторный `snapshot` на том же мониторе сохраняет базовую линию CPU и кэш иконок. `snapshot` принимает `&mut self`: общий доступ из нескольких задач синхронизирует клиент.

```rust
let mut monitor = ProcsMonitor::new();
let snapshot = monitor.snapshot(SnapshotOptions::picker())?;

for app in &snapshot.apps {
    // В строке пикера: имя, стабильный id, PID группы, ключ иконки.
    println!(
        "{}  id={}  pids={:?}  icon={:?}",
        app.name, app.id, app.pids, app.icon_key
    );
    if let Some(key) = &app.icon_key {
        let icon = monitor.get_icon(key)?;
        // Ok(None) — иконки нет. Это не ошибка снимка.
        let _ = icon;
    }
}
```

Для пикера берите `SnapshotOptions::picker()`: только GUI-группы, с процессами внутри (пути хелперов попадают в правило), без телеметрии и без полностью системных групп, группировка `App`.

`SnapshotOptions::fast()` — тот же список GUI, но `include_processes: false` и системные группы остаются. `pids` и представительский `exe_path` заполнены, путей хелперов нет, и в матчеры попадёт только основной exe. Фоновые не-GUI программы оба пресета скрывают; чтобы показать их, выставьте `include_background = true`. `include_stats` для списка правил не нужен: первый снимок со статистикой ждёт около 100 мс ради базовой линии CPU.

## 4. Клик по приложению

Группа уже есть в снимке. Для правила на всё приложение:

```rust
let rule = rule_spec_from_group(&group, RuleScope::App);
let json = serde_json::to_string_pretty(&rule).expect("RuleSpec serializes");
```

`durable_id` равен `group.id` — его кладут в конфиг клиента. `display_name` равен `group.name` — его показывают в UI. `schema_version` равен `1`; другое значение клиент не должен читать как эту форму. `include_future_members` для `RuleScope::App` равен `true`: когда позже появится снимок с тем же `id`, правило собирают заново и подменяют матчеры. Библиотека сохранённый JSON сама не переписывает.

`RuleScope` только помечает сохранённое правило и не перегруппировывает снимок. Состав группы задаёт `SnapshotOptions.grouping`: `App` (по умолчанию), `ProcessTree` или `Exact`. `RuleScope::ProcessTree` и `RuleScope::Exact` ставят `include_future_members` в `false`. Для правила на одну сессию сначала снимите процессы в `ProcessTree` или `Exact`, затем передайте тот же смысл в `rule_spec_from_group`.

Порядок `matchers`:

1. Идентичность, если поле заполнено: desktop id, Flatpak id, AUMID, bundle id.
2. `ExePath`: сначала `group.exe_path`, затем остальные уникальные пути процессов, отсортированные по строке пути.
3. `ExeName`: имя файла каждого такого пути, по алфавиту. Суффикс `.exe` на Windows сохраняется (`chrome.exe`).
4. `PathPrefix`: каталог-родитель каждого exe, по алфавиту.

Одинаковые матчеры не повторяются. Пустой путь и пустая строка идентичности пропускаются. Пути с `\` сравниваются без учёта регистра ASCII, поэтому `C:\App\app.exe` и `c:\app\app.exe` не дают двух копий одного и того же пути. Имена файлов с таких путей тоже схлопываются без учёта регистра: из `C:\App\Chrome.exe` и `C:\Other\chrome.exe` в матчере остаётся одно имя, взятое из уже сохранённого пути.

`PathPrefix` не строится для корня (`/` или `C:\`) и для общих каталогов бинарников: `/usr/bin`, `/usr/local/bin`, `/bin`, `/sbin`, `/usr/sbin`, `/opt/homebrew/bin`, `/run`, `C:\Windows`, `C:\Windows\System32`, `C:\Windows\SysWOW64`, а также для любого каталога, последний компонент которого — `bin` или `sbin` (без учёта регистра). Каталоги установки остаются: `/usr/lib/firefox`, `/opt/google/chrome`, `/Applications/Google Chrome.app/Contents/MacOS`, `C:\Program Files\Google\Chrome\Application`. У `/usr/bin/curl` будет путь и имя `curl`, без префикса `/usr/bin`.

Ядро в этом контракте получает полный путь и имя файла. Идентичность и каталог установки остаются в JSON: по ним клиент узнаёт приложение на следующем снимке. Политику (какое исходящее соединение выбрать) дописывает клиент, это не часть `RuleSpec`.

```rust
fn core_process_rules(matchers: &[procs_core::ProcessMatcher]) -> Vec<String> {
    use procs_core::ProcessMatcher;

    matchers
        .iter()
        .filter_map(|matcher| match matcher {
            ProcessMatcher::ExePath(path) => Some(format!("PROCESS-PATH,{}", path.display())),
            ProcessMatcher::ExeName(name) => Some(format!("PROCESS-NAME,{name}")),
            ProcessMatcher::PathPrefix(_)
            | ProcessMatcher::DesktopId(_)
            | ProcessMatcher::FlatpakId(_)
            | ProcessMatcher::Aumid(_)
            | ProcessMatcher::BundleId(_) => None,
        })
        .collect()
}
```

Для Firefox из снимка с desktop id и Flatpak id строки ядра выглядят так: `PROCESS-PATH,/usr/lib/firefox/firefox` и `PROCESS-NAME,firefox`. Рядом в JSON лежат `desktop_id`, `flatpak_id` и `path_prefix` `/usr/lib/firefox`.

Пример целиком — в [API.md](API.md), секция `RuleSpec`.

## 5. Клик по одному PID

Клик по приложению в режиме `App` не требует обхода PPID. `group.pids` уже содержит всех членов группы, включая хелперы, которые не являются прямыми детьми окна.

Дерево по PPID отдаёт `process_tree(root_pid)`: полный снимок в режиме `Exact` и узел с потомками, дети отсортированы по PID. Группу одного дерева или одного PID берут из снимка, а не собирают вручную:

```rust
let mut tree_options = SnapshotOptions::full();
tree_options.grouping = procs_core::GroupingMode::ProcessTree;
let session = monitor
    .group_for_pid(pid, tree_options)?
    .expect("pid is in the snapshot");
let rule = rule_spec_from_group(&session, RuleScope::ProcessTree);

let mut one_options = SnapshotOptions::full();
one_options.grouping = procs_core::GroupingMode::Exact;
let one = monitor
    .group_for_pid(pid, one_options)?
    .expect("pid is in the snapshot");
let exact = rule_spec_from_group(&one, RuleScope::Exact);
```

`include_future_members` у этих правил `false`. `id` группы в `ProcessTree` — `pidtree:{pid}:{started_at_ms}`, в `Exact` — `pid:{pid}`, а не путь exe.

`process_details(pid)` читает один процесс и не возвращает ни `AppGroup`, ни `RuleSpec`. `RuleScope::Exact`, переданный вместе с группой режима `App`, не выкидывает чужие пути: матчеры опишут всю переданную группу. Ограничение одинаковых бинарников — в разделе 9.

## 6. Обновления

Монитор для серии снимков не создают заново: история CPU и кэш иконок живут в нём.

`watch` забирает монитор по значению. Иконки после этого грузят копией `IconLoader`, взятой до запуска:

```rust
let icons = monitor.icon_loader();
let icon_key = group.icon_key.clone();
let stream = monitor.watch(options, std::time::Duration::from_secs(1));
while let Ok(update) = stream.recv() {
    let update = update?;
    println!("{}", update.snapshot.apps.len());
}
if let Some(key) = icon_key.as_deref() {
    let _ = icons.get_icon(key)?;
}
```

`watch` сам включает `include_processes`. Первое событие — полный снимок без дельт. Минимальный интервал — 100 мс. Остановка — `stop()` или drop потока. Подробности канала, `recv_timeout` и формата `ProcessChange` — в [API.md](API.md).

При `include_future_members == true` после очередного снимка найдите группу с тем же `id` и снова вызовите `rule_spec_from_group`. Так в правило попадут новые exe той же установки. Для `Exact` и `ProcessTree` флаг равен `false`: сохранённый набор путей не расширяют членами, которых в нём не было.

## 7. Платформы

Сбор процессов реализован на Linux, Windows и macOS. На остальных ОС `snapshot` и `process_details` возвращают `ProcsError::Platform`.

На macOS идентичность — bundle id внешнего `.app`. Вложенные helper получают тот же id. Оболочка и интерпретатор остаются отдельной группой и не наследуют bundle id. `Info.plist` читается как XML; бинарный plist не разбирается. Ключ иконки `macos:bundle:{id}` выдаётся, пиксели `.icns` пока `Ok(None)`. Системные вызовы провайдера на Linux не исполняются. `rule_spec_from_group` кладёт `bundle_id` в матчер `BundleId`.

Идентичность в матчерах:

| Платформа | Откуда | `kind` |
|---|---|---|
| Linux | `desktop_id`, `flatpak_id` | `desktop_id`, `flatpak_id` |
| Windows | `app_user_model_id` | `aumid` |
| macOS | `bundle_id` | `bundle_id` |

## 8. Минимальный пример

Снимок, поиск группы по имени, `rule_spec_from_group`. Строки для ядра — функция `core_process_rules` из раздела 4. `serde_json` — зависимость клиента. Имя в `find` сравнивается без учёта регистра ASCII; на Linux у Firefox в снимке обычно `Firefox`.

```rust
use procs_core::{rule_spec_from_group, ProcsMonitor, RuleScope, SnapshotOptions};

fn main() -> procs_core::Result<()> {
    let mut monitor = ProcsMonitor::new();
    let snapshot = monitor.snapshot(SnapshotOptions::picker())?;
    let group = snapshot
        .apps
        .iter()
        .find(|group| group.name.eq_ignore_ascii_case("firefox"))
        .expect("Firefox is running");

    if let Some(key) = &group.icon_key {
        let _icon = monitor.get_icon(key)?;
    }

    // durable_id — ключ правила в конфиге, display_name — подпись в UI.
    let rule = rule_spec_from_group(group, RuleScope::App);
    println!(
        "{} ({}) pids={:?} future={}",
        rule.display_name, rule.durable_id, group.pids, rule.include_future_members
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&rule).expect("RuleSpec serializes")
    );
    Ok(())
}
```

## 9. Ограничения

В режиме `App` процессы без desktop id, Flatpak id, AUMID или bundle id склеиваются по пути exe. Все `/usr/bin/bash` оказываются в одной `AppGroup`, и её `id` — сам путь `/usr/bin/bash`. Правило такой группы описывает бинарь, а не одну сессию.

`GroupingMode::ProcessTree` разделяет независимые деревья: у каждой группы свой `id` вида `pidtree:{pid}:{started_at_ms}`. `GroupingMode::Exact` даёт одну группу на PID (`pid:{pid}`). Снимок с нужным режимом и `rule_spec_from_group` с тем же `RuleScope` — в разделе 5. `RuleScope` сам снимок не перегруппировывает.

Даже точечная группа с одним `/usr/bin/bash` даёт `PROCESS-PATH,/usr/bin/bash` и `PROCESS-NAME,bash`. Ядро матчит путь и имя, не PID, поэтому два процесса с тем же exe для таких строк неразличимы. `Exact` фиксирует, что клиент не подхватывает будущих членов; он не превращает матчер в фильтр по одному PID.
