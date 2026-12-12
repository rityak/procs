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
let mut options = SnapshotOptions::fast();
options.include_processes = true;
options.include_system = false;
let snapshot = monitor.snapshot(options)?;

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

`SnapshotOptions::fast()` сейчас означает: только GUI-группы, без телеметрии, `include_processes: false`, системные группы остаются (`include_system: true`). Поле `processes` при этом пустое. `pids` и представительский `exe_path` заполнены, путей вспомогательных процессов нет. Для правила нужен снимок с `include_processes: true`, иначе в матчеры попадёт только основной exe.

Типичный набор для пикера: взять `fast()`, выставить `include_processes = true` и `include_system = false`. Фоновые не-GUI программы `fast()` скрывает; чтобы показать их, выставьте `include_background = true`. `include_stats` для списка правил не нужен: первый снимок со статистикой ждёт около 100 мс ради базовой линии CPU.

Параллельный PR добавляет пресет `SnapshotOptions::picker()`. В этой ветке метода нет, флаги задаются явно.

## 4. Клик по приложению

Группа уже есть в снимке. Для правила на всё приложение:

```rust
let rule = rule_spec_from_group(&group, RuleScope::App);
let json = serde_json::to_string_pretty(&rule).expect("RuleSpec serializes");
```

`durable_id` равен `group.id` — его кладут в конфиг клиента. `display_name` равен `group.name` — его показывают в UI. `schema_version` равен `1`; другое значение клиент не должен читать как эту форму. `include_future_members` для `RuleScope::App` равен `true`: когда позже появится снимок с тем же `id`, правило собирают заново и подменяют матчеры. Библиотека сохранённый JSON сама не переписывает.

`RuleScope::ProcessTree` и `RuleScope::Exact` тоже можно записать уже сейчас. Они ставят `include_future_members` в `false` и сохраняются в поле `scope`. На состав снимка они не влияют: группировку по-прежнему делает текущий алгоритм.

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

Клик по приложению не требует обхода PPID. `group.pids` уже содержит всех членов группы, включая хелперы, которые не являются прямыми детьми окна.

Дерево по PPID сейчас строится только в GUI-демо (`examples/demo`). Библиотечного `process_tree` в этой ветке нет. Он придёт со следующим PR; до этого вызывать такой метод нельзя.

Пока метода нет, точечное правило собирается из группы одного процесса и `RuleScope::Exact`. `include_future_members` будет `false`. Функция ниже — код клиента, не метод библиотеки. Ей нужен снимок с `include_processes: true`: без `processes` в группе есть только список PID и представительский exe.

```rust
fn rule_for_one_pid(group: &procs_core::AppGroup, pid: u32) -> Option<procs_core::RuleSpec> {
    let process = group.processes.iter().find(|process| process.pid == pid)?;
    let mut one = group.clone();
    one.id = format!("pid:{pid}");
    one.name = process.name.clone();
    one.exe_path.clone_from(&process.exe_path);
    one.pids = vec![pid];
    one.processes = vec![process.clone()];
    Some(procs_core::rule_spec_from_group(&one, procs_core::RuleScope::Exact))
}
```

`process_details(pid)` читает один процесс и не возвращает ни `AppGroup`, ни `RuleSpec`. Собрать группу из его полей клиент может сам.

`RuleScope::Exact` помечает правило и не выкидывает чужие пути из переданной группы. Если передать слипшуюся группу целиком, матчеры опишут всю группу. Ограничение одинаковых бинарников — в разделе 9.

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

Сбор процессов реализован на Linux и Windows.

На macOS `snapshot` и `process_details` в этой ветке возвращают `ProcsError::Platform` (провайдера ещё нет; то же сообщение получает любая ОС кроме Linux и Windows). Контракт правила macOS уже принимает: у `PlatformMeta::Macos` есть `bundle_id`, а `rule_spec_from_group` кладёт его в матчер `BundleId`. Провайдер из соседнего PR сможет заполнить это поле без смены `RuleSpec`. Собрать правило из вручную заполненной группы с `PlatformMeta::Macos` можно на любой ОС; живой снимок macOS эта ветка не отдаёт.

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
    // fast() не кладёт процессы в группу. Правилу нужны пути хелперов.
    let mut options = SnapshotOptions::fast();
    options.include_processes = true;
    options.include_system = false;

    let snapshot = monitor.snapshot(options)?;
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

Текущая группировка без desktop id, Flatpak id, AUMID или bundle id склеивает независимые процессы с одним и тем же исполняемым файлом. Все `/usr/bin/bash` оказываются в одной `AppGroup`, и её `id` — сам путь `/usr/bin/bash`. Правило такой группы описывает бинарь, а не одну сессию.

Для точечного правила на один PID соберите группу из этого процесса и передайте `RuleScope::Exact` (раздел 5). `include_future_members` будет `false`. Это не включает новый режим снимка.

`GroupingMode::ProcessTree` из следующего PR как раз разделяет независимые деревья одного бинаря. В этой ветке типа нет: `SnapshotOptions` его не принимает, и вызов такого API не соберётся. `RuleScope::ProcessTree` — только метка сохранённого правила, она снимок не перегруппировывает.

Даже точечная группа с одним `/usr/bin/bash` даёт `PROCESS-PATH,/usr/bin/bash` и `PROCESS-NAME,bash`. Ядро матчит путь и имя, не PID, поэтому два процесса с тем же exe для таких строк неразличимы. `Exact` фиксирует, что клиент не подхватывает будущих членов; он не превращает матчер в фильтр по одному PID.
