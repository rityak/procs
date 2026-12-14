# API `procs-core`

`procs` превращает процессы ОС в приложения: сгруппированный снимок содержит PID, единый путь к исполняемому файлу, имя, GUI-признак, необязательную телеметрию и отложенную иконку. Поддерживаются Linux, Windows 10/11 и macOS.

## Архитектура

**Unified Core** — `AppSnapshot`, `AppGroup`, `ProcessInfo`, `ProcessStats`, `GroupStats`, `SnapshotOptions` и `IconData`. Эти типы одинаковы на поддерживаемых ОС, сериализуются через Serde и не требуют `cfg` в прикладном коде.

**Platform Edge** — поле `AppGroup.platform: PlatformMeta`. `PlatformMeta::Linux` содержит cgroup, desktop ID, Flatpak ID и UID; `PlatformMeta::Windows` — AUMID, PE-метаданные, session ID и UWP-признак; `PlatformMeta::Macos` — bundle id внешнего `.app`. Платформенные Win32/`/proc`/libproc типы не входят в публичный API.

`ProcsMonitor` владеет платформенным коллектором, историей CPU-замеров и кэшем иконок. Снимок не содержит пиксели иконки: сначала вызывается `snapshot`, затем `get_icon` только для видимых в UI элементов.

## Публичный API

```rust
pub struct ProcsMonitor { /* приватное состояние */ }
#[derive(Clone)]
pub struct IconLoader { /* потокобезопасный кэш иконок */ }

impl ProcsMonitor {
    pub fn new() -> Self;
    pub fn icon_loader(&self) -> IconLoader;
    pub fn snapshot(&mut self, options: SnapshotOptions) -> Result<AppSnapshot>;
    pub fn group_for_pid(&mut self, pid: u32, options: SnapshotOptions) -> Result<Option<AppGroup>>;
    pub fn find(&mut self, query: &FindQuery, options: SnapshotOptions) -> Result<Vec<AppGroup>>;
    pub fn process_tree(&mut self, root_pid: u32) -> Result<ProcessTreeNode>;
    pub fn process_details(&mut self, pid: u32) -> Result<ProcessDetails>;
    #[cfg(feature = "control")]
    pub fn terminate_process(&mut self, pid: u32) -> Result<()>;
    pub fn watch(self, options: SnapshotOptions, interval: Duration) -> ProcessStream;
    pub fn get_icon(&mut self, key: &str) -> Result<Option<IconData>>;
    pub fn clear_icon_cache(&mut self);
}

pub fn current_os() -> OsKind;
```

`ProcsMonitor::default()` эквивалентен `new()`. Один монитор следует переиспользовать: это даёт CPU-дельты между снимками и предотвращает повторное чтение иконок. Монитор можно переместить в фоновый поток, но параллельные вызовы требуют внешней синхронизации из-за `&mut self`.

### Параметры снимка

```rust
pub struct SnapshotOptions {
    pub include_background: bool,
    pub include_processes: bool,
    pub include_stats: bool,
    pub include_system: bool,
    pub grouping: GroupingMode,
}
```

- `SnapshotOptions::fast()` и `Default`: только GUI-приложения, без детализации процессов и телеметрии, группировка `App`. Это режим Split Tunneling.
- `SnapshotOptions::full()` включает фоновые процессы, детализацию, телеметрию и системные группы; группировка тоже `App`. Это режим Task Manager.
- `SnapshotOptions::picker()` и поле `grouping` описаны в разделе «Режимы группировки и поиск».
- `include_system = false` удаляет группы с `owner == OwnerKind::System`. Группы `Mixed` сохраняются, поскольку содержат пользовательские процессы; `Unknown` тоже сохраняется. Это не то же самое, что `include_background`: фоновый процесс может принадлежать текущему пользователю, а GUI-процесс — системе.
- `include_background = false` удаляет группы, в которых ни один процесс не признан GUI. Дочерние фоновые процессы GUI-группы сохраняются.
- `include_processes = false` возвращает пустой `processes`, но всегда заполняет `pids`.
- `include_stats = false` возвращает `stats = None` у групп и процессов. При включении первый вызов занимает около 100 мс для получения начальной CPU-дельты. Для новых процессов без предыдущего замера CPU равен нулю.

`GroupStats.cpu_usage_percent` — сумма CPU процессов группы; `memory_rss_bytes` — сумма RSS/Working Set; `process_count` совпадает с `pids.len()`. `ProcessStats` содержит соответствующие значения одного процесса.

## Режимы группировки и поиск

`SnapshotOptions.grouping` выбирает, как процессы складываются в `AppGroup`. В JSON значения — `app`, `process_tree` и `exact`. Если поля `grouping` в JSON нет, serde подставляет `app` (`GroupingMode::default()`, это `App`). `fast()`, `full()`, `picker()` и `SnapshotOptions::default()` тоже ставят `App`.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupingMode {
    #[default]
    App,
    ProcessTree,
    Exact,
}
```

- **App** — текущая группировка приложений (строка «Группировка» в таблице платформ ниже). На Linux это desktop ID, Flatpak, графический scope и затем общий нормализованный путь exe; на Windows — AUMID, затем дерево установщика. На macOS — bundle id внешнего `.app`; оболочка и интерпретатор в эту группу не входят. Ключ fallback строится из пути, поэтому независимые процессы с одним exe и без desktop/bundle id сливаются: два `bash` с `/usr/bin/bash` и разными PID, у обоих `ppid == Some(1)` и без общего desktop ID, попадают в одну группу.
- **ProcessTree** — ключ `pidtree:{pid}:{started_at_ms}` корня цепочки PPID, а не путь exe. Подъём к родителю идёт, только пока родитель есть в снимке и не совпадает с самим процессом, порядок создания не нарушен (`started_at` родителя не позже потомка, если оба известны), родитель не является оболочкой, терминалом или Windows-лаунчером, и идентичность продолжается: тот же нормализованный exe, либо тот же `desktop_id`, `flatpak_id`, `app_user_model_id` или `bundle_id`, либо не-GUI потомок в том же каталоге установки. Иначе узел сам становится якорем. Те же два `bash` остаются двумя группами. Помощники Chrome с общим bundle id или в одном дереве остаются вместе; чужой процесс с другим exe и `ppid` вне этого дерева — отдельно.
- **Exact** — каждый PID в своей группе (`pid:{pid}`).

В режимах `ProcessTree` и `Exact` поле `AppGroup.id` равно этому ключу, а не пути exe. Иначе две группы `bash` оставались бы с одним `id`. В режиме `App` `id` по-прежнему стабильная идентичность приложения (desktop, AUMID, bundle id, путь).

```rust
impl SnapshotOptions {
    pub const fn picker() -> Self {
        Self {
            include_background: false,
            include_processes: true,
            include_stats: false,
            include_system: false,
            grouping: GroupingMode::App,
        }
    }
}
```

`picker()` — снимок для выбора приложения в VPN-интерфейсе: только GUI-группы, со списком процессов (чтобы были видны помощники и командная строка), без телеметрии и без полностью системных групп, группировка `App`.

```rust
pub fn group_for_pid(&mut self, pid: u32, options: SnapshotOptions) -> Result<Option<AppGroup>>;
pub fn find(&mut self, query: &FindQuery, options: SnapshotOptions) -> Result<Vec<AppGroup>>;
pub fn process_tree(&mut self, root_pid: u32) -> Result<ProcessTreeNode>;

pub struct FindQuery {
    pub text: Option<String>,
    pub pid: Option<u32>,
    pub desktop_id: Option<String>,
    pub flatpak_id: Option<String>,
    pub app_user_model_id: Option<String>,
    pub bundle_id: Option<String>,
}

pub struct ProcessTreeNode {
    pub process: ProcessInfo,
    pub children: Vec<ProcessTreeNode>,
}
```

- `group_for_pid` делает один `snapshot(options)` и возвращает группу, в чьих `pids` есть этот PID, либо `Ok(None)`. Фильтры `include_background` и `include_system` применяются раньше поиска, поэтому скрытая группа даёт `None`.
- `find` тоже сначала снимает снимок с переданными `options`, затем оставляет группы, которые удовлетворяют всем заданным (`Some`) полям `FindQuery` одновременно. Пустой запрос (все поля `None`) возвращает все группы этого снимка. `text` ищется без учёта регистра как подстрока имени группы, её `id`, имени процесса, пути exe (группы или процесса) или отдельного элемента `cmdline`. Имена процессов, их пути и `cmdline` берутся из `processes`, поэтому для поиска по командной строке нужен `include_processes` (как в `picker()`). `pid` оставляет группы, содержащие этот PID. Платформенные id сравниваются точно: `desktop_id` и `flatpak_id` — с `PlatformMeta::Linux`, `app_user_model_id` — с `PlatformMeta::Windows`, `bundle_id` — с `PlatformMeta::Macos`. Группа другой ОС не проходит такой фильтр. `text` сами платформенные id не просматривает.
- `process_tree` снимает полный снимок (`SnapshotOptions::full()` с `grouping: Exact`, чтобы в снимке был каждый процесс) и возвращает `ProcessTreeNode` для `root_pid` вместе с потомками по PPID. Предки в узел не входят. Дети каждого узла отсортированы по PID. Родитель вне снимка делает процесс корнем леса; запрос такого PID всё равно возвращает его и его потомков. Циклы и ссылка PPID на себя обрезаются, обход не зацикливается. Если PID нет в снимке, метод возвращает `ProcsError::Platform` с текстом `process {pid} not found`.

### Данные снимка

- `AppSnapshot`: `timestamp_ms` (Unix time в миллисекундах), `os: OsKind`, `apps: Vec<AppGroup>`.
- `AppGroup`: стабильный нормализованный `id`, человекочитаемое `name`, основной `exe_path`, `is_gui`, `owner`, отсортированные `pids`, необязательные `processes`/`stats`, `icon_key` и `platform`.
- `ProcessInfo`: `pid`, `ppid`, имя, путь, аргументы `cmdline`, `owner: ProcessOwner` и необязательные статистики. На Windows без дополнительных привилегированных WMI-запросов `cmdline` содержит доступный путь к образу как первый элемент.
- `OsKind`: `Linux`, `Windows` или `Macos` (в JSON — `linux`/`windows`/`macos`). Сбор данных реализован для Linux, Windows и macOS. На macOS-сборке `OsKind::Macos` больше не даёт автоматический `ProcsError::Platform`. На остальных платформах `snapshot` и `process_details` возвращают `ProcsError::Platform`.
- `IconData`: `Png(Vec<u8>)`, `Rgba { width, height, bytes }` (плотный RGBA, 4 байта на пиксель) или `Svg(Vec<u8>)`.

Все перечисленные типы данных, включая `PlatformMeta`, `LinuxAppMeta`, `WindowsAppMeta`, `MacosAppMeta`, `GroupingMode`, `FindQuery`, `ProcessTreeNode`, `ProcsError` и `SnapshotOptions`, реализуют `Serialize`, `Deserialize`, `Debug` и `Clone`.

### Владельцы и системные процессы

`OwnerKind` принимает значения `CurrentUser`, `OtherUser`, `System`, `Mixed` (только для группы) и `Unknown`. `ProcessOwner` дополнительно содержит `id` и `name`: на Linux это UID и имя из `/etc/passwd`, на Windows — строковый SID и `DOMAIN\\account`. Недоступный токен или исчезнувший процесс дают `Unknown`, а не ошибку всего снимка.

На Linux системными считаются root, UID меньше 1000 и учётные записи с shell `nologin`/`false`; текущий непривилегированный UID — `CurrentUser`. На Windows системными считаются Local System, Local Service и Network Service; остальные SID сравниваются с SID текущего пользователя. Классификация Linux опирается на стандартное соглашение UID, поэтому при нестандартной схеме учётных записей приложение может дополнительно использовать точные `uid`/`name`.

### Детали процесса

`process_details(pid)` читает один процесс по требованию и не сбрасывает историю CPU снимков. При включённом Cargo-флаге `control` доступен `terminate_process(pid)` (по умолчанию отключён, чтобы читающие мониторы не тянули управление процессами); он запрашивает завершение через SIGTERM на Linux и macOS и `TerminateProcess` на Windows и отклоняет системные PID (`<= 1` на Linux и macOS, `<= 4` на Windows). `ProcessDetails` содержит базовый `ProcessInfo`, `started_at_ms`, `state`, накопленные user/kernel CPU в миллисекундах, `DetailedMemory`, `IoStats`, число потоков и открытых дескрипторов (Linux) или handles (Windows), приоритет и дочерние PID. Linux дополнительно возвращает UID, GID, cgroup и nice; Windows — session ID и priority class. Недоступные отдельные поля равны `None`; завершение самого запрошенного процесса возвращает ошибку.

### Потоковые обновления

`watch(self, options, interval)` перемещает монитор в worker thread и возвращает `ProcessStream` с `recv()`, `recv_timeout()`, `try_recv()` и `stop()`. Чтобы продолжать загружать иконки после вызова `watch`, заранее вызовите `monitor.icon_loader()`. Каждый `Result<ProcessUpdate>` содержит полный снимок, `sequence` и отсортированные по PID изменения `ProcessChange::{Added, Updated, Removed}`. `Updated` охватывает изменения stats (с порогом `0.05%` для CPU), владельца и остальных полей `ProcessInfo`. Первое событие — исходный полный снимок без дельт. Для него и последующих событий `include_processes` принудительно включается, поэтому дельты всегда содержат полные данные процесса.

`stop()` и `Drop` немедленно пробуждают поток через `Condvar` и дожидаются его завершения (`join`); уже поставленные в очередь события остаются доступными. Канал ограничен (ёмкость 4 снимка, минимальный интервал 100 мс): при переполнении старый кадр не копится в памяти. Платформенные коллекторы переиспользуют историю CPU, TTL-кэш desktop-файлов/учётных записей/иконок Linux и SID/имён владельцев Windows; иконки не загружаются потоком автоматически.

```rust
use procs_core::{ProcessChange, ProcsMonitor, SnapshotOptions};
use std::time::Duration;

let stream = ProcsMonitor::new().watch(SnapshotOptions::full(), Duration::from_secs(1));
while let Ok(update) = stream.recv() {
    let update = update?;
    println!("snapshot #{}, apps={}", update.sequence, update.snapshot.apps.len());
    for change in update.changes {
        match change {
            ProcessChange::Added { process } => println!("+ {} {}", process.pid, process.name),
            ProcessChange::Updated { process } => println!("~ {} {}", process.pid, process.name),
            ProcessChange::Removed { pid } => println!("- {pid}"),
        }
    }
}
# Ok::<(), procs_core::ProcsError>(())
```

### Ошибки

Публичный псевдоним — `Result<T> = std::result::Result<T, ProcsError>`.

- `ProcsError::Io(String)` — ошибка чтения `/proc`, файла иконки или другого системного ресурса.
- `ProcsError::Platform(String)` — ошибка Win32/формата системных данных или неподдерживаемая ОС.
- `ProcsError::InvalidIconKey(String)` — ключ пустой либо не имеет префикса текущей ОС.

Ошибки сериализуются с тегом `kind` и строкой `message`. Гонки завершения отдельных процессов не отменяют весь снимок: такие процессы пропускаются. Недоступные поля получают значение `None`.

## Платформенная поддержка и фоллбэки

| Возможность | Linux | Windows | Если доступ ограничен |
|---|---|---|---|
| PID, PPID, имя | `/proc/<pid>/stat` | Toolhelp32 | Процесс при исчезновении пропускается |
| `exe_path` | `/proc/<pid>/exe` | `QueryFullProcessImageNameW` | `None`; группировка продолжается по PPID/имени |
| Группировка | Desktop/exe identity, app/snap/Flatpak scope, затем PPID + нормализованный exe; помощники из приватного каталога приложения | AUMID, затем ближайший GUI-родитель и дерево exe | Отдельная группа дерева/PID |
| Имя приложения | `Name=` из `.desktop`, затем имя exe | `FileDescription`, затем имя exe | Имя процесса без `.exe` |
| `is_gui` | видимый `.desktop`, DISPLAY/WAYLAND_DISPLAY, app scope | Видимое окно верхнего уровня | `false`; такая группа скрыта в быстром режиме |
| `desktop_id`, `flatpak_id` | Стандартные XDG, Flatpak и Snap каталоги | Не применимо | `None` |
| AUMID, UWP | Не применимо | `GetApplicationUserModelId`, путь `WindowsApps` | `None`, `is_uwp` по доступному пути |
| PE CompanyName | Не применимо | Version Info | `None` |
| UID / session ID | `/proc/<pid>/status` | `ProcessIdToSessionId` | `None` |
| RSS | `VmRSS` | `K32GetProcessMemoryInfo` | `0` у процесса при включённой телеметрии |
| CPU | Дельта jiffies и `/proc/stat` | Дельта `GetProcessTimes` и времени | `0` для нового/недоступного процесса |
| Иконка | `Icon=`, XDG icons/pixmaps, Flatpak; PNG или SVG | `ExtractIconExW`, HICON → RGBA | `Ok(None)`; отрицательный результат кэшируется |
| Bundle id (macOS) | Не применимо | Не применимо | Внешний `.app`; вложенные helper делят тот же id. Ключ `macos:bundle:{id}`, пиксели `Ok(None)` |

На Linux учитываются `XDG_DATA_DIRS`, `XDG_DATA_HOME`, `~/.local/share/applications`, `/usr/share/applications`, Flatpak exports и Snap. Desktop-идентичность имеет приоритет над унаследованным чужим scope: например, Chrome, запущенный из графической оболочки, не сливается с ней, а его renderer/crashpad-процессы остаются в группе Chrome. `NoDisplay=true` само по себе не делает процесс GUI. На Windows пути нормализуются без учёта регистра; на Linux и macOS регистр сохраняется.

## macOS

На сборке `target_os = "macos"` провайдер возвращает процессы: PID, PPID, имя (`comm`, иначе имя файла), путь исполняемого файла (`proc_pidpath`), командную строку (best-effort `KERN_PROCARGS2`; при ошибке — путь exe одним элементом или пустой список), владельца, время старта, а при `include_stats` — RSS и долю CPU всей машины от 0 до 100 (ноль до второго замера). Владелец: UID 0 — `System`, UID равен `geteuid()` — `CurrentUser`, иначе `OtherUser`; имя берётся через `getpwuid_r`, если оно доступно. Исчезнувший процесс пропускается и не отменяет снимок. `OsKind::Macos` на этой сборке не превращается в автоматическую ошибку `ProcsError::Platform`.

Идентификатор приложения — `CFBundleIdentifier` самого внешнего каталога `.app` на пути исполняемого файла. Вложенный helper (например, `Google Chrome Helper.app` внутри `Google Chrome.app`) получает тот же bundle id, поэтому группа Chrome включает вспомогательные процессы: выбор Chrome для VPN захватывает и их. Процесс без `.app` группируется по дереву исполняемого файла. Оболочка или интерпретатор не вливается в родительское приложение, даже если бинарь лежит внутри `.app`, и его группа не наследует bundle id и ключ иконки этого приложения.

`is_gui` истинен только у основного файла `{bundle}/Contents/MacOS/<file>`. Вложенный helper сам по себе не GUI; группа становится GUI, если хотя бы один её процесс — такой основной файл.

`Info.plist` читается как текст (lossy UTF-8) и сканируется как XML. Бинарный plist этим сканером не разбирается: у такого процесса bundle id пуст, и группировка идёт по пути exe.

Ключ иконки — `macos:bundle:{bundle id}`, когда идентификатор есть. `load_icon` для ключей с префиксом `macos:` возвращает `Ok(None)`: пиксели `.icns` намеренно ещё не декодируются. Пустой ключ и ключ без этого префикса — `InvalidIconKey`.

Живое поведение реализовано, но системные вызовы закрыты `cfg(target_os = "macos")` и в CI на Linux не исполняются. Здесь проверяются разбор пути, XML plist и группировка уже заполненных записей.

## Пример 1: Tauri / Split Tunneling

```rust
use procs_core::{AppGroup, IconData, ProcsMonitor, SnapshotOptions};
use std::sync::Mutex;

struct Apps(Mutex<ProcsMonitor>);

#[tauri::command]
fn list_apps(state: tauri::State<'_, Apps>) -> Result<Vec<AppGroup>, String> {
    let snapshot = state
        .0
        .lock()
        .map_err(|_| "monitor lock poisoned".to_owned())?
        .snapshot(SnapshotOptions::fast())
        .map_err(|error| error.to_string())?;
    Ok(snapshot.apps)
}

#[tauri::command]
fn app_icon(key: String, state: tauri::State<'_, Apps>) -> Result<Option<IconData>, String> {
    state
        .0
        .lock()
        .map_err(|_| "monitor lock poisoned".to_owned())?
        .get_icon(&key)
        .map_err(|error| error.to_string())
}
```

Для IPC можно сериализовать `IconData::Png`/`Svg` как байты либо перекодировать `Rgba` в PNG на стороне приложения.

## Пример 2: Task Manager

```rust
use procs_core::{PlatformMeta, ProcsMonitor, SnapshotOptions};

fn print_task_manager() -> procs_core::Result<()> {
    let mut monitor = ProcsMonitor::new();
    let snapshot = monitor.snapshot(SnapshotOptions::full())?;
    for app in snapshot.apps {
        let stats = app.stats.as_ref();
        println!("{}: {:?}, PIDs: {:?}", app.name, stats, app.pids);
        match app.platform {
            PlatformMeta::Linux(meta) => {
                println!("cgroup={:?}, desktop={:?}", meta.cgroup_unit, meta.desktop_id);
            }
            PlatformMeta::Windows(meta) => {
                println!("AUMID={:?}, company={:?}", meta.app_user_model_id, meta.company_name);
            }
            PlatformMeta::Macos(meta) => {
                println!("bundle={:?}", meta.bundle_id);
            }
        }
        for process in app.processes {
            println!("  {} {:?}", process.pid, process.cmdline);
        }
    }
    Ok(())
}
```

## Примеры JSON `procs-cli`

Команда `procs list --json` возвращает один объект `AppSnapshot`. Ниже сокращённые примеры с одним приложением.

Linux:

```json
{
  "timestamp_ms": 1760000000000,
  "os": "linux",
  "apps": [{
    "id": "org.mozilla.firefox",
    "name": "Firefox",
    "exe_path": "/usr/lib/firefox/firefox",
    "is_gui": true,
    "owner": "current_user",
    "pids": [4100, 4150, 4201],
    "processes": [],
    "stats": null,
    "icon_key": "linux:icon:firefox",
    "platform": {
      "os": "linux",
      "cgroup_unit": "app-firefox-4100.scope",
      "desktop_id": "firefox.desktop",
      "flatpak_id": "org.mozilla.firefox",
      "uid": 1000
    }
  }]
}
```

Windows:

```json
{
  "timestamp_ms": 1760000000000,
  "os": "windows",
  "apps": [{
    "id": "c:\\program files\\mozilla firefox\\firefox.exe",
    "name": "Firefox",
    "exe_path": "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
    "is_gui": true,
    "owner": "current_user",
    "pids": [6200, 6216],
    "processes": [],
    "stats": null,
    "icon_key": "windows:exe:C:\\Program Files\\Mozilla Firefox\\firefox.exe",
    "platform": {
      "os": "windows",
      "app_user_model_id": null,
      "file_description": "Firefox",
      "company_name": "Mozilla Corporation",
      "session_id": 1,
      "is_uwp": false
    }
  }]
}
```

## RuleSpec

`rule_spec_from_group(&group, scope)` строит сериализуемое правило из `AppGroup`: `schema_version` равен `1`, `durable_id` копируется из `AppGroup.id`, `display_name` — из имени группы. `scope` — `app`, `process_tree` или `exact`. `include_future_members` равен `true` только для `RuleScope::App`. Матчер в JSON несёт тег `kind` и поле `value`. Сценарий пикера, граница с ядром и отображение в `PROCESS-NAME` / `PROCESS-PATH` — в [docs/INTEGRATION.md](INTEGRATION.md).

```json
{
  "schema_version": 1,
  "durable_id": "org.mozilla.firefox",
  "display_name": "Firefox",
  "scope": "app",
  "include_future_members": true,
  "matchers": [
    { "kind": "desktop_id", "value": "firefox.desktop" },
    { "kind": "flatpak_id", "value": "org.mozilla.firefox" },
    { "kind": "exe_path", "value": "/usr/lib/firefox/firefox" },
    { "kind": "exe_name", "value": "firefox" },
    { "kind": "path_prefix", "value": "/usr/lib/firefox" }
  ]
}
```

Остальные значения `kind`: `aumid`, `bundle_id`.

## CLI и демо

```text
cargo run -p procs-cli -- list
cargo run -p procs-cli -- list --json
cargo run -p procs-cli -- list --all --stats --hide-system
cargo run -p procs-cli -- list --grouping process_tree
cargo run -p procs-cli -- details 1234 --json
cargo run -p procs-cli -- watch --interval-ms 1000
cargo run -p procs-cli -- watch --grouping exact
cargo run --example demo
```

`--stats` также включает детализацию процессов. `--grouping` на `list` и `watch` принимает `app` (по умолчанию), `process_tree` или `exact`. `list --json` по-прежнему печатает один `AppSnapshot` без отдельной формы JSON. `details` запрашивает один PID, `watch` непрерывно выводит дельты (Ctrl+C для выхода). Демо — минималистичный диспетчер задач с категориями «Приложения», «Фоновые процессы» и «Системные процессы». По умолчанию показываются основные процессы GUI-программ текущего пользователя; переключатель «Дерево процессов» раскрывает дочерние PID через PPID на обеих ОС. Поиск по имени, PID и командной строке автоматически показывает совпадения, их предков и потомков. Таблица поддерживает сортировку, иконки с фиксированным местом под отсутствующую иконку, завершение одного процесса или дерева с подтверждением и окно подробной информации. Снимок обновляется каждые 1,5 секунды.

## Список процессов с сортировкой по TCP

`SnapshotOptions::process_picker()` включает отдельные PID, фоновые и системные процессы без сбора CPU и памяти. Вариант `picker()` по-прежнему возвращает группы графических приложений.

`tcp_connections_by_pid(&[u32]) -> Result<HashMap<u32, usize>>` отдельно собирает число видимых TCP-сокетов IPv4 и IPv6, исключая LISTEN. Вызов блокирующий. Передавайте все нужные PID одним запросом в фоновом потоке, пока открыт пикер. Повтор PID не увеличивает счётчик. Для разделяемого сокета возможен учёт у нескольких владельцев. UDP и объём переданных данных не учитываются.

| ОС | Источник |
|---|---|
| Linux | /proc/net/tcp и tcp6 в текущем сетевом пространстве, сопоставление inode через /proc/PID/fd |
| Windows | GetExtendedTcpTable с TCP_TABLE_OWNER_PID_ALL для обеих адресных семей |
| macOS | Один запуск системного /usr/sbin/lsof с машинными полями PID и состояния TCP |

Карта содержит только PID с замеченными соединениями. Ограничения прав, выход процесса и смена PID между снимками влияют на результат. Используйте данные только для сортировки. При ошибке сбора оставляйте список доступным без счётчиков. Обычный snapshot не читает таблицы сокетов.

[Пример пикера](../crates/procs-core/examples/process_picker.rs) запускается командой `cargo run -p procs-core --example process_picker`.
