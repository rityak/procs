use super::{timestamp_ms, Provider, RawSnapshot};
use crate::grouper::{
    is_graphical_scope, is_shell_or_interpreter_exe, is_wrapper_exe, ProcessEntry,
};
use crate::icons::{is_png_magic, is_valid_svg, validate_safe_path, MAX_ICON_FILE_BYTES};
use crate::{
    DetailedMemory, IconData, IoStats, LinuxProcessDetails, OwnerKind, ProcessDetails, ProcessInfo,
    ProcessOwner, ProcessPlatformMeta, ProcessState, ProcessStats, ProcsError, Result,
};
use flate2::read::GzDecoder;
use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy)]
struct CpuSample {
    ticks: u64,
    start_time: u64,
}

#[derive(Debug, Default)]
pub(crate) struct LinuxProvider {
    previous: HashMap<u32, CpuSample>,
    previous_total: u64,
    desktop: Option<(Instant, DesktopDatabase)>,
    users: Option<(Instant, Users)>,
}

struct ScannedSnapshot {
    raw: RawSnapshot,
    samples: HashMap<u32, CpuSample>,
    total_ticks: u64,
}

impl LinuxProvider {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn desktop_db(&mut self) -> &DesktopDatabase {
        let stale = self
            .desktop
            .as_ref()
            .map_or(true, |(at, _)| at.elapsed() >= CACHE_TTL);
        if stale {
            self.desktop = Some((Instant::now(), DesktopDatabase::discover()));
        }
        &self.desktop.as_ref().expect("desktop cache populated").1
    }

    fn users_db(&mut self) -> &Users {
        let stale = self
            .users
            .as_ref()
            .map_or(true, |(at, _)| at.elapsed() >= CACHE_TTL);
        if stale {
            self.users = Some((Instant::now(), Users::discover()));
        }
        &self.users.as_ref().expect("users cache populated").1
    }

    fn scan(&mut self, include_stats: bool) -> Result<ScannedSnapshot> {
        let _ = self.desktop_db();
        let _ = self.users_db();
        let desktop = &self.desktop.as_ref().expect("desktop").1;
        let users = &self.users.as_ref().expect("users").1;
        let mut processes = Vec::new();
        let mut samples = HashMap::new();
        for proc_entry in fs::read_dir("/proc")? {
            let Ok(proc_entry) = proc_entry else {
                continue;
            };
            let Some(pid) = proc_entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            let root = proc_entry.path();
            let Ok(stat) = read_stat(&root) else {
                continue;
            };
            let status = read_status(&root).unwrap_or_default();
            let exe_path = fs::read_link(root.join("exe")).ok().map(clean_exe_path);
            let cmdline = read_cmdline(&root);
            let environ = if exe_path.is_none() && cmdline.is_empty() {
                Vec::new()
            } else {
                read_environ(&root).unwrap_or_default()
            };
            let cgroup_unit = read_cgroup(&root);
            let flatpak_id = flatpak_id(cgroup_unit.as_deref(), &environ);
            let matched = desktop.find_match(
                exe_path.as_deref(),
                &cmdline,
                cgroup_unit.as_deref(),
                flatpak_id.as_deref(),
            );
            let is_cli_or_wrapper = is_shell_or_interpreter_exe(exe_path.as_deref())
                || is_wrapper_exe(exe_path.as_deref());
            let desktop_gui = matched.is_some_and(|entry| !entry.no_display && !entry.terminal);
            let graphical_scope =
                !is_cli_or_wrapper && cgroup_unit.as_deref().is_some_and(is_graphical_scope);
            let icon_key = matched.and_then(|entry| {
                entry.icon.as_deref().map(|icon| {
                    if Path::new(icon).is_absolute() {
                        format!("linux:path:{icon}")
                    } else {
                        format!("linux:icon:{icon}")
                    }
                })
            });
            let name = stat.name.clone();
            let owner = users.owner(status.uid);
            let stats = include_stats.then(|| ProcessStats {
                cpu_usage_percent: 0.0,
                memory_rss_bytes: status.memory_rss_bytes.unwrap_or(0),
            });
            processes.push(ProcessEntry {
                process: ProcessInfo {
                    pid,
                    ppid: stat.ppid,
                    name,
                    exe_path,
                    cmdline,
                    owner,
                    stats,
                },
                is_gui: desktop_gui || graphical_scope,
                display_name: matched.map(|entry| entry.name.clone()),
                icon_key,
                cgroup_unit,
                desktop_id: matched.map(|entry| entry.id.clone()),
                flatpak_id,
                uid: status.uid,
                app_user_model_id: None,
                file_description: None,
                company_name: None,
                session_id: None,
                is_uwp: false,
                started_at_ms: None,
                bundle_id: None,
                bundle_path: None,
            });
            samples.insert(
                pid,
                CpuSample {
                    ticks: stat.ticks,
                    start_time: stat.start_time,
                },
            );
        }
        Ok(ScannedSnapshot {
            raw: RawSnapshot {
                timestamp_ms: timestamp_ms(),
                processes,
            },
            samples,
            total_ticks: read_total_cpu_ticks()?,
        })
    }

    fn details(&mut self, pid: u32) -> Result<ProcessDetails> {
        let root = PathBuf::from(format!("/proc/{pid}"));
        let stat = read_stat(&root)?;
        let status = read_status(&root)?;
        let exe_path = fs::read_link(root.join("exe")).ok().map(clean_exe_path);
        let cmdline = read_cmdline(&root);
        let owner = self.users_db().owner(status.uid);
        let hz = clock_ticks_per_second();
        let started_at_ms = boot_time_seconds().and_then(|boot| {
            u128::from(boot)
                .checked_mul(1000)?
                .checked_add(u128::from(stat.start_time).saturating_mul(1000) / u128::from(hz))
                .and_then(|milliseconds| u64::try_from(milliseconds).ok())
        });
        let children = fs::read_to_string(root.join(format!("task/{pid}/children")))
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|pid| pid.parse::<u32>().ok())
            .collect();
        let handle_count = fs::read_dir(root.join("fd"))
            .ok()
            .and_then(|entries| u32::try_from(entries.count()).ok());
        let memory_rss_bytes = status.memory_rss_bytes.unwrap_or(0);
        Ok(ProcessDetails {
            process: ProcessInfo {
                pid,
                ppid: stat.ppid,
                name: stat.name.clone(),
                exe_path,
                cmdline,
                owner,
                stats: Some(ProcessStats {
                    cpu_usage_percent: 0.0,
                    memory_rss_bytes,
                }),
            },
            started_at_ms,
            state: linux_process_state(stat.state),
            cpu_user_ms: Some(stat.user_ticks.saturating_mul(1000) / hz),
            cpu_kernel_ms: Some(stat.kernel_ticks.saturating_mul(1000) / hz),
            memory: DetailedMemory {
                rss_bytes: Some(memory_rss_bytes),
                virtual_bytes: Some(stat.virtual_bytes),
                private_bytes: None,
                peak_rss_bytes: status.peak_rss_bytes,
            },
            io: read_io(&root).unwrap_or_default(),
            thread_count: Some(stat.thread_count),
            handle_count,
            priority: Some(stat.nice),
            children,
            platform: ProcessPlatformMeta::Linux(LinuxProcessDetails {
                uid: status.uid,
                gid: status.gid,
                cgroup_unit: read_cgroup(&root),
                nice: Some(stat.nice),
            }),
        })
    }

    fn apply_cpu_deltas(&self, snapshot: &mut ScannedSnapshot) {
        let total_delta = snapshot.total_ticks.saturating_sub(self.previous_total);
        for entry in &mut snapshot.raw.processes {
            let Some(sample) = snapshot.samples.get(&entry.process.pid) else {
                continue;
            };
            let usage = self
                .previous
                .get(&entry.process.pid)
                .filter(|previous| previous.start_time == sample.start_time)
                .map(|previous| {
                    if total_delta == 0 {
                        0.0
                    } else {
                        (sample.ticks.saturating_sub(previous.ticks) as f32 / total_delta as f32
                            * 100.0)
                            .clamp(0.0, 100.0)
                    }
                })
                .unwrap_or(0.0);
            if let Some(stats) = &mut entry.process.stats {
                stats.cpu_usage_percent = usage;
            }
        }
    }
}

impl Provider for LinuxProvider {
    fn collect(&mut self, include_stats: bool) -> Result<RawSnapshot> {
        let mut scanned = self.scan(include_stats)?;
        if include_stats && self.previous.is_empty() {
            self.previous = scanned.samples.clone();
            self.previous_total = scanned.total_ticks;
            std::thread::sleep(Duration::from_millis(100));
            scanned = self.scan(true)?;
        }
        if include_stats {
            self.apply_cpu_deltas(&mut scanned);
            self.previous = scanned.samples;
            self.previous_total = scanned.total_ticks;
        }
        Ok(scanned.raw)
    }

    fn process_details(&mut self, pid: u32) -> Result<ProcessDetails> {
        self.details(pid)
    }

    #[cfg(feature = "control")]
    fn terminate_process(&mut self, pid: u32) -> Result<()> {
        if pid <= 1 {
            return Err(ProcsError::Platform(
                "refusing to terminate PID 0 or 1".to_owned(),
            ));
        }
        let pid = i32::try_from(pid)
            .map_err(|_| ProcsError::Platform("PID is out of range".to_owned()))?;
        if unsafe { libc::kill(pid, libc::SIGTERM) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error().into())
        }
    }
}

pub(crate) fn clean_exe_path(path: PathBuf) -> PathBuf {
    let raw = path.to_string_lossy();
    match raw.strip_suffix(" (deleted)") {
        Some(clean) if !clean.is_empty() => PathBuf::from(clean),
        _ => path,
    }
}

struct ProcStat {
    name: String,
    ppid: Option<u32>,
    state: char,
    ticks: u64,
    user_ticks: u64,
    kernel_ticks: u64,
    start_time: u64,
    nice: i32,
    thread_count: u32,
    virtual_bytes: u64,
}

fn read_stat(root: &Path) -> Result<ProcStat> {
    let value = fs::read_to_string(root.join("stat"))?;
    parse_stat(&value)
}

fn parse_stat(value: &str) -> Result<ProcStat> {
    let open = value
        .find('(')
        .ok_or_else(|| ProcsError::Platform("malformed /proc stat".to_owned()))?;
    let close = value
        .rfind(") ")
        .ok_or_else(|| ProcsError::Platform("malformed /proc stat".to_owned()))?;
    if open >= close {
        return Err(ProcsError::Platform("malformed /proc stat".to_owned()));
    }
    let fields: Vec<&str> = value[close + 2..].split_whitespace().collect();
    if fields.len() < 22 {
        return Err(ProcsError::Platform("short /proc stat record".to_owned()));
    }
    let user_ticks = fields[11].parse::<u64>().unwrap_or(0);
    let kernel_ticks = fields[12].parse::<u64>().unwrap_or(0);
    Ok(ProcStat {
        name: value[open + 1..close].to_owned(),
        ppid: fields[1].parse().ok(),
        state: fields[0].chars().next().unwrap_or('?'),
        ticks: user_ticks.saturating_add(kernel_ticks),
        user_ticks,
        kernel_ticks,
        start_time: fields[19].parse().unwrap_or(0),
        nice: fields[16].parse().unwrap_or(0),
        thread_count: fields[17].parse().unwrap_or(0),
        virtual_bytes: fields[20].parse().unwrap_or(0),
    })
}

#[derive(Default)]
struct ProcStatus {
    uid: Option<u32>,
    gid: Option<u32>,
    memory_rss_bytes: Option<u64>,
    peak_rss_bytes: Option<u64>,
}

fn read_status(root: &Path) -> Result<ProcStatus> {
    let value = fs::read_to_string(root.join("status"))?;
    let mut status = ProcStatus::default();
    for line in value.lines() {
        if let Some(uid) = line.strip_prefix("Uid:") {
            status.uid = uid
                .split_whitespace()
                .next()
                .and_then(|uid| uid.parse().ok());
        } else if let Some(gid) = line.strip_prefix("Gid:") {
            status.gid = gid
                .split_whitespace()
                .next()
                .and_then(|gid| gid.parse().ok());
        } else if let Some(memory) = line.strip_prefix("VmRSS:") {
            status.memory_rss_bytes = status_memory_kb(memory);
        } else if let Some(memory) = line.strip_prefix("VmHWM:") {
            status.peak_rss_bytes = status_memory_kb(memory);
        }
    }
    Ok(status)
}

fn status_memory_kb(value: &str) -> Option<u64> {
    value
        .split_whitespace()
        .next()
        .and_then(|memory| memory.parse::<u64>().ok())
        .and_then(|memory| memory.checked_mul(1024))
}

fn read_cmdline(root: &Path) -> Vec<String> {
    fs::read(root.join("cmdline"))
        .unwrap_or_default()
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

fn read_environ(root: &Path) -> Result<Vec<(String, String)>> {
    Ok(fs::read(root.join("environ"))?
        .split(|byte| *byte == 0)
        .filter_map(|part| {
            let part = String::from_utf8_lossy(part);
            let (key, value) = part.split_once('=')?;
            (key == "FLATPAK_ID").then(|| (key.to_owned(), value.to_owned()))
        })
        .collect())
}

fn read_cgroup(root: &Path) -> Option<String> {
    let value = fs::read_to_string(root.join("cgroup")).ok()?;
    value
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .or_else(|| value.lines().next())
        .and_then(|path| path.rsplit('/').next())
        .filter(|unit| !unit.is_empty())
        .map(str::to_owned)
}

fn flatpak_id(unit: Option<&str>, environ: &[(String, String)]) -> Option<String> {
    if let Some(id) = environ
        .iter()
        .find(|(key, _)| key == "FLATPAK_ID")
        .map(|(_, value)| value.clone())
        .filter(|id| !id.is_empty())
    {
        return Some(id);
    }
    let scope = unit?.strip_prefix("app-flatpak-")?.strip_suffix(".scope")?;
    let (id, suffix) = scope.rsplit_once('-')?;
    suffix
        .chars()
        .all(|character| character.is_ascii_digit())
        .then(|| unescape_systemd_unit(id))
        .or_else(|| Some(unescape_systemd_unit(scope)))
}

#[derive(Debug, Default)]
struct Users {
    current_uid: u32,
    names: HashMap<u32, String>,
    system_uids: HashSet<u32>,
}

impl Users {
    fn discover() -> Self {
        let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
        Self::from_passwd(unsafe { libc::geteuid() }, &passwd)
    }

    fn from_passwd(current_uid: u32, passwd: &str) -> Self {
        let mut users = Self {
            current_uid,
            ..Self::default()
        };
        for line in passwd.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 7 {
                continue;
            }
            let Ok(uid) = fields[2].parse::<u32>() else {
                continue;
            };
            users.names.insert(uid, fields[0].to_owned());
            let shell = fields[6];
            if uid < 1000 || shell.ends_with("nologin") || shell.ends_with("/false") {
                users.system_uids.insert(uid);
            }
        }
        users
    }

    fn owner(&self, uid: Option<u32>) -> ProcessOwner {
        let Some(uid) = uid else {
            return ProcessOwner::default();
        };
        let kind = if uid == 0 || self.system_uids.contains(&uid) {
            OwnerKind::System
        } else if uid == self.current_uid {
            OwnerKind::CurrentUser
        } else {
            OwnerKind::OtherUser
        };
        let name = self
            .names
            .get(&uid)
            .cloned()
            .or_else(|| lookup_passwd_name(uid));
        ProcessOwner {
            kind,
            id: Some(uid.to_string()),
            name,
        }
    }
}

fn lookup_passwd_name(uid: u32) -> Option<String> {
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0_u8; 4096];
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(pwd.pw_name) }
        .to_string_lossy()
        .into_owned();
    (!name.is_empty()).then_some(name)
}

fn clock_ticks_per_second() -> u64 {
    let value = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    u64::try_from(value)
        .ok()
        .filter(|value| *value > 0)
        .unwrap_or(100)
}

fn boot_time_seconds() -> Option<u64> {
    fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()
}

fn linux_process_state(state: char) -> ProcessState {
    match state {
        'R' => ProcessState::Running,
        'S' | 'D' => ProcessState::Sleeping,
        'I' => ProcessState::Idle,
        'T' | 't' => ProcessState::Stopped,
        'Z' | 'X' => ProcessState::Zombie,
        _ => ProcessState::Unknown,
    }
}

fn read_io(root: &Path) -> Result<IoStats> {
    let value = fs::read_to_string(root.join("io"))?;
    let mut io = IoStats::default();
    for line in value.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim().parse::<u64>().ok();
        match key {
            "read_bytes" => io.read_bytes = value,
            "write_bytes" => io.write_bytes = value,
            "syscr" => io.read_operations = value,
            "syscw" => io.write_operations = value,
            _ => {}
        }
    }
    Ok(io)
}

fn read_total_cpu_ticks() -> Result<u64> {
    let stat = fs::read_to_string("/proc/stat")?;
    let cpu = stat
        .lines()
        .find(|line| line.starts_with("cpu "))
        .ok_or_else(|| ProcsError::Platform("missing aggregate CPU statistics".to_owned()))?;
    Ok(cpu
        .split_whitespace()
        .skip(1)
        .filter_map(|value| value.parse::<u64>().ok())
        .sum())
}

fn xdg_data_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(data_home) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        roots.push(PathBuf::from(data_home));
    } else if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        roots.push(PathBuf::from(home).join(".local/share"));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        roots.push(PathBuf::from(home).join(".local/share/flatpak/exports/share"));
    }
    let data_dirs = std::env::var_os("XDG_DATA_DIRS")
        .map(|dirs| {
            std::env::split_paths(&dirs)
                .filter(|path| !path.as_os_str().is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if data_dirs.is_empty() {
        roots.extend([
            PathBuf::from("/usr/local/share"),
            PathBuf::from("/usr/share"),
        ]);
    } else {
        roots.extend(data_dirs);
    }
    roots.extend([
        PathBuf::from("/var/lib/flatpak/exports/share"),
        PathBuf::from("/var/lib/snapd/desktop"),
    ]);
    roots
}

#[derive(Debug)]
struct DesktopEntry {
    id: String,
    name: String,
    icon: Option<String>,
    executable_names: Vec<String>,
    no_display: bool,
    terminal: bool,
    flatpak_id: Option<String>,
}

#[derive(Debug, Default)]
struct DesktopDatabase {
    entries: Vec<DesktopEntry>,
}

impl DesktopDatabase {
    fn discover() -> Self {
        let mut seen_ids = HashSet::new();
        let mut entries = Vec::new();
        for root in xdg_data_roots() {
            let base = root.join("applications");
            let mut visited_dirs = HashSet::new();
            collect_desktop_dir(
                &base,
                &base,
                0,
                &mut visited_dirs,
                &mut seen_ids,
                &mut entries,
            );
        }
        Self { entries }
    }

    fn find_match(
        &self,
        exe_path: Option<&Path>,
        cmdline: &[String],
        unit: Option<&str>,
        flatpak_id: Option<&str>,
    ) -> Option<&DesktopEntry> {
        let executable = exe_path
            .and_then(Path::file_name)
            .map(|name| name.to_string_lossy().to_lowercase());
        let command_executable = cmdline
            .first()
            .map(Path::new)
            .and_then(Path::file_name)
            .map(|name| name.to_string_lossy().to_lowercase());
        let allow_unit_match = !is_shell_or_interpreter_exe(exe_path) && !is_wrapper_exe(exe_path);
        let unescaped_unit = unit.map(unescape_systemd_unit);

        self.entries
            .iter()
            .filter_map(|entry| {
                let id = entry.id.trim_end_matches(".desktop").to_lowercase();
                if flatpak_id.is_some_and(|fid| Some(fid) == entry.flatpak_id.as_deref()) {
                    return Some((120, entry));
                }
                if allow_unit_match
                    && unescaped_unit
                        .as_deref()
                        .is_some_and(|u| unit_matches_desktop_id(u, &id))
                {
                    return Some((100, entry));
                }
                let executable_match = entry.executable_names.iter().any(|candidate| {
                    Some(candidate) == executable.as_ref()
                        || Some(candidate) == command_executable.as_ref()
                });
                if executable_match {
                    return Some((80, entry));
                }
                if executable.as_ref().is_some_and(|name| *name == id) {
                    return Some((70, entry));
                }
                let short_id = id.rsplit('.').next().unwrap_or(&id);
                if short_id.len() >= 3
                    && executable.as_ref().is_some_and(|name| {
                        name.strip_prefix(short_id)
                            .is_some_and(|suffix| suffix.starts_with(['-', '_']))
                    })
                {
                    return Some((60, entry));
                }
                None
            })
            .max_by_key(|(score, _)| *score)
            .map(|(_, entry)| entry)
    }
}

fn collect_desktop_dir(
    base: &Path,
    dir: &Path,
    depth: usize,
    visited_dirs: &mut HashSet<(u64, u64)>,
    seen_ids: &mut HashSet<String>,
    entries: &mut Vec<DesktopEntry>,
) {
    if depth > 4 {
        return;
    }
    let Ok(dir_meta) = fs::metadata(dir) else {
        return;
    };
    if !visited_dirs.insert((dir_meta.dev(), dir_meta.ino())) {
        return;
    }
    let Ok(files) = fs::read_dir(dir) else {
        return;
    };
    for file in files.flatten() {
        let path = file.path();
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            collect_desktop_dir(base, &path, depth + 1, visited_dirs, seen_ids, entries);
            continue;
        }
        if !meta.is_file() || path.extension().and_then(|value| value.to_str()) != Some("desktop") {
            continue;
        }
        let Ok(rel) = path.strip_prefix(base) else {
            continue;
        };
        let desktop_id = rel
            .components()
            .filter_map(|c| c.as_os_str().to_str())
            .collect::<Vec<_>>()
            .join("-");
        if desktop_id.is_empty() || !seen_ids.insert(desktop_id.clone()) {
            continue;
        }
        if let Ok(Some(entry)) = parse_desktop_file(&path, &desktop_id) {
            entries.push(entry);
        }
    }
}

fn parse_desktop_file(path: &Path, desktop_id: &str) -> Result<Option<DesktopEntry>> {
    let value = fs::read_to_string(path)?;
    Ok(parse_desktop(desktop_id, &value))
}

fn parse_desktop(id: &str, value: &str) -> Option<DesktopEntry> {
    let mut in_entry = false;
    let mut name = None;
    let mut icon = None;
    let mut no_display = false;
    let mut hidden = false;
    let mut terminal = false;
    let mut flatpak_id = None;
    let mut executable_names = Vec::new();
    for line in value.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "Type" if value.trim() != "Application" => return None,
            "Name" => name = Some(value.trim().to_owned()),
            "Icon" => icon = Some(value.trim().to_owned()),
            "NoDisplay" => no_display = value.trim().eq_ignore_ascii_case("true"),
            "Hidden" => hidden = value.trim().eq_ignore_ascii_case("true"),
            "Terminal" => terminal = value.trim().eq_ignore_ascii_case("true"),
            "X-Flatpak" => flatpak_id = Some(value.trim().to_owned()),
            "Exec" | "TryExec" => {
                if let Some(executable) = executable_name(value.trim()) {
                    executable_names.push(executable);
                }
            }
            _ => {}
        }
    }
    if hidden {
        return None;
    }
    Some(DesktopEntry {
        id: id.to_owned(),
        name: name?,
        icon: icon.filter(|icon| !icon.is_empty()),
        executable_names,
        no_display,
        terminal,
        flatpak_id,
    })
}

fn tokenize_exec(exec: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = exec.chars().peekable();
    let mut in_token = false;

    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == '\\' && q == '"' {
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            } else if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '"' | '\'' => {
                    quote = Some(ch);
                    in_token = true;
                }
                '\\' => {
                    if let Some(escaped) = chars.next() {
                        current.push(escaped);
                        in_token = true;
                    }
                }
                c if c.is_whitespace() => {
                    if in_token {
                        tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                _ => {
                    current.push(ch);
                    in_token = true;
                }
            }
        }
    }
    if in_token {
        tokens.push(current);
    }
    tokens
}

fn executable_name(exec: &str) -> Option<String> {
    let tokens = tokenize_exec(exec);
    let mut idx = 0;
    while idx < tokens.len() {
        let token = tokens[idx].as_str();
        let base = Path::new(token)
            .file_name()
            .map(|name| name.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if base == "env" {
            idx += 1;
            continue;
        }
        if !token.starts_with('/') && token.contains('=') {
            idx += 1;
            continue;
        }
        if matches!(
            base.as_str(),
            "gamemoderun" | "mangohud" | "prime-run" | "nohup" | "setsid"
        ) {
            idx += 1;
            continue;
        }
        if matches!(
            base.as_str(),
            "flatpak" | "flatpak-spawn" | "snap" | "sh" | "bash" | "dash"
        ) {
            return None;
        }
        return (!base.is_empty()).then_some(base);
    }
    None
}

fn unescape_systemd_unit(unit: &str) -> String {
    let bytes = unit.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'x' {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                if let Ok(byte) = u8::from_str_radix(hex, 16) {
                    out.push(byte);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn unit_matches_desktop_id(unit: &str, desktop_id_lower: &str) -> bool {
    if desktop_id_lower.len() < 2 {
        return false;
    }
    let normalized = unit.to_lowercase();
    let base = normalized.strip_suffix(".scope").unwrap_or(&normalized);
    let trimmed = base
        .strip_prefix("app-gnome-")
        .or_else(|| base.strip_prefix("app-kde-"))
        .or_else(|| base.strip_prefix("app-flatpak-"))
        .or_else(|| base.strip_prefix("app-"))
        .unwrap_or(base);
    let stripped_pid = match trimmed.rsplit_once('-') {
        Some((head, tail)) if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) => head,
        _ => trimmed,
    };
    let stripped_uuid = match stripped_pid.rsplit_once('@') {
        Some((head, _)) => head,
        None => stripped_pid,
    };
    let candidate = stripped_uuid
        .strip_suffix(".desktop")
        .unwrap_or(stripped_uuid);
    candidate == desktop_id_lower
        || candidate
            .strip_prefix(desktop_id_lower)
            .is_some_and(|rest| rest.starts_with(['-', '@']))
        || desktop_id_lower
            .rsplit('.')
            .next()
            .filter(|short| short.len() >= 3)
            .is_some_and(|short| candidate == short)
}

#[derive(Default)]
struct IconIndex {
    entries: HashMap<String, Vec<(u32, PathBuf)>>,
}

impl IconIndex {
    fn discover() -> Self {
        let mut index = Self::default();
        let mut visited_dirs = HashSet::new();
        for root in icon_search_roots() {
            index_dir(&root, 0, &mut visited_dirs, &mut index);
        }
        for candidates in index.entries.values_mut() {
            candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
        }
        index
    }

    fn lookup(&self, name: &str) -> Option<&Path> {
        let exact = has_known_icon_extension(name);
        let stem = Path::new(name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(name)
            .to_ascii_lowercase();
        let candidates = self.entries.get(&stem)?;
        if exact {
            let target_lower = name.to_ascii_lowercase();
            candidates
                .iter()
                .find(|(_, path)| {
                    path.file_name()
                        .and_then(|f| f.to_str())
                        .is_some_and(|f| f.to_ascii_lowercase() == target_lower)
                })
                .map(|(_, path)| path.as_path())
        } else {
            candidates.first().map(|(_, path)| path.as_path())
        }
    }
}

fn icon_search_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let home = PathBuf::from(home);
        roots.push(home.join(".icons"));
    }
    for data_root in xdg_data_roots() {
        roots.push(data_root.join("icons"));
    }
    roots.push(PathBuf::from("/usr/share/pixmaps"));
    roots
}

fn icon_score(path: &Path) -> u32 {
    let text = path.to_string_lossy().to_ascii_lowercase();
    let ext_score = match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => 30,
        Some("svg") => 25,
        Some("svgz") => 20,
        _ => 0,
    };
    let size_score = if text.contains("/64x64/") || text.contains("/48x48/") {
        100
    } else if text.contains("/128x128/") {
        90
    } else if text.contains("/scalable/") {
        80
    } else if text.contains("/256x256/") {
        70
    } else if text.contains("/32x32/") {
        50
    } else if text.contains("/24x24/") || text.contains("/22x22/") {
        30
    } else if text.contains("/16x16/") {
        10
    } else {
        60
    };
    let theme_score = if text.contains("/hicolor/") { 10 } else { 0 };
    size_score + ext_score + theme_score
}

fn index_dir(
    dir: &Path,
    depth: usize,
    visited_dirs: &mut HashSet<(u64, u64)>,
    index: &mut IconIndex,
) {
    if depth > 6 {
        return;
    }
    let Ok(dir_meta) = fs::metadata(dir) else {
        return;
    };
    if !dir_meta.is_dir() || !visited_dirs.insert((dir_meta.dev(), dir_meta.ino())) {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            index_dir(&path, depth + 1, visited_dirs, index);
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if !matches!(ext.to_ascii_lowercase().as_str(), "png" | "svg" | "svgz") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let score = icon_score(&path);
        index
            .entries
            .entry(stem.to_ascii_lowercase())
            .or_default()
            .push((score, path));
    }
}

fn cached_icon_lookup(name: &str) -> Option<PathBuf> {
    if Path::new(name).is_absolute() {
        return Some(PathBuf::from(name));
    }
    static INDEX: OnceLock<Mutex<(Instant, IconIndex)>> = OnceLock::new();
    let lock = INDEX.get_or_init(|| Mutex::new((Instant::now(), IconIndex::discover())));
    let mut guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.0.elapsed() >= CACHE_TTL {
        *guard = (Instant::now(), IconIndex::discover());
    }
    guard.1.lookup(name).map(Path::to_path_buf)
}

pub(crate) fn load_icon(key: &str) -> Result<Option<IconData>> {
    let path = if let Some(raw_path) = key.strip_prefix("linux:path:") {
        Some(validate_safe_path(raw_path)?.to_path_buf())
    } else if let Some(name) = key.strip_prefix("linux:icon:") {
        let _ = validate_safe_path(name)?;
        cached_icon_lookup(name)
    } else {
        return Err(ProcsError::InvalidIconKey(key.to_owned()));
    };
    let Some(path) = path else {
        return Ok(None);
    };
    read_validated_icon(&path)
}

fn read_validated_icon(path: &Path) -> Result<Option<IconData>> {
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !meta.is_file() {
        return Ok(None);
    }
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("svgz") => {
            let mut decoder = GzDecoder::new(file.take((MAX_ICON_FILE_BYTES + 1) as u64))
                .take((MAX_ICON_FILE_BYTES + 1) as u64);
            let mut bytes = Vec::new();
            if decoder.read_to_end(&mut bytes).is_err() || bytes.len() > MAX_ICON_FILE_BYTES {
                return Ok(None);
            }
            Ok(is_valid_svg(&bytes).then_some(IconData::Svg(bytes)))
        }
        Some("svg") => {
            let Some(bytes) = read_bounded(file)? else {
                return Ok(None);
            };
            Ok(is_valid_svg(&bytes).then_some(IconData::Svg(bytes)))
        }
        Some("png") => {
            let Some(bytes) = read_bounded(file)? else {
                return Ok(None);
            };
            Ok(is_png_magic(&bytes).then_some(IconData::Png(bytes)))
        }
        _ => {
            let Some(bytes) = read_bounded(file)? else {
                return Ok(None);
            };
            if is_png_magic(&bytes) {
                Ok(Some(IconData::Png(bytes)))
            } else if is_valid_svg(&bytes) {
                Ok(Some(IconData::Svg(bytes)))
            } else {
                Ok(None)
            }
        }
    }
}

fn read_bounded(file: File) -> Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    file.take((MAX_ICON_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_ICON_FILE_BYTES {
        return Ok(None);
    }
    Ok(Some(bytes))
}

fn has_known_icon_extension(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            matches!(
                extension.to_ascii_lowercase().as_str(),
                "png" | "svg" | "svgz" | "xpm"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn classifies_current_system_and_other_users() {
        let users = Users::from_passwd(
            1000,
            "root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000::/home/user:/bin/bash\nother:x:1001:1001::/home/other:/bin/bash\nservice:x:1200:1200::/:/usr/sbin/nologin\n",
        );
        assert_eq!(users.owner(Some(1000)).kind, OwnerKind::CurrentUser);
        assert_eq!(users.owner(Some(1000)).name.as_deref(), Some("user"));
        assert_eq!(users.owner(Some(1001)).kind, OwnerKind::OtherUser);
        assert_eq!(users.owner(Some(1200)).kind, OwnerKind::System);
        assert_eq!(users.owner(Some(0)).kind, OwnerKind::System);
        assert_eq!(users.owner(None).kind, OwnerKind::Unknown);
    }

    #[cfg(feature = "control")]
    #[test]
    fn terminates_a_child_process_and_rejects_system_pids() {
        assert!(LinuxProvider::new().terminate_process(0).is_err());
        assert!(LinuxProvider::new().terminate_process(1).is_err());
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let result = LinuxProvider::new().terminate_process(child.id());
        if result.is_err() {
            let _ = child.kill();
        }
        result.unwrap();
        assert!(!child.wait().unwrap().success());
    }

    #[test]
    fn parses_desktop_name_icon_and_executable() {
        let entry = parse_desktop(
            "firefox.desktop",
            "[Desktop Entry]\nType=Application\nName=Firefox\nIcon=firefox\nTryExec=firefox\nExec=env MOZ_ENABLE_WAYLAND=1 \"/usr/lib/firefox/firefox\" %u\nNoDisplay=false\nX-Flatpak=org.mozilla.firefox\n",
        )
        .unwrap();
        assert_eq!(entry.name, "Firefox");
        assert_eq!(entry.icon.as_deref(), Some("firefox"));
        assert!(!entry.no_display);
        assert_eq!(entry.flatpak_id.as_deref(), Some("org.mozilla.firefox"));
        assert_eq!(
            entry.executable_names,
            vec!["firefox".to_owned(), "firefox".to_owned()]
        );
    }

    #[test]
    fn ignores_hidden_and_actions_and_parses_quoted_spaces() {
        assert!(parse_desktop(
            "gone.desktop",
            "[Desktop Entry]\nType=Application\nName=Gone\nHidden=true\n"
        )
        .is_none());
        let entry = parse_desktop(
            "app.desktop",
            "[Desktop Action New]\nName=Wrong\n[Desktop Entry]\nName=My App\nExec=\"/opt/My App/my-app\" --flag\nNoDisplay=true\n",
        )
        .unwrap();
        assert_eq!(entry.name, "My App");
        assert!(entry.no_display);
        assert_eq!(entry.executable_names, vec!["my-app".to_owned()]);
        assert_eq!(
            executable_name("/usr/bin/flatpak run org.telegram.desktop"),
            None
        );
    }

    #[test]
    fn parses_stat_with_spaces_parens_and_rejects_malformed() {
        let stat = parse_stat("123 (Web Content (1)) S 100 123 123 0 -1 4194304 10 0 0 0 15 25 0 0 20 0 4 0 500 1024 10").unwrap();
        assert_eq!(stat.name, "Web Content (1)");
        assert_eq!(stat.ppid, Some(100));
        assert_eq!(stat.ticks, 40);
        assert!(parse_stat("123 )bad( S").is_err());
        assert!(parse_stat("123 (short) S 1 2").is_err());
    }

    #[test]
    fn strips_deleted_suffix_and_unescapes_systemd_units() {
        assert_eq!(
            clean_exe_path(PathBuf::from("/usr/lib/firefox/firefox (deleted)")),
            PathBuf::from("/usr/lib/firefox/firefox")
        );
        assert_eq!(
            unescape_systemd_unit("app-org.telegram.desktop\\x2d123.scope"),
            "app-org.telegram.desktop-123.scope"
        );
        assert!(unit_matches_desktop_id("app-firefox-1234.scope", "firefox"));
        assert!(!unit_matches_desktop_id("app-firefox-1234.scope", "app"));
    }

    #[test]
    fn matches_zed_editor_to_reverse_domain_desktop_id() {
        let entry = parse_desktop(
            "dev.zed.Zed.desktop",
            "[Desktop Entry]\nType=Application\nName=Zed\nTryExec=zeditor\nIcon=zed\n",
        )
        .unwrap();
        let database = DesktopDatabase {
            entries: vec![entry],
        };
        let matched = database.find_match(
            Some(Path::new("/usr/lib/zed/zed-editor")),
            &["/usr/lib/zed/zed-editor".to_owned()],
            Some("app-niri-noctalia-1567.scope"),
            None,
        );
        assert_eq!(matched.map(|entry| entry.name.as_str()), Some("Zed"));
    }

    #[test]
    fn reverse_domain_icon_name_is_not_mistaken_for_a_file_extension() {
        assert!(!has_known_icon_extension("ru.yandex.Browser"));
        assert!(!has_known_icon_extension("org.telegram.desktop"));
        assert!(has_known_icon_extension("firefox.png"));
        assert!(has_known_icon_extension("Alacritty.SVG"));
    }

    #[test]
    fn reads_flatpak_id_from_systemd_scope() {
        assert_eq!(
            flatpak_id(Some("app-flatpak-org.telegram.desktop-4210.scope"), &[]),
            Some("org.telegram.desktop".to_owned())
        );
    }

    #[test]
    fn loads_svgz_and_rejects_oversized_or_bad_magic_icons() {
        let dir = std::env::temp_dir().join(format!("procs-icon-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let svgz_path = dir.join("app.svgz");
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>")
            .unwrap();
        fs::write(&svgz_path, encoder.finish().unwrap()).unwrap();
        let icon = load_icon(&format!("linux:path:{}", svgz_path.display())).unwrap();
        assert!(matches!(icon, Some(IconData::Svg(_))));

        let fake_png = dir.join("fake.png");
        fs::write(&fake_png, b"not-a-png").unwrap();
        assert_eq!(
            load_icon(&format!("linux:path:{}", fake_png.display())).unwrap(),
            None
        );

        let huge_png = dir.join("huge.png");
        let mut huge = b"\x89PNG\r\n\x1a\n".to_vec();
        huge.resize(MAX_ICON_FILE_BYTES + 100, 0);
        fs::write(&huge_png, huge).unwrap();
        assert_eq!(
            load_icon(&format!("linux:path:{}", huge_png.display())).unwrap(),
            None
        );

        assert!(load_icon("linux:path:/tmp/../etc/passwd").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
