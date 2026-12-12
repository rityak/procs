use crate::model::{
    AppGroup, GroupStats, LinuxAppMeta, MacosAppMeta, OsKind, PlatformMeta, ProcessInfo,
    WindowsAppMeta,
};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub(crate) struct ProcessEntry {
    pub process: ProcessInfo,
    pub is_gui: bool,
    pub display_name: Option<String>,
    pub icon_key: Option<String>,
    pub cgroup_unit: Option<String>,
    pub desktop_id: Option<String>,
    pub flatpak_id: Option<String>,
    pub uid: Option<u32>,
    pub app_user_model_id: Option<String>,
    pub file_description: Option<String>,
    pub company_name: Option<String>,
    pub session_id: Option<u32>,
    pub is_uwp: bool,
    pub started_at_ms: Option<u64>,
    pub bundle_id: Option<String>,
    /// Outermost `.app` directory. Grouping keys off [`Self::bundle_id`].
    #[allow(dead_code)]
    pub bundle_path: Option<PathBuf>,
}

impl ProcessEntry {
    #[cfg(test)]
    pub(crate) fn bare(pid: u32, ppid: Option<u32>, name: &str, exe_path: &str) -> Self {
        Self {
            process: ProcessInfo {
                pid,
                ppid,
                name: name.to_owned(),
                exe_path: Some(PathBuf::from(exe_path)),
                cmdline: vec![exe_path.to_owned()],
                owner: crate::ProcessOwner::default(),
                stats: None,
            },
            is_gui: false,
            display_name: None,
            icon_key: None,
            cgroup_unit: None,
            desktop_id: None,
            flatpak_id: None,
            uid: None,
            app_user_model_id: None,
            file_description: None,
            company_name: None,
            session_id: None,
            is_uwp: false,
            started_at_ms: None,
            bundle_id: None,
            bundle_path: None,
        }
    }
}

struct LinuxDesktopMaps {
    by_scope_and_exe: HashMap<(String, String), String>,
    by_exe: HashMap<String, String>,
    by_private_dir: HashMap<String, String>,
    by_flatpak: HashMap<String, String>,
}

impl LinuxDesktopMaps {
    fn from_entries(entries: &[ProcessEntry], os: OsKind) -> Self {
        if os != OsKind::Linux {
            return Self {
                by_scope_and_exe: HashMap::new(),
                by_exe: HashMap::new(),
                by_private_dir: HashMap::new(),
                by_flatpak: HashMap::new(),
            };
        }
        let mut by_scope_and_exe = HashMap::new();
        let mut by_exe = HashMap::new();
        let mut by_private_dir = HashMap::new();
        let mut by_flatpak = HashMap::new();
        for entry in entries {
            let Some(desktop) = entry.desktop_id.as_ref() else {
                continue;
            };
            if let Some(exe) = normalized_exe(entry.process.exe_path.as_deref(), os) {
                let global = scope_owner(entry.cgroup_unit.as_deref(), entry.process.pid)
                    || direct_desktop_exe(desktop, &exe);
                if global {
                    by_exe.insert(exe.clone(), desktop.clone());
                }
                if let Some(unit) = entry.cgroup_unit.as_ref() {
                    by_scope_and_exe.insert((unit.clone(), exe), desktop.clone());
                }
            }
            if let Some(dir) = private_app_directory(entry.process.exe_path.as_deref()) {
                by_private_dir.insert(dir, desktop.clone());
            }
            if let Some(fid) = entry.flatpak_id.as_ref() {
                by_flatpak.insert(fid.clone(), desktop.clone());
            }
        }
        Self {
            by_scope_and_exe,
            by_exe,
            by_private_dir,
            by_flatpak,
        }
    }
}

pub(crate) fn group_processes(
    entries: Vec<ProcessEntry>,
    os: OsKind,
    include_processes: bool,
    include_stats: bool,
) -> Vec<AppGroup> {
    let by_pid: HashMap<u32, usize> = entries
        .iter()
        .enumerate()
        .map(|(index, entry)| (entry.process.pid, index))
        .collect();
    let mut grouped: BTreeMap<String, Vec<ProcessEntry>> = BTreeMap::new();
    let linux_maps = LinuxDesktopMaps::from_entries(&entries, os);

    for (index, entry) in entries.iter().enumerate() {
        let key = match os {
            OsKind::Linux => linux_group_key(&entries, &by_pid, index, entry, &linux_maps),
            OsKind::Windows => entry
                .app_user_model_id
                .as_deref()
                .filter(|id| !id.is_empty())
                .map(|id| format!("aumid:{}", id.to_lowercase()))
                .unwrap_or_else(|| fallback_key(&entries, &by_pid, index, os)),
            OsKind::Macos => macos_group_key(&entries, &by_pid, index, entry, os),
        };
        grouped.entry(key).or_default().push(entry.clone());
    }

    let mut apps: Vec<AppGroup> = grouped
        .into_iter()
        .map(|(key, mut group)| {
            group.sort_by_key(|entry| entry.process.pid);
            let representative = pick_representative(&group, os);
            let name = representative
                .display_name
                .clone()
                .or_else(|| group.iter().find_map(|entry| entry.display_name.clone()))
                .or_else(|| representative.file_description.clone())
                .or_else(|| {
                    group
                        .iter()
                        .find_map(|entry| entry.file_description.clone())
                })
                .unwrap_or_else(|| display_name(&representative.process));
            let shell_representative =
                is_shell_or_interpreter_exe(representative.process.exe_path.as_deref());
            let icon_key = if shell_representative {
                None
            } else {
                representative
                    .icon_key
                    .clone()
                    .or_else(|| group.iter().find_map(|entry| entry.icon_key.clone()))
            };
            let id = stable_id(representative, &key, os);
            let mut pids: Vec<u32> = group.iter().map(|entry| entry.process.pid).collect();
            pids.sort_unstable();
            let stats = include_stats.then(|| GroupStats {
                cpu_usage_percent: group
                    .iter()
                    .filter_map(|entry| entry.process.stats.as_ref())
                    .map(|stats| stats.cpu_usage_percent)
                    .sum(),
                memory_rss_bytes: group
                    .iter()
                    .filter_map(|entry| entry.process.stats.as_ref())
                    .map(|stats| stats.memory_rss_bytes)
                    .sum(),
                process_count: pids.len(),
            });
            let platform = match os {
                OsKind::Linux => PlatformMeta::Linux(LinuxAppMeta {
                    cgroup_unit: representative.cgroup_unit.clone(),
                    desktop_id: representative.desktop_id.clone(),
                    flatpak_id: representative.flatpak_id.clone(),
                    uid: representative.uid,
                }),
                OsKind::Windows => PlatformMeta::Windows(WindowsAppMeta {
                    app_user_model_id: representative.app_user_model_id.clone(),
                    file_description: representative.file_description.clone(),
                    company_name: representative.company_name.clone(),
                    session_id: representative.session_id,
                    is_uwp: group.iter().any(|entry| entry.is_uwp),
                }),
                OsKind::Macos => PlatformMeta::Macos(MacosAppMeta {
                    // A shell split out of an .app must not keep the app bundle id.
                    bundle_id: if shell_representative {
                        None
                    } else {
                        representative.bundle_id.clone().filter(|id| !id.is_empty())
                    },
                }),
            };
            AppGroup {
                id,
                name,
                exe_path: representative.process.exe_path.clone(),
                is_gui: group.iter().any(|entry| entry.is_gui),
                owner: group_owner(&group),
                pids,
                processes: if include_processes {
                    group.iter().map(|entry| entry.process.clone()).collect()
                } else {
                    Vec::new()
                },
                stats,
                icon_key,
                platform,
            }
        })
        .collect();
    apps.sort_by(|left, right| {
        left.name
            .to_lowercase()
            .cmp(&right.name.to_lowercase())
            .then_with(|| left.id.cmp(&right.id))
    });
    apps
}

fn macos_group_key(
    entries: &[ProcessEntry],
    by_pid: &HashMap<u32, usize>,
    index: usize,
    entry: &ProcessEntry,
    os: OsKind,
) -> String {
    if is_shell_or_interpreter_exe(entry.process.exe_path.as_deref()) {
        return fallback_key(entries, by_pid, index, os);
    }
    entry
        .bundle_id
        .as_deref()
        .filter(|id| !id.is_empty())
        .map(|id| format!("bundle:{id}"))
        .unwrap_or_else(|| fallback_key(entries, by_pid, index, os))
}

fn linux_group_key(
    entries: &[ProcessEntry],
    by_pid: &HashMap<u32, usize>,
    index: usize,
    entry: &ProcessEntry,
    maps: &LinuxDesktopMaps,
) -> String {
    let os = OsKind::Linux;
    let inherited_desktop = entry.cgroup_unit.as_ref().and_then(|unit| {
        normalized_exe(entry.process.exe_path.as_deref(), os)
            .and_then(|exe| maps.by_scope_and_exe.get(&(unit.clone(), exe)).cloned())
    });
    let own_dir = private_app_directory(entry.process.exe_path.as_deref());
    let own_desktop = entry
        .desktop_id
        .clone()
        .or(inherited_desktop)
        .or_else(|| {
            entry
                .flatpak_id
                .as_deref()
                .and_then(|fid| maps.by_flatpak.get(fid).cloned())
        })
        .or_else(|| {
            normalized_exe(entry.process.exe_path.as_deref(), os)
                .and_then(|exe| maps.by_exe.get(&exe).cloned())
        })
        .or_else(|| {
            own_dir
                .as_ref()
                .and_then(|directory| maps.by_private_dir.get(directory).cloned())
        });
    let is_shell_or_cli = is_shell_or_interpreter_exe(entry.process.exe_path.as_deref());
    let ancestor_desktop = if own_desktop.is_none() && !is_shell_or_cli {
        find_linux_ancestor_desktop(entries, by_pid, entry, own_dir.as_deref(), &maps.by_exe)
    } else {
        None
    };
    own_desktop
        .or(ancestor_desktop)
        .map(|id| format!("desktop:{id}"))
        .or_else(|| entry.flatpak_id.as_ref().map(|id| format!("flatpak:{id}")))
        .or_else(|| {
            entry
                .cgroup_unit
                .as_deref()
                .filter(|unit| is_graphical_scope(unit) && !is_shell_or_cli)
                .map(|unit| format!("cgroup:{unit}"))
        })
        .unwrap_or_else(|| fallback_key(entries, by_pid, index, os))
}

fn find_linux_ancestor_desktop(
    entries: &[ProcessEntry],
    by_pid: &HashMap<u32, usize>,
    entry: &ProcessEntry,
    own_dir: Option<&str>,
    desktop_by_exe: &HashMap<String, String>,
) -> Option<String> {
    let mut current = entry.process.ppid.and_then(|pid| by_pid.get(&pid)).copied();
    let mut visited = 0;
    while let Some(parent_index) = current {
        let parent = &entries[parent_index];
        if is_shell_or_terminal_exe(parent.process.exe_path.as_deref()) {
            return None;
        }
        let same_private_dir = own_dir.is_some()
            && own_dir == private_app_directory(parent.process.exe_path.as_deref()).as_deref();
        let same_flatpak = entry.flatpak_id.is_some() && entry.flatpak_id == parent.flatpak_id;
        let same_app_scope = entry.cgroup_unit.as_deref().is_some_and(|unit| {
            is_graphical_scope(unit) && parent.cgroup_unit.as_deref() == Some(unit)
        });
        if same_private_dir || same_flatpak || same_app_scope {
            let found = parent.desktop_id.clone().or_else(|| {
                normalized_exe(parent.process.exe_path.as_deref(), OsKind::Linux)
                    .and_then(|exe| desktop_by_exe.get(&exe).cloned())
            });
            if found.is_some() {
                return found;
            }
        }
        visited += 1;
        if visited > entries.len() {
            break;
        }
        current = parent
            .process
            .ppid
            .and_then(|pid| by_pid.get(&pid))
            .copied();
    }
    None
}

fn pick_representative(group: &[ProcessEntry], os: OsKind) -> &ProcessEntry {
    let non_wrapper = |entry: &&ProcessEntry| !is_wrapper_exe(entry.process.exe_path.as_deref());
    let matches_desktop = |entry: &&ProcessEntry| {
        entry.desktop_id.as_deref().is_some_and(|desktop| {
            normalized_exe(entry.process.exe_path.as_deref(), os)
                .is_some_and(|exe| direct_desktop_exe(desktop, &exe))
        })
    };

    group
        .iter()
        .find(|entry| non_wrapper(entry) && entry.is_gui && matches_desktop(entry))
        .or_else(|| {
            group
                .iter()
                .find(|entry| non_wrapper(entry) && matches_desktop(entry))
        })
        .or_else(|| {
            group
                .iter()
                .find(|entry| non_wrapper(entry) && entry.is_gui && entry.display_name.is_some())
        })
        .or_else(|| {
            group.iter().find(|entry| {
                non_wrapper(entry)
                    && entry.process.exe_path.is_some()
                    && entry.display_name.is_some()
            })
        })
        .or_else(|| {
            group.iter().find(|entry| {
                non_wrapper(entry) && entry.is_gui && entry.process.exe_path.is_some()
            })
        })
        .or_else(|| {
            group
                .iter()
                .find(|entry| non_wrapper(entry) && entry.process.exe_path.is_some())
        })
        .or_else(|| group.iter().find(|entry| entry.is_gui))
        .unwrap_or(&group[0])
}

fn fallback_key(
    entries: &[ProcessEntry],
    by_pid: &HashMap<u32, usize>,
    index: usize,
    os: OsKind,
) -> String {
    let entry = &entries[index];
    let executable = normalized_exe(entry.process.exe_path.as_deref(), os);

    if os == OsKind::Windows {
        return windows_fallback_key(entries, by_pid, index, entry, executable.as_deref());
    }

    let mut current = Some(index);
    let mut visited = 0;
    let mut root = index;
    while let Some(current_index) = current {
        if visited > entries.len() {
            break;
        }
        let Some(parent_index) = entries[current_index]
            .process
            .ppid
            .and_then(|pid| by_pid.get(&pid))
            .copied()
        else {
            break;
        };
        if parent_index == current_index {
            break;
        }
        let parent_entry = &entries[parent_index];
        let same_executable = normalized_exe(parent_entry.process.exe_path.as_deref(), os)
            .as_deref()
            == executable.as_deref()
            && executable.is_some();
        if same_executable {
            root = parent_index;
            current = Some(parent_index);
            visited += 1;
        } else {
            break;
        }
    }

    match normalized_exe(entries[root].process.exe_path.as_deref(), os) {
        Some(path) => format!("tree:{path}"),
        None => format!("pid:{}", entries[root].process.pid),
    }
}

fn windows_fallback_key(
    entries: &[ProcessEntry],
    by_pid: &HashMap<u32, usize>,
    index: usize,
    entry: &ProcessEntry,
    executable: Option<&str>,
) -> String {
    let own_dir = windows_install_dir(entry.process.exe_path.as_deref());
    let mut current = Some(index);
    let mut visited = 0;
    let mut root = index;

    while let Some(current_index) = current {
        if visited > entries.len() {
            break;
        }
        let current_entry = &entries[current_index];
        let Some(parent_index) = current_entry
            .process
            .ppid
            .and_then(|pid| by_pid.get(&pid))
            .copied()
        else {
            break;
        };
        if parent_index == current_index {
            break;
        }
        let parent_entry = &entries[parent_index];
        if !creation_order_valid(parent_entry, current_entry) {
            break;
        }
        if is_windows_launcher_exe(parent_entry.process.exe_path.as_deref()) {
            break;
        }
        let parent_exe = normalized_exe(parent_entry.process.exe_path.as_deref(), OsKind::Windows);
        let same_executable = executable.is_some() && parent_exe.as_deref() == executable;
        let same_app_dir = !entry.is_gui
            && own_dir.is_some()
            && own_dir == windows_install_dir(parent_entry.process.exe_path.as_deref());
        if same_executable || same_app_dir {
            root = parent_index;
            current = Some(parent_index);
            visited += 1;
        } else {
            break;
        }
    }

    match normalized_exe(entries[root].process.exe_path.as_deref(), OsKind::Windows) {
        Some(path) => format!("tree:{path}"),
        None => format!("pid:{}", entries[root].process.pid),
    }
}

fn creation_order_valid(parent: &ProcessEntry, child: &ProcessEntry) -> bool {
    match (parent.started_at_ms, child.started_at_ms) {
        (Some(parent_time), Some(child_time)) => parent_time <= child_time,
        _ => true,
    }
}

fn windows_install_dir(path: Option<&Path>) -> Option<String> {
    let raw = path?.to_string_lossy().replace('/', "\\").to_lowercase();
    let trimmed_prefix = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let (parent, _) = trimmed_prefix.rsplit_once('\\')?;
    let trimmed = parent.trim_end_matches('\\');
    if trimmed.is_empty()
        || trimmed.ends_with(':')
        || trimmed.ends_with(r"\windows")
        || trimmed.ends_with(r"\windows\system32")
        || trimmed.ends_with(r"\windows\syswow64")
    {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn exe_stem_lower(path: Option<&Path>) -> Option<String> {
    let raw = path?.to_string_lossy();
    let base = raw.rsplit(['/', '\\']).next()?.to_lowercase();
    Some(base.strip_suffix(".exe").unwrap_or(&base).to_owned())
}

pub(crate) fn is_wrapper_exe(path: Option<&Path>) -> bool {
    let Some(name) = exe_stem_lower(path) else {
        return false;
    };
    matches!(
        name.as_str(),
        "bwrap"
            | "xdg-dbus-proxy"
            | "snap-confine"
            | "apprun"
            | "sh"
            | "bash"
            | "dash"
            | "zsh"
            | "fish"
            | "env"
            | "flatpak"
            | "flatpak-spawn"
            | "steam-runtime-launcher-service"
            | "pressure-vessel-wrap"
            | "pressure-vessel-adverb"
            | "srt-bwrap"
            | "dbus-run-session"
    )
}

pub(crate) fn is_shell_or_interpreter_exe(path: Option<&Path>) -> bool {
    let Some(name) = exe_stem_lower(path) else {
        return false;
    };
    matches!(
        name.as_str(),
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "fish"
            | "csh"
            | "tcsh"
            | "ksh"
            | "ash"
            | "nu"
            | "nushell"
            | "elvish"
            | "xonsh"
            | "tmux"
            | "screen"
            | "node"
            | "deno"
            | "bun"
            | "ruby"
            | "perl"
            | "curl"
            | "wget"
            | "ssh"
            | "git"
    ) || name == "python"
        || name.starts_with("python3")
        || name.starts_with("python2")
}

pub(crate) fn is_shell_or_terminal_exe(path: Option<&Path>) -> bool {
    if is_shell_or_interpreter_exe(path) {
        return true;
    }
    let Some(name) = exe_stem_lower(path) else {
        return false;
    };
    matches!(
        name.as_str(),
        "alacritty"
            | "kitty"
            | "foot"
            | "wezterm"
            | "wezterm-gui"
            | "ghostty"
            | "gnome-terminal"
            | "gnome-terminal-server"
            | "konsole"
            | "xterm"
            | "urxvt"
            | "st"
            | "terminator"
            | "tilix"
            | "rio"
            | "warp-terminal"
    )
}

fn is_windows_launcher_exe(path: Option<&Path>) -> bool {
    let Some(name) = exe_stem_lower(path) else {
        return true;
    };
    matches!(
        name.as_str(),
        "explorer"
            | "cmd"
            | "powershell"
            | "pwsh"
            | "windowsterminal"
            | "wt"
            | "conhost"
            | "svchost"
            | "services"
            | "taskhostw"
            | "sihost"
            | "runtimebroker"
            | "wsl"
            | "startmenuexperiencehost"
            | "searchhost"
            | "shellexperiencehost"
            | "openwith"
            | "dllhost"
            | "applicationframehost"
            | "wininit"
            | "winlogon"
            | "userinit"
    )
}

fn stable_id(entry: &ProcessEntry, fallback: &str, os: OsKind) -> String {
    match os {
        OsKind::Linux => entry
            .flatpak_id
            .clone()
            .or_else(|| {
                entry
                    .desktop_id
                    .as_deref()
                    .map(|id| id.trim_end_matches(".desktop").to_owned())
            })
            .or_else(|| {
                entry
                    .process
                    .exe_path
                    .as_deref()
                    .and_then(|path| normalized_exe(Some(path), os))
            })
            .unwrap_or_else(|| fallback.to_owned()),
        OsKind::Windows => entry
            .app_user_model_id
            .clone()
            .or_else(|| {
                entry
                    .process
                    .exe_path
                    .as_deref()
                    .and_then(|path| normalized_exe(Some(path), os))
            })
            .unwrap_or_else(|| fallback.to_owned()),
        OsKind::Macos => {
            // A shell inside an .app must not reuse the application's id.
            let bundled = entry
                .bundle_id
                .clone()
                .filter(|id| !id.is_empty())
                .filter(|_| !is_shell_or_interpreter_exe(entry.process.exe_path.as_deref()));
            bundled
                .or_else(|| {
                    entry
                        .process
                        .exe_path
                        .as_deref()
                        .and_then(|path| normalized_exe(Some(path), os))
                })
                .unwrap_or_else(|| fallback.to_owned())
        }
    }
}

pub(crate) fn normalized_exe(path: Option<&Path>, os: OsKind) -> Option<String> {
    let path = path?.to_string_lossy();
    let path = if os == OsKind::Windows {
        path.replace('/', "\\").to_lowercase()
    } else {
        path.into_owned()
    };
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    (!path.is_empty()).then(|| path.to_owned())
}

fn scope_owner(unit: Option<&str>, pid: u32) -> bool {
    unit.and_then(|unit| unit.strip_suffix(".scope"))
        .and_then(|unit| unit.rsplit_once('-'))
        .is_some_and(|(_, suffix)| suffix == pid.to_string())
}

fn direct_desktop_exe(desktop_id: &str, exe: &str) -> bool {
    let desktop = desktop_id.trim_end_matches(".desktop").to_lowercase();
    let short = desktop.rsplit('.').next().unwrap_or(&desktop);
    let compact_tail = desktop
        .rsplit('.')
        .take(2)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<String>()
        .replace(['-', '_'], "");
    let executable = Path::new(exe)
        .file_stem()
        .map(|name| name.to_string_lossy().to_lowercase());
    executable.is_some_and(|executable| {
        let compact_executable = executable.replace(['-', '_'], "");
        (!compact_tail.is_empty() && compact_executable == compact_tail)
            || [desktop.as_str(), short].into_iter().any(|candidate| {
                executable == candidate
                    || executable
                        .strip_prefix(candidate)
                        .is_some_and(|suffix| suffix.starts_with(['-', '_']))
            })
    })
}

fn private_app_directory(path: Option<&Path>) -> Option<String> {
    let parent = path?.parent()?;
    let directory = parent.to_string_lossy().trim_end_matches('/').to_owned();
    if directory.is_empty()
        || matches!(
            directory.as_str(),
            "/bin"
                | "/sbin"
                | "/usr/bin"
                | "/usr/sbin"
                | "/usr/local/bin"
                | "/usr/lib"
                | "/usr/lib64"
                | "/opt"
        )
    {
        None
    } else {
        Some(directory)
    }
}

pub(crate) fn is_graphical_scope(unit: &str) -> bool {
    let name = unit.rsplit('/').next().unwrap_or(unit);
    (name.starts_with("app-") && name.ends_with(".scope"))
        || name.starts_with("snap.")
        || name.contains("flatpak")
}

fn group_owner(group: &[ProcessEntry]) -> crate::OwnerKind {
    group.iter().map(|entry| entry.process.owner.kind).fold(
        crate::OwnerKind::Unknown,
        |combined, current| {
            if current == crate::OwnerKind::Unknown {
                combined
            } else if combined == crate::OwnerKind::Unknown {
                current
            } else if combined == current {
                combined
            } else {
                crate::OwnerKind::Mixed
            }
        },
    )
}

fn display_name(process: &ProcessInfo) -> String {
    process
        .exe_path
        .as_deref()
        .and_then(Path::file_stem)
        .map(|stem| stem.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| process.name.trim_end_matches(".exe").to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProcessStats;

    #[test]
    fn groups_five_browser_processes_by_linux_cgroup() {
        let mut entries = Vec::new();
        for pid in [100, 101, 102, 103, 104] {
            let mut entry = ProcessEntry::bare(
                pid,
                (pid != 100).then_some(100),
                "chromium",
                "/opt/chromium/chrome",
            );
            entry.cgroup_unit = Some("app-chromium.scope".to_owned());
            entry.is_gui = pid == 100;
            entry.display_name = (pid == 100).then(|| "Chromium".to_owned());
            entry.desktop_id = (pid == 100).then(|| "chromium.desktop".to_owned());
            entry.process.stats = Some(ProcessStats {
                cpu_usage_percent: 1.5,
                memory_rss_bytes: 100,
            });
            entries.push(entry);
        }

        let apps = group_processes(entries, OsKind::Linux, true, true);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].name, "Chromium");
        assert_eq!(apps[0].id, "chromium");
        assert_eq!(apps[0].pids, vec![100, 101, 102, 103, 104]);
        assert_eq!(apps[0].processes.len(), 5);
        let stats = apps[0].stats.as_ref().unwrap();
        assert_eq!(stats.process_count, 5);
        assert_eq!(stats.memory_rss_bytes, 500);
        assert!((stats.cpu_usage_percent - 7.5).abs() < f32::EPSILON);
    }

    #[test]
    fn groups_linux_fallback_by_parent_and_executable() {
        let mut parent = ProcessEntry::bare(20, Some(1), "firefox", "/usr/lib/firefox/firefox");
        parent.is_gui = true;
        let child = ProcessEntry::bare(21, Some(20), "firefox", "/usr/lib/firefox/firefox");
        let other = ProcessEntry::bare(22, Some(1), "firefox", "/usr/lib/firefox/firefox");

        let apps = group_processes(vec![parent, child, other], OsKind::Linux, false, false);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].pids, vec![20, 21, 22]);
        assert!(apps[0].is_gui);
        assert!(apps[0].processes.is_empty());
        assert!(apps[0].stats.is_none());
    }

    #[test]
    fn merges_independent_service_groups_with_the_same_executable() {
        let mut pipewire = ProcessEntry::bare(50, Some(1), "pipewire", "/usr/bin/pipewire");
        pipewire.cgroup_unit = Some("pipewire.service".to_owned());
        let mut pulse = ProcessEntry::bare(51, Some(1), "pipewire-pulse", "/usr/bin/pipewire");
        pulse.cgroup_unit = Some("pipewire-pulse.service".to_owned());

        let apps = group_processes(vec![pipewire, pulse], OsKind::Linux, false, false);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].pids, vec![50, 51]);
    }

    #[test]
    fn scoped_shells_do_not_create_global_desktop_rules() {
        let mut terminal = ProcessEntry::bare(60, Some(1), "alacritty", "/usr/bin/alacritty");
        terminal.is_gui = true;
        terminal.display_name = Some("Alacritty".to_owned());
        terminal.desktop_id = Some("Alacritty.desktop".to_owned());
        terminal.icon_key = Some("linux:icon:Alacritty".to_owned());
        terminal.cgroup_unit = Some("app-alacritty-60.scope".to_owned());
        let mut child_shell = ProcessEntry::bare(61, Some(60), "fish", "/usr/bin/fish");
        child_shell.display_name = Some("Alacritty".to_owned());
        child_shell.desktop_id = Some("Alacritty.desktop".to_owned());
        child_shell.cgroup_unit = Some("app-alacritty-60.scope".to_owned());
        let unrelated_shell = ProcessEntry::bare(62, Some(1), "fish", "/usr/bin/fish");

        let apps = group_processes(
            vec![terminal, child_shell, unrelated_shell],
            OsKind::Linux,
            false,
            false,
        );
        assert_eq!(apps.len(), 2);
        let terminal = apps.iter().find(|app| app.name == "Alacritty").unwrap();
        assert_eq!(terminal.pids, vec![60, 61]);
        assert_eq!(terminal.exe_path, Some(PathBuf::from("/usr/bin/alacritty")));
        assert_eq!(terminal.icon_key.as_deref(), Some("linux:icon:Alacritty"));
        assert!(apps.iter().any(|app| app.pids == vec![62]));
    }

    #[test]
    fn terminal_does_not_swallow_cli_tools_in_linux_tree() {
        let mut terminal = ProcessEntry::bare(60, Some(1), "kitty", "/usr/bin/kitty");
        terminal.is_gui = true;
        terminal.display_name = Some("Kitty".to_owned());
        terminal.desktop_id = Some("kitty.desktop".to_owned());
        terminal.cgroup_unit = Some("app-kitty-60.scope".to_owned());
        let mut python = ProcessEntry::bare(61, Some(60), "python3", "/usr/bin/python3");
        python.cgroup_unit = Some("app-kitty-60.scope".to_owned());

        let apps = group_processes(vec![terminal, python], OsKind::Linux, false, false);
        assert_eq!(apps.len(), 2);
        assert!(apps.iter().any(|app| app.pids == vec![60] && app.is_gui));
        assert!(apps.iter().any(|app| app.pids == vec![61] && !app.is_gui));
    }

    #[test]
    fn desktop_identity_covers_inherited_scopes_and_helpers() {
        let mut root = ProcessEntry::bare(40, Some(1), "chrome", "/opt/chrome/chrome");
        root.is_gui = true;
        root.display_name = Some("Chrome".to_owned());
        root.desktop_id = Some("google-chrome.desktop".to_owned());
        root.cgroup_unit = Some("app-google-chrome-40.scope".to_owned());
        let mut renderer = ProcessEntry::bare(41, Some(40), "chrome", "/opt/chrome/chrome");
        renderer.cgroup_unit = Some("app-terminal-10.scope".to_owned());
        let mut crashpad = ProcessEntry::bare(42, Some(1), "crashpad", "/opt/chrome/crashpad");
        crashpad.cgroup_unit = Some("app-terminal-10.scope".to_owned());

        let apps = group_processes(vec![root, renderer, crashpad], OsKind::Linux, false, false);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].name, "Chrome");
        assert_eq!(apps[0].pids, vec![40, 41, 42]);
    }

    #[test]
    fn representative_skips_flatpak_bwrap_and_picks_real_binary() {
        let mut bwrap = ProcessEntry::bare(70, Some(1), "bwrap", "/usr/bin/bwrap");
        bwrap.flatpak_id = Some("org.telegram.desktop".to_owned());
        let mut telegram = ProcessEntry::bare(71, Some(70), "Telegram", "/app/bin/Telegram");
        telegram.is_gui = true;
        telegram.display_name = Some("Telegram".to_owned());
        telegram.desktop_id = Some("org.telegram.desktop.desktop".to_owned());
        telegram.flatpak_id = Some("org.telegram.desktop".to_owned());
        telegram.icon_key = Some("linux:icon:org.telegram.desktop".to_owned());

        let apps = group_processes(vec![bwrap, telegram], OsKind::Linux, false, false);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].exe_path, Some(PathBuf::from("/app/bin/Telegram")));
        assert_eq!(apps[0].name, "Telegram");
    }

    #[test]
    fn representative_matches_desktop_id_instead_of_scope_helper() {
        let mut helper = ProcessEntry::bare(70, Some(1), "cat", "/usr/bin/cat");
        helper.is_gui = true;
        helper.display_name = Some("Yandex Browser".to_owned());
        helper.desktop_id = Some("ru.yandex.Browser.desktop".to_owned());
        helper.icon_key = Some("linux:icon:ru.yandex.Browser".to_owned());
        let mut browser = ProcessEntry::bare(
            71,
            Some(70),
            "yandex_browser",
            "/app/yandex/browser/yandex_browser",
        );
        browser.is_gui = true;
        browser.display_name = Some("Yandex Browser".to_owned());
        browser.desktop_id = Some("ru.yandex.Browser.desktop".to_owned());
        browser.icon_key = Some("linux:icon:ru.yandex.Browser".to_owned());

        let apps = group_processes(vec![helper, browser], OsKind::Linux, false, false);
        assert_eq!(apps.len(), 1);
        assert_eq!(
            apps[0].exe_path,
            Some(PathBuf::from("/app/yandex/browser/yandex_browser"))
        );
        assert_eq!(apps[0].id, "ru.yandex.Browser");
    }

    #[test]
    fn windows_explorer_does_not_swallow_launched_apps() {
        let mut explorer =
            ProcessEntry::bare(10, Some(1), "explorer.exe", r"C:\Windows\explorer.exe");
        explorer.is_gui = true;
        explorer.file_description = Some("Windows Explorer".to_owned());
        let mut chrome = ProcessEntry::bare(
            20,
            Some(10),
            "chrome.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        );
        chrome.is_gui = true;
        chrome.file_description = Some("Google Chrome".to_owned());
        let firefox = ProcessEntry::bare(
            30,
            Some(10),
            "firefox.exe",
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
        );

        let apps = group_processes(
            vec![explorer, chrome, firefox],
            OsKind::Windows,
            false,
            false,
        );
        assert_eq!(apps.len(), 3);
    }

    #[test]
    fn windows_creation_time_prevents_pid_reuse_misgrouping() {
        let mut parent =
            ProcessEntry::bare(30, Some(1), "app.exe", r"C:\Program Files\App\app.exe");
        parent.is_gui = true;
        parent.started_at_ms = Some(2000);
        let mut child = ProcessEntry::bare(
            31,
            Some(30),
            "helper.exe",
            r"C:\Program Files\App\helper.exe",
        );
        child.started_at_ms = Some(1000);

        let apps = group_processes(vec![parent, child], OsKind::Windows, false, false);
        assert_eq!(apps.len(), 2);
    }

    #[test]
    fn group_owner_ignores_unknown_regardless_of_order() {
        let mut unknown = ProcessEntry::bare(1, None, "a", "/bin/a");
        let mut user = ProcessEntry::bare(2, Some(1), "a", "/bin/a");
        user.process.owner.kind = crate::OwnerKind::CurrentUser;
        unknown.process.owner.kind = crate::OwnerKind::Unknown;

        assert_eq!(
            group_owner(&[unknown.clone(), user.clone()]),
            crate::OwnerKind::CurrentUser
        );
        assert_eq!(group_owner(&[user, unknown]), crate::OwnerKind::CurrentUser);
    }

    #[test]
    fn groups_windows_tree_around_gui_parent_and_uses_file_description() {
        let mut root = ProcessEntry::bare(
            30,
            Some(1),
            "msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        );
        root.is_gui = true;
        root.file_description = Some("Microsoft Edge".to_owned());
        root.company_name = Some("Microsoft Corporation".to_owned());
        root.session_id = Some(1);
        let renderer = ProcessEntry::bare(
            31,
            Some(30),
            "msedge.exe",
            r"c:\program files\microsoft\edge\application\msedge.exe",
        );
        let utility = ProcessEntry::bare(
            32,
            Some(31),
            "helper.exe",
            r"C:\Program Files\Microsoft\Edge\Application\helper.exe",
        );
        let daemon = ProcessEntry::bare(33, Some(1), "service.exe", r"C:\service.exe");

        let apps = group_processes(
            vec![root, renderer, utility, daemon],
            OsKind::Windows,
            true,
            false,
        );
        assert_eq!(apps.len(), 2);
        let edge = apps
            .iter()
            .find(|app| app.name == "Microsoft Edge")
            .unwrap();
        assert_eq!(edge.pids, vec![30, 31, 32]);
        assert!(edge.is_gui);
        match &edge.platform {
            PlatformMeta::Windows(meta) => {
                assert_eq!(meta.company_name.as_deref(), Some("Microsoft Corporation"));
                assert_eq!(meta.session_id, Some(1));
            }
            other => panic!("unexpected platform: {other:?}"),
        }
    }

    #[test]
    fn macos_bundle_groups_chrome_with_its_helper_and_keeps_other_apps_and_shells() {
        let mut chrome = ProcessEntry::bare(
            100,
            Some(1),
            "Google Chrome",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        );
        chrome.is_gui = true;
        chrome.bundle_id = Some("com.google.Chrome".to_owned());
        chrome.bundle_path = Some(PathBuf::from("/Applications/Google Chrome.app"));
        chrome.icon_key = Some("macos:bundle:com.google.Chrome".to_owned());
        let mut helper = ProcessEntry::bare(
            101,
            Some(100),
            "Google Chrome Helper",
            "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
        );
        helper.bundle_id = Some("com.google.Chrome".to_owned());
        let mut firefox = ProcessEntry::bare(
            200,
            Some(1),
            "firefox",
            "/Applications/Firefox.app/Contents/MacOS/firefox",
        );
        firefox.is_gui = true;
        firefox.bundle_id = Some("org.mozilla.firefox".to_owned());
        let shell = ProcessEntry::bare(102, Some(100), "zsh", "/bin/zsh");

        let apps = group_processes(
            vec![chrome, helper, firefox, shell],
            OsKind::Macos,
            true,
            false,
        );
        assert_eq!(apps.len(), 3);
        let chrome = apps
            .iter()
            .find(|app| app.id == "com.google.Chrome")
            .unwrap();
        assert_eq!(chrome.pids, vec![100, 101]);
        assert!(chrome.is_gui);
        match &chrome.platform {
            PlatformMeta::Macos(meta) => {
                assert_eq!(meta.bundle_id.as_deref(), Some("com.google.Chrome"));
            }
            other => panic!("unexpected platform: {other:?}"),
        }
        let firefox = apps
            .iter()
            .find(|app| app.id == "org.mozilla.firefox")
            .unwrap();
        assert_eq!(firefox.pids, vec![200]);
        let shell = apps.iter().find(|app| app.pids == vec![102]).unwrap();
        assert_ne!(shell.id, "com.google.Chrome");
    }

    #[test]
    fn macos_interpreter_with_a_bundle_id_is_not_swallowed_by_the_app() {
        let mut chrome = ProcessEntry::bare(
            100,
            Some(1),
            "Google Chrome",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        );
        chrome.is_gui = true;
        chrome.bundle_id = Some("com.google.Chrome".to_owned());
        let mut python = ProcessEntry::bare(
            101,
            Some(100),
            "python3",
            "/Applications/Google Chrome.app/Contents/MacOS/python3",
        );
        python.bundle_id = Some("com.google.Chrome".to_owned());

        let apps = group_processes(vec![chrome, python], OsKind::Macos, false, false);
        assert_eq!(apps.len(), 2);
        assert!(apps
            .iter()
            .any(|app| app.id == "com.google.Chrome" && app.pids == vec![100]));
        let python = apps.iter().find(|app| app.pids == vec![101]).unwrap();
        assert_ne!(python.id, "com.google.Chrome");
        match &python.platform {
            PlatformMeta::Macos(meta) => assert!(meta.bundle_id.is_none()),
            other => panic!("unexpected platform: {other:?}"),
        }
    }
}
