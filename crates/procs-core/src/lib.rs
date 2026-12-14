//! Application-centric process snapshots for Linux, Windows, and macOS.
//!
//! [`ProcsMonitor`] groups operating-system processes into [`AppGroup`] values.
//! The unified fields are platform-independent; OS metadata stays in
//! [`PlatformMeta`]. Icons are loaded separately and cached by `icon_key`.

mod error;
mod grouper;
mod icons;
mod macos_logic;
mod model;
mod platform;
mod rules;
mod stream;
mod tcp;

pub use error::{ProcsError, Result};
pub use model::*;
pub use rules::*;
pub use stream::ProcessStream;
pub use tcp::tcp_connections_by_pid;

use grouper::group_processes;
use icons::IconCache;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Thread-safe, shareable handle for loading and caching application icons.
#[derive(Clone, Default)]
pub struct IconLoader {
    cache: Arc<Mutex<IconCache>>,
}

impl IconLoader {
    /// Loads an icon once. Missing icons are cached as well as present ones.
    pub fn get_icon(&self, key: &str) -> Result<Option<IconData>> {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.get_or_load(key, platform::load_icon)
    }

    pub fn clear(&self) {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.clear();
    }
}

/// Stateful process collector. Reusing it enables non-blocking CPU deltas.
pub struct ProcsMonitor {
    provider: Box<dyn platform::Provider>,
    icons: IconLoader,
}

impl ProcsMonitor {
    #[must_use]
    pub fn new() -> Self {
        Self {
            provider: platform::create_provider(),
            icons: IconLoader::default(),
        }
    }

    /// Returns a shareable handle for icon loading even after calling [`Self::watch`].
    #[must_use]
    pub fn icon_loader(&self) -> IconLoader {
        self.icons.clone()
    }

    /// Collects and groups processes. With `include_stats`, the first call may
    /// take about 100 ms to establish a CPU usage baseline.
    pub fn snapshot(&mut self, options: SnapshotOptions) -> Result<AppSnapshot> {
        let raw = self.provider.collect(options.include_stats)?;
        let os = current_os();
        let mut apps = group_processes(
            raw.processes,
            os,
            options.include_processes,
            options.include_stats,
            options.grouping,
        );
        if !options.include_background {
            apps.retain(|app| app.is_gui);
        }
        if !options.include_system {
            apps.retain(|app| app.owner != OwnerKind::System);
        }
        Ok(AppSnapshot {
            timestamp_ms: raw.timestamp_ms,
            os,
            apps,
        })
    }

    /// Returns the group from one snapshot whose `pids` contain `pid`.
    ///
    /// `Ok(None)` means the snapshot (after `options` filtering) has no such group.
    pub fn group_for_pid(
        &mut self,
        pid: u32,
        options: SnapshotOptions,
    ) -> Result<Option<AppGroup>> {
        let snapshot = self.snapshot(options)?;
        Ok(snapshot
            .apps
            .into_iter()
            .find(|group| group.pids.contains(&pid)))
    }

    /// Returns groups that match every `Some` field of `query`.
    ///
    /// An empty query returns every group in the snapshot. `text` is a case-insensitive
    /// substring of the group name, group id, process name, executable path, or a command-line
    /// element. Platform ids compare exactly against the matching [`PlatformMeta`] variant.
    pub fn find(&mut self, query: &FindQuery, options: SnapshotOptions) -> Result<Vec<AppGroup>> {
        let snapshot = self.snapshot(options)?;
        Ok(filter_groups(snapshot.apps, query))
    }

    /// Descendant tree for `root_pid`, children sorted by PID.
    ///
    /// Takes a full snapshot grouped by [`GroupingMode::Exact`] so every process is included.
    /// A parent missing from the snapshot makes the child a root. Cycles are cut.
    /// Returns [`ProcsError::Platform`] with `process {pid} not found` when the pid is absent.
    pub fn process_tree(&mut self, root_pid: u32) -> Result<ProcessTreeNode> {
        let snapshot = self.snapshot(SnapshotOptions {
            grouping: GroupingMode::Exact,
            ..SnapshotOptions::full()
        })?;
        let processes = snapshot
            .apps
            .into_iter()
            .flat_map(|group| group.processes)
            .collect::<Vec<_>>();
        grouper::build_process_tree(&processes, root_pid)
    }

    /// Reads detailed information about a process without disturbing snapshot history.
    pub fn process_details(&mut self, pid: u32) -> Result<ProcessDetails> {
        self.provider.process_details(pid)
    }

    /// Requests process termination (`SIGTERM` on Linux, `TerminateProcess` on Windows).
    #[cfg(feature = "control")]
    pub fn terminate_process(&mut self, pid: u32) -> Result<()> {
        self.provider.terminate_process(pid)
    }

    /// Starts background collection with added, updated and removed process deltas.
    /// The first update contains a complete snapshot and no deltas.
    #[must_use]
    pub fn watch(self, options: SnapshotOptions, interval: Duration) -> ProcessStream {
        stream::watch(self, options, interval)
    }

    /// Loads an icon once. Missing icons are cached as well as present ones.
    pub fn get_icon(&mut self, key: &str) -> Result<Option<IconData>> {
        self.icons.get_icon(key)
    }

    pub fn clear_icon_cache(&mut self) {
        self.icons.clear();
    }
}

impl Default for ProcsMonitor {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn filter_groups(groups: Vec<AppGroup>, query: &FindQuery) -> Vec<AppGroup> {
    groups
        .into_iter()
        .filter(|group| group_matches(group, query))
        .collect()
}

fn group_matches(group: &AppGroup, query: &FindQuery) -> bool {
    if let Some(pid) = query.pid {
        if !group.pids.contains(&pid) {
            return false;
        }
    }
    if let Some(text) = query.text.as_deref() {
        if !text_matches(group, text) {
            return false;
        }
    }
    if let Some(desktop_id) = query.desktop_id.as_deref() {
        if linux_field(group, |meta| meta.desktop_id.as_deref()) != Some(desktop_id) {
            return false;
        }
    }
    if let Some(flatpak_id) = query.flatpak_id.as_deref() {
        if linux_field(group, |meta| meta.flatpak_id.as_deref()) != Some(flatpak_id) {
            return false;
        }
    }
    if let Some(app_user_model_id) = query.app_user_model_id.as_deref() {
        let PlatformMeta::Windows(meta) = &group.platform else {
            return false;
        };
        if meta.app_user_model_id.as_deref() != Some(app_user_model_id) {
            return false;
        }
    }
    if let Some(bundle_id) = query.bundle_id.as_deref() {
        let PlatformMeta::Macos(meta) = &group.platform else {
            return false;
        };
        if meta.bundle_id.as_deref() != Some(bundle_id) {
            return false;
        }
    }
    true
}

fn linux_field<'a>(
    group: &'a AppGroup,
    pick: impl FnOnce(&'a LinuxAppMeta) -> Option<&'a str>,
) -> Option<&'a str> {
    match &group.platform {
        PlatformMeta::Linux(meta) => pick(meta),
        _ => None,
    }
}

fn text_matches(group: &AppGroup, text: &str) -> bool {
    let needle = text.to_lowercase();
    let contains = |value: &str| value.to_lowercase().contains(&needle);
    if contains(&group.name) || contains(&group.id) {
        return true;
    }
    if group
        .exe_path
        .as_ref()
        .is_some_and(|path| contains(&path.to_string_lossy()))
    {
        return true;
    }
    group.processes.iter().any(|process| {
        contains(&process.name)
            || process
                .exe_path
                .as_ref()
                .is_some_and(|path| contains(&path.to_string_lossy()))
            || process.cmdline.iter().any(|arg| contains(arg))
    })
}

#[must_use]
pub const fn current_os() -> OsKind {
    #[cfg(target_os = "linux")]
    {
        OsKind::Linux
    }
    #[cfg(windows)]
    {
        OsKind::Windows
    }
    #[cfg(target_os = "macos")]
    {
        OsKind::Macos
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        OsKind::Linux
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn process(pid: u32, name: &str, exe: &str, cmdline: &[&str]) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: None,
            name: name.to_owned(),
            exe_path: Some(PathBuf::from(exe)),
            cmdline: cmdline.iter().map(|arg| (*arg).to_owned()).collect(),
            owner: ProcessOwner::default(),
            stats: None,
        }
    }

    fn group(
        id: &str,
        name: &str,
        pids: Vec<u32>,
        exe: Option<&str>,
        processes: Vec<ProcessInfo>,
        platform: PlatformMeta,
    ) -> AppGroup {
        AppGroup {
            id: id.to_owned(),
            name: name.to_owned(),
            exe_path: exe.map(PathBuf::from),
            is_gui: true,
            owner: OwnerKind::CurrentUser,
            pids,
            processes,
            stats: None,
            icon_key: None,
            platform,
        }
    }

    fn sample_groups() -> Vec<AppGroup> {
        vec![
            group(
                "org.mozilla.firefox",
                "Firefox",
                vec![10, 11],
                Some("/usr/lib/firefox/firefox"),
                vec![process(
                    11,
                    "content-proc",
                    "/usr/lib/firefox/firefox",
                    &["firefox", "--profile"],
                )],
                PlatformMeta::Linux(LinuxAppMeta {
                    desktop_id: Some("firefox.desktop".to_owned()),
                    flatpak_id: Some("org.mozilla.firefox".to_owned()),
                    ..LinuxAppMeta::default()
                }),
            ),
            group(
                "notepad",
                "Notepad",
                vec![20],
                Some(r"C:\Windows\notepad.exe"),
                Vec::new(),
                PlatformMeta::Windows(WindowsAppMeta {
                    app_user_model_id: Some("Microsoft.Windows.Notepad".to_owned()),
                    ..WindowsAppMeta::default()
                }),
            ),
            group(
                "mail",
                "Mail",
                vec![30],
                None,
                Vec::new(),
                PlatformMeta::Macos(MacosAppMeta {
                    bundle_id: Some("com.apple.mail".to_owned()),
                }),
            ),
        ]
    }

    #[test]
    fn empty_find_query_returns_every_group() {
        let groups = sample_groups();
        let found = filter_groups(groups.clone(), &FindQuery::default());
        assert_eq!(found, groups);
    }

    #[test]
    fn find_text_matches_name_id_process_path_and_cmdline() {
        let groups = sample_groups();
        let names = |text: &str| {
            filter_groups(
                groups.clone(),
                &FindQuery {
                    text: Some(text.to_owned()),
                    ..FindQuery::default()
                },
            )
            .into_iter()
            .map(|group| group.name)
            .collect::<Vec<_>>()
        };
        assert_eq!(names("FIRE"), vec!["Firefox".to_owned()]);
        assert_eq!(names("mozilla"), vec!["Firefox".to_owned()]);
        assert_eq!(names("content-proc"), vec!["Firefox".to_owned()]);
        assert_eq!(names("lib/firefox"), vec!["Firefox".to_owned()]);
        assert_eq!(names("--PROFILE"), vec!["Firefox".to_owned()]);
        assert_eq!(names("notepad.exe"), vec!["Notepad".to_owned()]);
        assert!(names("firefox.desktop").is_empty());
        assert!(names("does-not-exist").is_empty());
    }

    #[test]
    fn find_ands_pid_with_text_and_platform_ids() {
        let groups = sample_groups();
        let firefox_and_wrong_pid = filter_groups(
            groups.clone(),
            &FindQuery {
                text: Some("firefox".to_owned()),
                pid: Some(20),
                ..FindQuery::default()
            },
        );
        assert!(firefox_and_wrong_pid.is_empty());

        let by_pid = filter_groups(
            groups.clone(),
            &FindQuery {
                pid: Some(11),
                ..FindQuery::default()
            },
        );
        assert_eq!(by_pid.len(), 1);
        assert_eq!(by_pid[0].name, "Firefox");

        assert_eq!(
            filter_groups(
                groups.clone(),
                &FindQuery {
                    desktop_id: Some("firefox.desktop".to_owned()),
                    ..FindQuery::default()
                },
            )
            .len(),
            1
        );
        assert!(filter_groups(
            groups.clone(),
            &FindQuery {
                desktop_id: Some("firefox.desktop".to_owned()),
                flatpak_id: Some("org.mozilla.firefox".to_owned()),
                ..FindQuery::default()
            },
        )
        .iter()
        .all(|group| group.name == "Firefox"));
        assert!(filter_groups(
            groups.clone(),
            &FindQuery {
                desktop_id: Some("firefox.desktop".to_owned()),
                ..FindQuery::default()
            },
        )
        .iter()
        .all(|group| matches!(group.platform, PlatformMeta::Linux(_))));
        assert_eq!(
            filter_groups(
                groups.clone(),
                &FindQuery {
                    app_user_model_id: Some("Microsoft.Windows.Notepad".to_owned()),
                    ..FindQuery::default()
                },
            )
            .len(),
            1
        );
        assert!(filter_groups(
            groups.clone(),
            &FindQuery {
                app_user_model_id: Some("Microsoft.Windows.Notepad".to_owned()),
                ..FindQuery::default()
            },
        )
        .iter()
        .all(|group| group.name == "Notepad"));
        assert_eq!(
            filter_groups(
                groups,
                &FindQuery {
                    bundle_id: Some("com.apple.mail".to_owned()),
                    ..FindQuery::default()
                },
            )
            .len(),
            1
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lookup_methods_see_the_current_process() {
        let mut monitor = ProcsMonitor::new();
        let pid = std::process::id();
        let tree = monitor.process_tree(pid).expect("process tree");
        assert_eq!(tree.process.pid, pid);
        let group = monitor
            .group_for_pid(
                pid,
                SnapshotOptions {
                    grouping: GroupingMode::Exact,
                    ..SnapshotOptions::full()
                },
            )
            .expect("group lookup");
        let group = group.expect("current process is in the snapshot");
        assert!(group.pids.contains(&pid));
        let found = monitor
            .find(
                &FindQuery {
                    pid: Some(pid),
                    ..FindQuery::default()
                },
                SnapshotOptions {
                    grouping: GroupingMode::Exact,
                    ..SnapshotOptions::full()
                },
            )
            .expect("find");
        assert!(found.iter().any(|group| group.pids.contains(&pid)));
    }
}
