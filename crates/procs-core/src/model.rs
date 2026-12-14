use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OsKind {
    Linux,
    Windows,
    Macos,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppSnapshot {
    pub timestamp_ms: u64,
    pub os: OsKind,
    pub apps: Vec<AppGroup>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppGroup {
    pub id: String,
    pub name: String,
    pub exe_path: Option<PathBuf>,
    pub is_gui: bool,
    pub owner: OwnerKind,
    pub pids: Vec<u32>,
    pub processes: Vec<ProcessInfo>,
    pub stats: Option<GroupStats>,
    pub icon_key: Option<String>,
    pub platform: PlatformMeta,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub exe_path: Option<PathBuf>,
    pub cmdline: Vec<String>,
    pub owner: ProcessOwner,
    pub stats: Option<ProcessStats>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerKind {
    CurrentUser,
    OtherUser,
    System,
    Mixed,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessOwner {
    pub kind: OwnerKind,
    pub id: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessState {
    Running,
    Sleeping,
    Idle,
    Stopped,
    Zombie,
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetailedMemory {
    pub rss_bytes: Option<u64>,
    pub virtual_bytes: Option<u64>,
    pub private_bytes: Option<u64>,
    pub peak_rss_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoStats {
    pub read_bytes: Option<u64>,
    pub write_bytes: Option<u64>,
    pub read_operations: Option<u64>,
    pub write_operations: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessDetails {
    pub process: ProcessInfo,
    pub started_at_ms: Option<u64>,
    pub state: ProcessState,
    pub cpu_user_ms: Option<u64>,
    pub cpu_kernel_ms: Option<u64>,
    pub memory: DetailedMemory,
    pub io: IoStats,
    pub thread_count: Option<u32>,
    pub handle_count: Option<u32>,
    pub priority: Option<i32>,
    pub children: Vec<u32>,
    pub platform: ProcessPlatformMeta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "os", rename_all = "lowercase")]
pub enum ProcessPlatformMeta {
    Linux(LinuxProcessDetails),
    Windows(WindowsProcessDetails),
    Macos(MacosProcessDetails),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosProcessDetails {
    pub uid: Option<u32>,
    pub bundle_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxProcessDetails {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub cgroup_unit: Option<String>,
    pub nice: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsProcessDetails {
    pub session_id: Option<u32>,
    pub priority_class: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case")]
pub enum ProcessChange {
    Added { process: ProcessInfo },
    Updated { process: ProcessInfo },
    Removed { pid: u32 },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessUpdate {
    pub sequence: u64,
    pub snapshot: AppSnapshot,
    pub changes: Vec<ProcessChange>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessStats {
    pub cpu_usage_percent: f32,
    pub memory_rss_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupStats {
    pub cpu_usage_percent: f32,
    pub memory_rss_bytes: u64,
    pub process_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "os", rename_all = "lowercase")]
pub enum PlatformMeta {
    Linux(LinuxAppMeta),
    Windows(WindowsAppMeta),
    Macos(MacosAppMeta),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosAppMeta {
    pub bundle_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxAppMeta {
    pub cgroup_unit: Option<String>,
    pub desktop_id: Option<String>,
    pub flatpak_id: Option<String>,
    pub uid: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsAppMeta {
    pub app_user_model_id: Option<String>,
    pub file_description: Option<String>,
    pub company_name: Option<String>,
    pub session_id: Option<u32>,
    pub is_uwp: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupingMode {
    #[default]
    App,
    ProcessTree,
    Exact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotOptions {
    pub include_background: bool,
    pub include_processes: bool,
    pub include_stats: bool,
    pub include_system: bool,
    #[serde(default)]
    pub grouping: GroupingMode,
}

impl SnapshotOptions {
    pub const fn fast() -> Self {
        Self {
            include_background: false,
            include_processes: false,
            include_stats: false,
            include_system: true,
            grouping: GroupingMode::App,
        }
    }

    pub const fn full() -> Self {
        Self {
            include_background: true,
            include_processes: true,
            include_stats: true,
            include_system: true,
            grouping: GroupingMode::App,
        }
    }

    /// One group per PID, including background and system processes, without CPU sampling.
    pub const fn process_picker() -> Self {
        Self {
            include_background: true,
            include_processes: true,
            include_stats: false,
            include_system: true,
            grouping: GroupingMode::Exact,
        }
    }

    /// Application picker: GUI groups, with member processes, without telemetry or system groups.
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

impl Default for SnapshotOptions {
    fn default() -> Self {
        Self::fast()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindQuery {
    pub text: Option<String>,
    pub pid: Option<u32>,
    pub desktop_id: Option<String>,
    pub flatpak_id: Option<String>,
    pub app_user_model_id: Option<String>,
    pub bundle_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessTreeNode {
    pub process: ProcessInfo,
    pub children: Vec<ProcessTreeNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "lowercase")]
pub enum IconData {
    Png(Vec<u8>),
    Rgba {
        width: u32,
        height: u32,
        bytes: Vec<u8>,
    },
    Svg(Vec<u8>),
}

impl IconData {
    pub fn rgba_size(&self) -> Option<(usize, usize)> {
        match self {
            Self::Rgba { width, height, .. } => Some((*width as usize, *height as usize)),
            _ => None,
        }
    }
}
