//! Serializable per-app rules for a VPN or proxy client.
//!
//! [`rule_spec_from_group`] turns an [`AppGroup`] into matchers the client can
//! store and later map onto core `PROCESS-NAME` / `PROCESS-PATH` rules.

use crate::model::{AppGroup, PlatformMeta};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// How widely a stored rule should apply when the client refreshes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleScope {
    /// The whole application group, including members that appear later.
    App,
    /// One process tree. Future members are not included automatically.
    ProcessTree,
    /// One process. Future members are not included automatically.
    Exact,
}

/// Process selector stored inside a [`RuleSpec`].
///
/// JSON is adjacently tagged, for example
/// `{"kind":"exe_path","value":"/usr/lib/firefox/firefox"}`.
/// Newtype variants cannot carry an internal tag alone, so `value` holds the
/// path or identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ProcessMatcher {
    ExePath(PathBuf),
    ExeName(String),
    PathPrefix(PathBuf),
    DesktopId(String),
    FlatpakId(String),
    Aumid(String),
    BundleId(String),
}

/// Durable process rule exported from an [`AppGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSpec {
    /// Always `1` for this shape.
    pub schema_version: u32,
    pub durable_id: String,
    pub display_name: String,
    pub scope: RuleScope,
    /// App scope: true. ProcessTree and Exact: false.
    pub include_future_members: bool,
    pub matchers: Vec<ProcessMatcher>,
}

/// Builds a [`RuleSpec`] from `group`.
///
/// `durable_id` and `display_name` are copied from the group. Identity
/// matchers come from [`PlatformMeta`] when that id is present and non-empty.
/// Executable paths are the representative `exe_path`, then the other unique
/// process paths sorted by their lossy string. Names are the file names of
/// those paths, sorted. Path prefixes are parent directories with generic
/// binary directories removed, then sorted.
///
/// `include_future_members` is `true` only for [`RuleScope::App`]. `scope` does
/// not drop PIDs or paths from `group`.
pub fn rule_spec_from_group(group: &AppGroup, scope: RuleScope) -> RuleSpec {
    let mut matchers = Vec::new();
    push_identity(&mut matchers, &group.platform);

    let exe_paths = unique_exe_paths(group);
    let exe_names = unique_exe_names(&exe_paths);
    let prefixes = unique_path_prefixes(&exe_paths);
    matchers.extend(exe_paths.into_iter().map(ProcessMatcher::ExePath));
    matchers.extend(exe_names.into_iter().map(ProcessMatcher::ExeName));
    matchers.extend(prefixes.into_iter().map(ProcessMatcher::PathPrefix));

    let include_future_members = scope == RuleScope::App;
    RuleSpec {
        schema_version: 1,
        durable_id: group.id.clone(),
        display_name: group.name.clone(),
        scope,
        include_future_members,
        matchers,
    }
}

fn push_identity(matchers: &mut Vec<ProcessMatcher>, platform: &PlatformMeta) {
    match platform {
        PlatformMeta::Linux(meta) => {
            push_id(
                matchers,
                meta.desktop_id.as_deref(),
                ProcessMatcher::DesktopId,
            );
            push_id(
                matchers,
                meta.flatpak_id.as_deref(),
                ProcessMatcher::FlatpakId,
            );
        }
        PlatformMeta::Windows(meta) => {
            push_id(
                matchers,
                meta.app_user_model_id.as_deref(),
                ProcessMatcher::Aumid,
            );
        }
        PlatformMeta::Macos(meta) => {
            push_id(
                matchers,
                meta.bundle_id.as_deref(),
                ProcessMatcher::BundleId,
            );
        }
    }
}

fn push_id(
    matchers: &mut Vec<ProcessMatcher>,
    value: Option<&str>,
    make: fn(String) -> ProcessMatcher,
) {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        matchers.push(make(value.to_owned()));
    }
}

fn unique_exe_paths(group: &AppGroup) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(path) = group.exe_path.as_ref() {
        push_unique_path(&mut paths, path);
    }

    let mut rest = Vec::new();
    for process in &group.processes {
        if let Some(path) = process.exe_path.as_ref() {
            if !path.as_os_str().is_empty() {
                rest.push(path.clone());
            }
        }
    }
    rest.sort_by(|left, right| path_text(left).cmp(&path_text(right)));
    for path in &rest {
        push_unique_path(&mut paths, path);
    }
    paths
}

fn push_unique_path(paths: &mut Vec<PathBuf>, path: &Path) {
    if path.as_os_str().is_empty() {
        return;
    }
    let text = path_text(path);
    if paths
        .iter()
        .any(|existing| same_stored_path(path_text(existing).as_ref(), text.as_ref()))
    {
        return;
    }
    paths.push(path.to_path_buf());
}

fn unique_exe_names(exe_paths: &[PathBuf]) -> Vec<String> {
    let mut names: Vec<(String, bool)> = Vec::new();
    for exe in exe_paths {
        let text = path_text(exe);
        let (_, file_name) = split_exe(text.as_ref());
        let Some(file_name) = file_name else {
            continue;
        };
        let windows = windows_style(text.as_ref());
        if names.iter().any(|(existing, existing_windows)| {
            names_equal(existing, *existing_windows, file_name, windows)
        }) {
            continue;
        }
        names.push((file_name.to_owned(), windows));
    }
    let mut names: Vec<String> = names.into_iter().map(|(name, _)| name).collect();
    names.sort();
    names
}

fn unique_path_prefixes(exe_paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut prefixes: Vec<PathBuf> = Vec::new();
    for exe in exe_paths {
        let text = path_text(exe);
        let (parent, _) = split_exe(text.as_ref());
        let Some(parent) = parent else {
            continue;
        };
        if is_generic_prefix(parent) {
            continue;
        }
        if prefixes
            .iter()
            .any(|existing| same_stored_path(path_text(existing).as_ref(), parent))
        {
            continue;
        }
        prefixes.push(PathBuf::from(parent));
    }
    prefixes.sort_by(|left, right| path_text(left).cmp(&path_text(right)));
    prefixes
}

fn names_equal(left: &str, left_windows: bool, right: &str, right_windows: bool) -> bool {
    if left_windows && right_windows {
        left.eq_ignore_ascii_case(right)
    } else {
        left == right
    }
}

fn same_stored_path(left: &str, right: &str) -> bool {
    if windows_style(left) || windows_style(right) {
        left.eq_ignore_ascii_case(right)
    } else {
        left == right
    }
}

fn windows_style(path: &str) -> bool {
    path.contains('\\') || is_drive_path(path)
}

fn path_text(path: &Path) -> std::borrow::Cow<'_, str> {
    path.to_string_lossy()
}

/// Split on `/` or `\`.
///
/// `Path::parent` only sees the host separator, so a Windows path stored in a
/// snapshot cannot be split with it while this crate is tested on Linux.
fn split_exe(path: &str) -> (Option<&str>, Option<&str>) {
    let Some(index) = path.rfind(['/', '\\']) else {
        if path.is_empty() {
            return (None, None);
        }
        return (None, Some(path));
    };

    let file_name = {
        let name = &path[index + 1..];
        if name.is_empty() {
            None
        } else {
            Some(name)
        }
    };
    let parent = if index == 0 {
        match path.as_bytes()[0] {
            b'/' => Some("/"),
            b'\\' => Some("\\"),
            _ => None,
        }
    } else {
        let raw = &path[..index];
        if is_drive_prefix(raw) {
            Some(&path[..=index])
        } else {
            Some(raw)
        }
    };
    (parent, file_name)
}

const GENERIC_PREFIXES: &[&str] = &[
    "/usr/bin",
    "/usr/local/bin",
    "/bin",
    "/sbin",
    "/usr/sbin",
    "/opt/homebrew/bin",
    "/run",
    r"C:\Windows",
    r"C:\Windows\System32",
    r"C:\Windows\SysWOW64",
];

fn is_generic_prefix(prefix: &str) -> bool {
    is_root_prefix(prefix) || matches_generic_list(prefix) || is_bin_or_sbin(last_component(prefix))
}

fn is_root_prefix(prefix: &str) -> bool {
    let trimmed = trim_trailing_separators(prefix);
    trimmed == "/" || trimmed == "\\" || is_drive_prefix(trimmed)
}

fn matches_generic_list(prefix: &str) -> bool {
    let trimmed = trim_trailing_separators(prefix);
    if GENERIC_PREFIXES
        .iter()
        .any(|candidate| trimmed.eq_ignore_ascii_case(candidate))
    {
        return true;
    }
    if is_drive_path(trimmed) && trimmed.contains('/') {
        let normalized = trimmed.replace('/', "\\");
        return GENERIC_PREFIXES
            .iter()
            .any(|candidate| normalized.eq_ignore_ascii_case(candidate));
    }
    false
}

fn is_bin_or_sbin(component: &str) -> bool {
    component.eq_ignore_ascii_case("bin") || component.eq_ignore_ascii_case("sbin")
}

fn last_component(path: &str) -> &str {
    let trimmed = trim_trailing_separators(path);
    match trimmed.rfind(['/', '\\']) {
        Some(index) => &trimmed[index + 1..],
        None => trimmed,
    }
}

fn trim_trailing_separators(path: &str) -> &str {
    let trimmed = path.trim_end_matches(['/', '\\']);
    if !trimmed.is_empty() {
        return trimmed;
    }
    if path.starts_with('/') {
        "/"
    } else if path.starts_with('\\') {
        "\\"
    } else {
        ""
    }
}

fn is_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() == 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic()
}

fn is_drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic()
}
