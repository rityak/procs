use crate::grouper::ProcessEntry;
use crate::{ProcessDetails, Result};

#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(target_os = "macos")]
pub(crate) mod macos;
#[cfg(windows)]
pub(crate) mod windows;

pub(crate) struct RawSnapshot {
    pub timestamp_ms: u64,
    pub processes: Vec<ProcessEntry>,
}

pub(crate) trait Provider: Send {
    fn collect(&mut self, include_stats: bool) -> Result<RawSnapshot>;
    fn process_details(&mut self, pid: u32) -> Result<ProcessDetails>;
    #[cfg(feature = "control")]
    fn terminate_process(&mut self, pid: u32) -> Result<()>;
}

#[cfg(target_os = "linux")]
pub(crate) fn create_provider() -> Box<dyn Provider> {
    Box::new(linux::LinuxProvider::new())
}

#[cfg(windows)]
pub(crate) fn create_provider() -> Box<dyn Provider> {
    Box::new(windows::WindowsProvider::new())
}

#[cfg(target_os = "macos")]
pub(crate) fn create_provider() -> Box<dyn Provider> {
    Box::new(macos::MacosProvider::new())
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub(crate) fn create_provider() -> Box<dyn Provider> {
    Box::new(UnsupportedProvider)
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
struct UnsupportedProvider;

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
impl Provider for UnsupportedProvider {
    fn collect(&mut self, _include_stats: bool) -> Result<RawSnapshot> {
        Err(crate::ProcsError::Platform(
            "only Linux, Windows, and macOS are supported".to_owned(),
        ))
    }

    fn process_details(&mut self, _pid: u32) -> Result<ProcessDetails> {
        Err(crate::ProcsError::Platform(
            "only Linux, Windows, and macOS are supported".to_owned(),
        ))
    }

    #[cfg(feature = "control")]
    fn terminate_process(&mut self, _pid: u32) -> Result<()> {
        Err(crate::ProcsError::Platform(
            "only Linux, Windows, and macOS are supported".to_owned(),
        ))
    }
}

pub(crate) fn timestamp_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

#[cfg(target_os = "linux")]
pub(crate) fn load_icon(key: &str) -> Result<Option<crate::IconData>> {
    linux::load_icon(key)
}

#[cfg(windows)]
pub(crate) fn load_icon(key: &str) -> Result<Option<crate::IconData>> {
    windows::load_icon(key)
}

#[cfg(target_os = "macos")]
pub(crate) fn load_icon(key: &str) -> Result<Option<crate::IconData>> {
    macos::load_icon(key)
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub(crate) fn load_icon(_key: &str) -> Result<Option<crate::IconData>> {
    Ok(None)
}
