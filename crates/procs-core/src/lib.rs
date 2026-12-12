//! Application-centric process snapshots for Linux and Windows.
//!
//! [`ProcsMonitor`] groups operating-system processes into [`AppGroup`] values.
//! The unified fields are platform-independent; OS metadata stays in
//! [`PlatformMeta`]. Icons are loaded separately and cached by `icon_key`.

mod error;
mod grouper;
mod icons;
mod model;
mod platform;
mod rules;
mod stream;

pub use error::{ProcsError, Result};
pub use model::*;
pub use rules::*;
pub use stream::ProcessStream;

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
