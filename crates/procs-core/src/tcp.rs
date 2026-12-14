use crate::Result;
use std::collections::{HashMap, HashSet};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(test, target_os = "macos"))]
mod macos;
#[cfg(windows)]
mod windows;

/// Counts observable non-listening IPv4/IPv6 TCP sockets for the requested PIDs.
///
/// This is a separate, blocking best-effort sample for ranking picker rows.
/// A missing PID means no sockets were observed (possibly due to permissions
/// or process exit). Never use this for routing decisions or process identity.
/// Multiple PIDs sharing a socket can each receive credit. No endpoints are returned.
pub fn tcp_connections_by_pid(pids: &[u32]) -> Result<HashMap<u32, usize>> {
    let wanted: HashSet<_> = pids.iter().copied().filter(|&pid| pid != 0).collect();
    if wanted.is_empty() {
        return Ok(HashMap::new());
    }
    #[cfg(target_os = "linux")]
    return linux::collect(&wanted);
    #[cfg(target_os = "macos")]
    return macos::collect(&wanted);
    #[cfg(windows)]
    return windows::collect(&wanted);
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    Err(crate::ProcsError::Platform(
        "TCP sampling unavailable".into(),
    ))
}
