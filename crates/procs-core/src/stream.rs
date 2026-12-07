use crate::{
    AppSnapshot, ProcessChange, ProcessInfo, ProcessUpdate, ProcsMonitor, Result, SnapshotOptions,
};
use std::collections::BTreeMap;
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MIN_INTERVAL: Duration = Duration::from_millis(100);
const CHANNEL_CAPACITY: usize = 4;
const CPU_EPSILON: f32 = 0.05;

/// Background stream of complete snapshots and per-process deltas.
pub struct ProcessStream {
    receiver: mpsc::Receiver<Result<ProcessUpdate>>,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    worker: Option<JoinHandle<()>>,
}

impl ProcessStream {
    pub fn recv(&self) -> std::result::Result<Result<ProcessUpdate>, mpsc::RecvError> {
        self.receiver.recv()
    }

    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> std::result::Result<Result<ProcessUpdate>, mpsc::RecvTimeoutError> {
        self.receiver.recv_timeout(timeout)
    }

    pub fn try_recv(&self) -> std::result::Result<Result<ProcessUpdate>, mpsc::TryRecvError> {
        self.receiver.try_recv()
    }

    /// Stops collection. Already queued updates remain available.
    pub fn stop(&self) {
        let (lock, condvar) = &*self.stop_signal;
        let mut stopped = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !*stopped {
            *stopped = true;
            condvar.notify_all();
        }
    }
}

impl Drop for ProcessStream {
    fn drop(&mut self) {
        self.stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(crate) fn watch(
    mut monitor: ProcsMonitor,
    mut options: SnapshotOptions,
    interval: Duration,
) -> ProcessStream {
    options.include_processes = true;
    let interval = interval.max(MIN_INTERVAL);
    let (sender, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY);
    let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));
    let worker_signal = Arc::clone(&stop_signal);
    let worker = thread::spawn(move || {
        let mut previous = BTreeMap::new();
        let mut sequence = 0;
        while !is_stopped(&worker_signal) {
            let payload = match monitor.snapshot(options) {
                Ok(snapshot) => {
                    let current = processes_by_pid(&snapshot);
                    let changes = if sequence == 0 {
                        Vec::new()
                    } else {
                        diff_processes(&previous, &current)
                    };
                    sequence += 1;
                    previous = current;
                    Ok(ProcessUpdate {
                        sequence,
                        snapshot,
                        changes,
                    })
                }
                Err(error) => Err(error),
            };
            match sender.try_send(payload) {
                Ok(()) | Err(mpsc::TrySendError::Full(_)) => {}
                Err(mpsc::TrySendError::Disconnected(_)) => break,
            }
            wait_until_stopped(interval, &worker_signal);
        }
    });
    ProcessStream {
        receiver,
        stop_signal,
        worker: Some(worker),
    }
}

fn is_stopped(signal: &(Mutex<bool>, Condvar)) -> bool {
    let (lock, _) = signal;
    *lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn wait_until_stopped(interval: Duration, signal: &(Mutex<bool>, Condvar)) {
    let (lock, condvar) = signal;
    let mut stopped = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !*stopped {
        let result = condvar
            .wait_timeout_while(stopped, interval, |flag| !*flag)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        stopped = result.0;
        let _ = *stopped;
    }
}

fn processes_by_pid(snapshot: &AppSnapshot) -> BTreeMap<u32, ProcessInfo> {
    snapshot
        .apps
        .iter()
        .flat_map(|app| app.processes.iter().cloned())
        .map(|process| (process.pid, process))
        .collect()
}

fn process_changed(old: &ProcessInfo, new: &ProcessInfo) -> bool {
    if old.pid != new.pid
        || old.ppid != new.ppid
        || old.name != new.name
        || old.exe_path != new.exe_path
        || old.cmdline != new.cmdline
        || old.owner != new.owner
    {
        return true;
    }
    match (&old.stats, &new.stats) {
        (None, None) => false,
        (Some(a), Some(b)) => {
            a.memory_rss_bytes != b.memory_rss_bytes
                || (a.cpu_usage_percent - b.cpu_usage_percent).abs() >= CPU_EPSILON
        }
        _ => true,
    }
}

fn diff_processes(
    previous: &BTreeMap<u32, ProcessInfo>,
    current: &BTreeMap<u32, ProcessInfo>,
) -> Vec<ProcessChange> {
    let mut changes = Vec::new();
    for (pid, process) in current {
        match previous.get(pid) {
            None => changes.push(ProcessChange::Added {
                process: process.clone(),
            }),
            Some(old) if process_changed(old, process) => changes.push(ProcessChange::Updated {
                process: process.clone(),
            }),
            Some(_) => {}
        }
    }
    changes.extend(
        previous
            .keys()
            .filter(|pid| !current.contains_key(pid))
            .map(|pid| ProcessChange::Removed { pid: *pid }),
    );
    changes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OwnerKind, ProcessOwner, ProcessStats};
    use std::path::PathBuf;
    use std::time::Instant;

    fn process(pid: u32, cpu: f32) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: None,
            name: format!("process-{pid}"),
            exe_path: Some(PathBuf::from("/bin/test")),
            cmdline: Vec::new(),
            owner: ProcessOwner {
                kind: OwnerKind::CurrentUser,
                id: Some("1000".into()),
                name: Some("user".into()),
            },
            stats: Some(ProcessStats {
                cpu_usage_percent: cpu,
                memory_rss_bytes: 1024,
            }),
        }
    }

    #[test]
    fn reports_added_updated_and_removed_processes() {
        let previous = BTreeMap::from([(1, process(1, 1.0)), (2, process(2, 2.0))]);
        let current = BTreeMap::from([(1, process(1, 3.0)), (3, process(3, 3.0))]);
        let changes = diff_processes(&previous, &current);
        assert!(matches!(&changes[0], ProcessChange::Updated { process } if process.pid == 1));
        assert!(matches!(&changes[1], ProcessChange::Added { process } if process.pid == 3));
        assert_eq!(changes[2], ProcessChange::Removed { pid: 2 });
        assert_eq!(changes.len(), 3);
        assert!(diff_processes(&current, &current).is_empty());
    }

    #[test]
    fn ignores_tiny_cpu_jitter() {
        let previous = BTreeMap::from([(1, process(1, 1.0))]);
        let current = BTreeMap::from([(1, process(1, 1.02))]);
        assert!(diff_processes(&previous, &current).is_empty());
    }

    #[test]
    fn stream_stops_and_joins_promptly_on_drop() {
        let monitor = ProcsMonitor::new();
        let stream = monitor.watch(SnapshotOptions::fast(), Duration::from_secs(30));
        let first = stream.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(first.is_ok());
        let start = Instant::now();
        drop(stream);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
