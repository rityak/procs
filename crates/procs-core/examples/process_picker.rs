//! Group by executable path, falling back to name when the path is unavailable.
use procs_core::{tcp_connections_by_pid, ProcsMonitor, SnapshotOptions};
use std::collections::BTreeMap;

fn main() -> procs_core::Result<()> {
    let snapshot = ProcsMonitor::new().snapshot(SnapshotOptions::process_picker())?;
    let pids: Vec<_> = snapshot
        .apps
        .iter()
        .flat_map(|app| &app.pids)
        .copied()
        .collect();
    let counts = tcp_connections_by_pid(&pids).unwrap_or_else(|err| {
        eprintln!("TCP counts unavailable: {err}");
        Default::default()
    });
    let mut groups = BTreeMap::new();
    for process in snapshot.apps.iter().flat_map(|app| &app.processes) {
        let path = process.exe_path.as_deref().and_then(|p| p.to_str());
        let target = path.unwrap_or(&process.name);
        // Match the case-insensitive comparison used by QD.
        let key = (path.is_some(), target.to_lowercase());
        let row = groups.entry(key).or_insert((target, 0usize, 0usize));
        row.1 += 1;
        row.2 += counts.get(&process.pid).copied().unwrap_or_default();
    }
    let mut rows: Vec<_> = groups.into_values().collect();
    rows.sort_by_key(|row| std::cmp::Reverse(row.2));
    for (target, instances, tcp) in rows {
        println!("{tcp:>4} TCP  ×{instances:<3} {target}");
    }
    Ok(())
}
