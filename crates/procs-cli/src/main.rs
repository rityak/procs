use clap::{Parser, Subcommand};
use procs_core::{
    AppSnapshot, GroupingMode, OwnerKind, ProcessChange, ProcessDetails, ProcessUpdate,
    ProcsMonitor, SnapshotOptions,
};
use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "procs", version, about = "Application-centric process monitor")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List applications, grouped rather than as raw processes.
    List {
        /// Print the complete AppSnapshot as JSON.
        #[arg(long)]
        json: bool,
        /// Include background and system processes.
        #[arg(long)]
        all: bool,
        /// Include CPU/RAM statistics and child process details.
        #[arg(long)]
        stats: bool,
        /// Hide groups owned exclusively by the system.
        #[arg(long)]
        hide_system: bool,
        /// Grouping mode: `app`, `process_tree`, or `exact`.
        #[arg(long, value_enum, default_value = "app")]
        grouping: CliGrouping,
    },
    /// Print detailed information about one process.
    Details {
        pid: u32,
        #[arg(long)]
        json: bool,
    },
    /// Stream snapshots and process additions, updates and removals.
    Watch {
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
        #[arg(long)]
        hide_system: bool,
        #[arg(long)]
        json: bool,
        /// Grouping mode: `app`, `process_tree`, or `exact`.
        #[arg(long, value_enum, default_value = "app")]
        grouping: CliGrouping,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
#[value(rename_all = "snake_case")]
enum CliGrouping {
    /// Desktop, Flatpak, AUMID, and executable-tree grouping.
    App,
    /// PPID tree anchored by pid, so identical shells stay separate.
    ProcessTree,
    /// One group per pid.
    Exact,
}

impl From<CliGrouping> for GroupingMode {
    fn from(value: CliGrouping) -> Self {
        match value {
            CliGrouping::App => Self::App,
            CliGrouping::ProcessTree => Self::ProcessTree,
            CliGrouping::Exact => Self::Exact,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::List {
            json,
            all,
            stats,
            hide_system,
            grouping,
        } => run_list(json, all, stats, hide_system, grouping.into()),
        Command::Details { pid, json } => run_details(pid, json),
        Command::Watch {
            interval_ms,
            hide_system,
            json,
            grouping,
        } => run_watch(interval_ms, hide_system, json, grouping.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("procs: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_list(
    json: bool,
    all: bool,
    stats: bool,
    hide_system: bool,
    grouping: GroupingMode,
) -> Result<(), String> {
    let mut monitor = ProcsMonitor::new();
    let snapshot = monitor
        .snapshot(SnapshotOptions {
            include_background: all,
            include_processes: stats,
            include_stats: stats,
            include_system: !hide_system,
            grouping,
        })
        .map_err(|error| error.to_string())?;
    if json {
        write_json(&snapshot)?;
    } else {
        print_table(&snapshot);
    }
    Ok(())
}

fn run_details(pid: u32, json: bool) -> Result<(), String> {
    let details = ProcsMonitor::new()
        .process_details(pid)
        .map_err(|error| error.to_string())?;
    if json {
        write_json(&details)
    } else {
        print_details(&details);
        Ok(())
    }
}

fn run_watch(
    interval_ms: u64,
    hide_system: bool,
    json: bool,
    grouping: GroupingMode,
) -> Result<(), String> {
    let options = SnapshotOptions {
        include_system: !hide_system,
        grouping,
        ..SnapshotOptions::full()
    };
    let stream = ProcsMonitor::new().watch(options, Duration::from_millis(interval_ms));
    loop {
        let update = stream
            .recv()
            .map_err(|error| error.to_string())?
            .map_err(|error| error.to_string())?;
        if json {
            write_json(&update)?;
        } else {
            print_update(&update);
        }
    }
}

fn write_json(value: &impl serde::Serialize) -> Result<(), String> {
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    serde_json::to_writer(&mut output, value).map_err(|error| error.to_string())?;
    writeln!(output).map_err(|error| error.to_string())
}

fn print_update(update: &ProcessUpdate) {
    println!(
        "#{}: {} apps, {} changes",
        update.sequence,
        update.snapshot.apps.len(),
        update.changes.len()
    );
    for change in &update.changes {
        match change {
            ProcessChange::Added { process } => println!("+ {} {}", process.pid, process.name),
            ProcessChange::Updated { process } => println!("~ {} {}", process.pid, process.name),
            ProcessChange::Removed { pid } => println!("- {pid}"),
        }
    }
}

fn print_details(details: &ProcessDetails) {
    let process = &details.process;
    println!("{} (PID {})", process.name, process.pid);
    println!("Owner: {}", owner_label(process.owner.kind));
    if let Some(name) = &process.owner.name {
        println!("Account: {name}");
    }
    println!("Executable: {}", display_path(process.exe_path.as_ref()));
    println!("Command: {}", process.cmdline.join(" "));
    println!("State: {:?}", details.state);
    println!("Threads: {}", display_option(details.thread_count));
    println!("Handles: {}", display_option(details.handle_count));
    println!(
        "Started (Unix ms): {}",
        display_option(details.started_at_ms)
    );
    println!("User CPU (ms): {}", display_option(details.cpu_user_ms));
    println!("Kernel CPU (ms): {}", display_option(details.cpu_kernel_ms));
    if let Some(bytes) = details.memory.rss_bytes {
        println!("RSS: {}", format_bytes(bytes));
    }
    if let Some(bytes) = details.memory.private_bytes {
        println!("Private memory: {}", format_bytes(bytes));
    }
    println!("Children: {:?}", details.children);
    println!("Platform: {:#?}", details.platform);
}

fn display_option(value: Option<impl std::fmt::Display>) -> String {
    value.map_or_else(|| "-".into(), |value| value.to_string())
}

fn display_path(path: Option<&std::path::PathBuf>) -> String {
    path.map_or_else(|| "-".into(), |path| path.display().to_string())
}

fn owner_label(owner: OwnerKind) -> &'static str {
    match owner {
        OwnerKind::CurrentUser => "current user",
        OwnerKind::OtherUser => "other user",
        OwnerKind::System => "system",
        OwnerKind::Mixed => "mixed",
        OwnerKind::Unknown => "unknown",
    }
}

fn print_table(snapshot: &AppSnapshot) {
    println!(
        "{:<32} {:<8} {:>6} {:>10}  NAME",
        "ID", "PIDS", "CPU %", "RSS"
    );
    for app in &snapshot.apps {
        let (cpu, memory) = app
            .stats
            .as_ref()
            .map(|stats| {
                (
                    format!("{:.1}", stats.cpu_usage_percent),
                    format_bytes(stats.memory_rss_bytes),
                )
            })
            .unwrap_or_else(|| ("-".to_owned(), "-".to_owned()));
        let id = truncate(&app.id, 31);
        println!(
            "{id:<32} {:<8} {cpu:>6} {memory:>10}  {}",
            app.pids.len(),
            app.name
        );
        if !app.processes.is_empty() {
            let pids = app
                .pids
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            println!("  PIDs: {pids}");
        }
    }
}

fn truncate(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        value.to_owned()
    } else {
        value
            .chars()
            .take(max_chars.saturating_sub(1))
            .collect::<String>()
            + "…"
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::{Cli, Command};
    use clap::Parser;
    use procs_core::GroupingMode;

    #[test]
    fn list_grouping_defaults_to_app() {
        let cli = Cli::try_parse_from(["procs", "list"]).unwrap();
        let Command::List { grouping, .. } = cli.command else {
            panic!("expected list");
        };
        assert_eq!(GroupingMode::from(grouping), GroupingMode::App);
    }

    #[test]
    fn watch_accepts_process_tree_and_list_accepts_exact() {
        let cli = Cli::try_parse_from(["procs", "watch", "--grouping", "process_tree"]).unwrap();
        let Command::Watch { grouping, .. } = cli.command else {
            panic!("expected watch");
        };
        assert_eq!(GroupingMode::from(grouping), GroupingMode::ProcessTree);

        let cli = Cli::try_parse_from(["procs", "list", "--grouping", "exact"]).unwrap();
        let Command::List { grouping, .. } = cli.command else {
            panic!("expected list");
        };
        assert_eq!(GroupingMode::from(grouping), GroupingMode::Exact);
    }

    #[test]
    fn rejects_unknown_grouping() {
        assert!(Cli::try_parse_from(["procs", "list", "--grouping", "pid"]).is_err());
    }
}
