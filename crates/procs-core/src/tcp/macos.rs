use super::*;

// Machine-readable fields only. One system-wide scan, no shell or DNS lookups.
#[cfg(target_os = "macos")]
pub(super) fn collect(pids: &HashSet<u32>) -> Result<HashMap<u32, usize>> {
    let output = std::process::Command::new("/usr/sbin/lsof")
        .args(["-nP", "-iTCP", "-FpfT", "-Ts"])
        .env_clear()
        .output()?;
    // lsof returns 1 for an empty selection as well as some failures.
    if !output.status.success()
        && !(output.status.code() == Some(1)
            && output.stderr.is_empty()
            && output.stdout.is_empty())
    {
        return Err(crate::ProcsError::Platform(format!(
            "lsof exited with {}",
            output.status
        )));
    }
    Ok(parse(&String::from_utf8_lossy(&output.stdout), pids))
}

fn parse(fields: &str, pids: &HashSet<u32>) -> HashMap<u32, usize> {
    let mut counts = HashMap::new();
    let mut owner = None;
    for field in fields.lines() {
        if let Some(pid) = field.strip_prefix('p') {
            owner = pid.parse::<u32>().ok().filter(|id| pids.contains(id));
        } else if let (Some(pid), Some(state)) = (owner, field.strip_prefix("TST=")) {
            if state != "LISTEN" && !state.is_empty() {
                *counts.entry(pid).or_default() += 1;
            }
        }
    }
    counts
}

#[test]
fn lsof_counts_only_requested_non_listeners() {
    let sample =
        "p8\nf1\nTST=LISTEN\nf2\nTST=ESTABLISHED\nf5\nTST=CLOSE_WAIT\np9\nf6\nTST=ESTABLISHED\n";
    assert_eq!(parse(sample, &HashSet::from([8])), HashMap::from([(8, 2)]));
}
