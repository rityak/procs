use super::*;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind};

fn inodes(reader: impl BufRead, out: &mut HashSet<u64>) -> std::io::Result<()> {
    for line in reader.lines().skip(1) {
        let line = line?;
        let mut fields = line.split_ascii_whitespace();
        if fields.nth(3) == Some("0A") {
            continue;
        }
        if let Some(inode) = fields
            .nth(5)
            .and_then(|s| s.parse().ok())
            .filter(|&i| i != 0)
        {
            out.insert(inode);
        }
    }
    Ok(())
}

pub(super) fn collect(pids: &HashSet<u32>) -> Result<HashMap<u32, usize>> {
    let mut active = HashSet::new();
    let mut available = false;
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        match fs::File::open(path) {
            Ok(file) => {
                inodes(BufReader::new(file), &mut active)?;
                available = true;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        }
    }
    if !available {
        return Err(crate::ProcsError::Platform(
            "No TCP tables in procfs".into(),
        ));
    }
    let mut counts = HashMap::new();
    if active.is_empty() {
        return Ok(counts);
    }
    let mut seen = HashSet::new();
    for &pid in pids {
        let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        seen.clear();
        for entry in entries.flatten() {
            let Ok(path) = fs::read_link(entry.path()) else {
                continue;
            };
            if let Some(inode) = path
                .to_str()
                .and_then(|s| s.strip_prefix("socket:["))
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|id| active.contains(id))
            {
                seen.insert(inode);
            }
        }
        if !seen.is_empty() {
            counts.insert(pid, seen.len());
        }
    }
    Ok(counts)
}

#[test]
fn filters_listeners_and_unowned_rows() {
    let data =
        b"header\n0: a b 0A c d e f g 12\n1: a b 01 c d e f g 87\n2: a b 06 c d e f g 0\nshort\n";
    let mut set = HashSet::new();
    inodes(&data[..], &mut set).unwrap();
    assert_eq!(set, HashSet::from([87]));
}
