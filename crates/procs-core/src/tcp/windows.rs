use super::*;
use std::mem::size_of;
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_LISTEN,
        TCP_TABLE_OWNER_PID_ALL,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
};

fn table(family: u16) -> Result<Vec<u32>> {
    let mut words = vec![0u32; 1024];
    for _ in 0..5 {
        let mut bytes = (words.len() * size_of::<u32>()) as u32;
        // SAFETY: the initialized DWORD buffer has the advertised byte capacity.
        let code = unsafe {
            GetExtendedTcpTable(
                words.as_mut_ptr().cast(),
                &mut bytes,
                0,
                family.into(),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        match code {
            NO_ERROR => return Ok(words),
            ERROR_INSUFFICIENT_BUFFER => words.resize((bytes as usize).div_ceil(4), 0),
            _ => return Err(std::io::Error::from_raw_os_error(code as i32).into()),
        }
    }
    Err(crate::ProcsError::Platform("TCP table kept growing".into()))
}

pub(super) fn collect(pids: &HashSet<u32>) -> Result<HashMap<u32, usize>> {
    let mut counts = HashMap::new();
    for family in [AF_INET, AF_INET6] {
        let data = table(family)?;
        let width = if family == AF_INET {
            size_of::<MIB_TCPROW_OWNER_PID>()
        } else {
            size_of::<MIB_TCP6ROW_OWNER_PID>()
        } / size_of::<u32>();
        for row in data[1..].chunks_exact(width).take(data[0] as usize) {
            // SAFETY: each slice is a complete, DWORD-aligned row of the
            // requested family. Both C records consist only of integers.
            let (pid, state) = unsafe {
                if family == AF_INET {
                    let r = &*row.as_ptr().cast::<MIB_TCPROW_OWNER_PID>();
                    (r.dwOwningPid, r.dwState)
                } else {
                    let r = &*row.as_ptr().cast::<MIB_TCP6ROW_OWNER_PID>();
                    (r.dwOwningPid, r.dwState)
                }
            };
            if state != MIB_TCP_STATE_LISTEN as u32 && pids.contains(&pid) {
                *counts.entry(pid).or_default() += 1;
            }
        }
    }
    Ok(counts)
}
