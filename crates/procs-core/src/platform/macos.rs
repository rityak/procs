//! Read-only macOS process provider.
//!
//! Syscalls in this module are compiled only for `target_os = "macos"`.
//! Path and plist rules live in `macos_logic` and are tested on every host.
//!
//! `libc` does not define `kinfo_proc` for Darwin, so the sysctl record is
//! declared here from the user-space XNU headers (`sys/sysctl.h`, `sys/proc.h`,
//! `sys/vm.h`). Sizes below are the LP64 layout (296 + 352 = 648).

use super::{timestamp_ms, Provider, RawSnapshot};
use crate::grouper::{is_shell_or_interpreter_exe, ProcessEntry};
use crate::macos_logic::{
    bundle_id_from_plist, is_outer_main_executable, outermost_app_bundle, parse_procargs2,
};
use crate::{
    DetailedMemory, IconData, IoStats, MacosProcessDetails, OwnerKind, ProcessDetails, ProcessInfo,
    ProcessOwner, ProcessPlatformMeta, ProcessState, ProcessStats, ProcsError, Result,
};
use std::collections::HashMap;
use std::ffi::CStr;
use std::fs;
use std::mem::{size_of, MaybeUninit};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_PROCARGS_BYTES: usize = 1024 * 1024;
const MAX_PROCESS_COUNT: usize = 1_000_000;
const USER_CACHE_LIMIT: usize = 256;

/// `PROC_PIDTBSDINFO`. Implicit 4-byte padding after `pbi_nice` aligns the
/// following `uint64_t` fields; the total is 136.
#[repr(C)]
#[allow(dead_code)]
struct ProcBsdInfo {
    pbi_flags: u32,
    pbi_status: u32,
    pbi_xstatus: u32,
    pbi_pid: u32,
    pbi_ppid: u32,
    pbi_uid: u32,
    pbi_gid: u32,
    pbi_ruid: u32,
    pbi_rgid: u32,
    pbi_svuid: u32,
    pbi_svgid: u32,
    rfu_1: u32,
    pbi_comm: [u8; 16],
    pbi_name: [u8; 32],
    pbi_nfiles: u32,
    pbi_pgid: u32,
    pbi_pjobc: u32,
    e_tdev: u32,
    e_tpgid: u32,
    pbi_nice: i32,
    pbi_start_tvsec: u64,
    pbi_start_tvusec: u64,
}

/// `PROC_PIDTASKINFO`. Twelve trailing `int32_t` fields; the total is 96.
#[repr(C)]
#[allow(dead_code)]
struct ProcTaskInfo {
    pti_virtual_size: u64,
    pti_resident_size: u64,
    pti_total_user: u64,
    pti_total_system: u64,
    pti_threads_user: u64,
    pti_threads_system: u64,
    pti_policy: i32,
    pti_faults: i32,
    pti_pageins: i32,
    pti_cow_faults: i32,
    pti_messages_sent: i32,
    pti_messages_received: i32,
    pti_syscalls_mach: i32,
    pti_syscalls_unix: i32,
    pti_csw: i32,
    pti_threadnum: i32,
    pti_numrunning: i32,
    pti_priority: i32,
}

const _: () = assert!(size_of::<ProcBsdInfo>() == 136);
const _: () = assert!(size_of::<ProcTaskInfo>() == 96);

// xnu `bsd/sys/proc.h` status values exported through `pbi_status`.
const SIDL: u32 = 1;
const SRUN: u32 = 2;
const SSLEEP: u32 = 3;
const SSTOP: u32 = 4;
const SZOMB: u32 = 5;

const MAXCOMLEN: usize = 16;
const WMESGLEN: usize = 7;
const COMAPT_MAXLOGNAME: usize = 12;
const NGROUPS: usize = 16;

#[repr(C)]
#[allow(dead_code)]
struct Timeval {
    tv_sec: i64,
    tv_usec: i32,
}

#[repr(C)]
#[allow(dead_code)]
struct Itimerval {
    it_interval: Timeval,
    it_value: Timeval,
}

/// User-space `struct extern_proc` (`sys/proc.h`). The leading union is the
/// same width as `timeval` on LP64.
#[repr(C)]
#[allow(dead_code)]
struct ExternProc {
    p_starttime: Timeval,
    p_vmspace: *mut (),
    p_sigacts: *mut (),
    p_flag: i32,
    p_stat: i8,
    p_pid: i32,
    p_oppid: i32,
    p_dupfd: i32,
    user_stack: *mut (),
    exit_thread: *mut (),
    p_debugger: i32,
    sigwait: i32,
    p_estcpu: u32,
    p_cpticks: i32,
    p_pctcpu: u32,
    p_wchan: *mut (),
    p_wmesg: *mut (),
    p_swtime: u32,
    p_slptime: u32,
    p_realtimer: Itimerval,
    p_rtime: Timeval,
    p_uticks: u64,
    p_sticks: u64,
    p_iticks: u64,
    p_traceflag: i32,
    p_tracep: *mut (),
    p_siglist: i32,
    p_textvp: *mut (),
    p_holdcnt: i32,
    p_sigmask: u32,
    p_sigignore: u32,
    p_sigcatch: u32,
    p_priority: u8,
    p_usrpri: u8,
    p_nice: i8,
    p_comm: [i8; MAXCOMLEN + 1],
    p_pgrp: *mut (),
    p_addr: *mut (),
    p_xstat: u16,
    p_acflag: u16,
    p_ru: *mut (),
}

#[repr(C)]
#[allow(dead_code)]
struct Pcred {
    pc_lock: [i8; 72],
    pc_ucred: *mut (),
    p_ruid: u32,
    p_svuid: u32,
    p_rgid: u32,
    p_svgid: u32,
    p_refcnt: i32,
}

#[repr(C)]
#[allow(dead_code)]
struct Ucred {
    cr_ref: i32,
    cr_uid: u32,
    cr_ngroups: i16,
    cr_groups: [u32; NGROUPS],
}

/// User-space placeholder `struct vmspace` from `sys/vm.h`.
#[repr(C)]
#[allow(dead_code)]
struct Vmspace {
    dummy: i32,
    dummy2: *mut (),
    dummy3: [i32; 5],
    dummy4: [*mut (); 3],
}

#[repr(C)]
#[allow(dead_code)]
struct Eproc {
    e_paddr: *mut (),
    e_sess: *mut (),
    e_pcred: Pcred,
    e_ucred: Ucred,
    e_vm: Vmspace,
    e_ppid: i32,
    e_pgid: i32,
    e_jobc: i16,
    e_tdev: i32,
    e_tpgid: i32,
    e_tsess: *mut (),
    e_wmesg: [i8; WMESGLEN + 1],
    e_xsize: i32,
    e_xrssize: i16,
    e_xccount: i16,
    e_xswrss: i16,
    e_flag: i32,
    e_login: [i8; COMAPT_MAXLOGNAME],
    e_spare: [i32; 4],
}

#[repr(C)]
#[allow(dead_code)]
struct KinfoProc {
    kp_proc: ExternProc,
    kp_eproc: Eproc,
}

const _: () = assert!(size_of::<libc::timeval>() == size_of::<Timeval>());
const _: () = assert!(size_of::<ExternProc>() == 296);
const _: () = assert!(size_of::<Eproc>() == 352);
const _: () = assert!(size_of::<KinfoProc>() == 648);
const _: () = assert!(size_of::<libc::proc_fdinfo>() == 8);

#[derive(Clone, Copy)]
struct CpuSample {
    ticks: u64,
    start_sec: Option<u64>,
    start_usec: Option<u64>,
    instant: Instant,
}

struct ScannedSnapshot {
    raw: RawSnapshot,
    samples: HashMap<u32, CpuSample>,
}

struct Identity {
    ppid: Option<u32>,
    name: String,
    cmdline: Vec<String>,
    owner: ProcessOwner,
    uid: u32,
    bundle_path: Option<PathBuf>,
    bundle_id: Option<String>,
    is_gui: bool,
    icon_key: Option<String>,
}

pub(crate) struct MacosProvider {
    previous: HashMap<u32, CpuSample>,
    users: HashMap<u32, Option<String>>,
}

impl MacosProvider {
    pub(crate) fn new() -> Self {
        Self {
            previous: HashMap::new(),
            users: HashMap::new(),
        }
    }

    fn scan(&mut self, include_stats: bool) -> Result<ScannedSnapshot> {
        let listed = list_kinfo_procs()?;
        let euid = current_euid();
        let mut processes = Vec::with_capacity(listed.len());
        let mut samples = HashMap::new();
        let mut bundles = HashMap::new();
        for info in &listed {
            let Some((entry, sample)) = self.process_entry(info, include_stats, euid, &mut bundles)
            else {
                continue;
            };
            if let Some(sample) = sample {
                samples.insert(entry.process.pid, sample);
            }
            processes.push(entry);
        }
        Ok(ScannedSnapshot {
            raw: RawSnapshot {
                timestamp_ms: timestamp_ms(),
                processes,
            },
            samples,
        })
    }

    fn process_entry(
        &mut self,
        info: &KinfoProc,
        include_stats: bool,
        euid: u32,
        bundles: &mut HashMap<PathBuf, Option<String>>,
    ) -> Option<(ProcessEntry, Option<CpuSample>)> {
        let pid_i = info.kp_proc.p_pid;
        let pid = u32::try_from(pid_i).ok()?;
        let exe_path = match process_exe(pid_i) {
            Ok(path) => path,
            Err(_) => return None,
        };
        let bsd = read_bsdinfo(pid_i);
        let task = if include_stats {
            read_taskinfo(pid_i)
        } else {
            None
        };
        let identity = self.identity(info, exe_path.as_deref(), bundles, euid);
        let started_at_ms = bsd
            .as_ref()
            .and_then(|info| info.pbi_start_tvsec.checked_mul(1000));
        let sample = task.as_ref().map(|task| CpuSample {
            ticks: task.pti_total_user.saturating_add(task.pti_total_system),
            start_sec: bsd.as_ref().map(|info| info.pbi_start_tvsec),
            start_usec: bsd.as_ref().map(|info| info.pbi_start_tvusec),
            instant: Instant::now(),
        });
        let stats = include_stats.then(|| ProcessStats {
            cpu_usage_percent: 0.0,
            memory_rss_bytes: task
                .as_ref()
                .map(|info| info.pti_resident_size)
                .unwrap_or(0),
        });
        let entry = ProcessEntry {
            process: ProcessInfo {
                pid,
                ppid: identity.ppid,
                name: identity.name,
                exe_path,
                cmdline: identity.cmdline,
                owner: identity.owner,
                stats,
            },
            is_gui: identity.is_gui,
            display_name: None,
            icon_key: identity.icon_key,
            cgroup_unit: None,
            desktop_id: None,
            flatpak_id: None,
            uid: Some(identity.uid),
            app_user_model_id: None,
            file_description: None,
            company_name: None,
            session_id: None,
            is_uwp: false,
            started_at_ms,
            bundle_id: identity.bundle_id,
            bundle_path: identity.bundle_path,
        };
        Some((entry, sample))
    }

    fn identity(
        &mut self,
        info: &KinfoProc,
        exe_path: Option<&Path>,
        bundles: &mut HashMap<PathBuf, Option<String>>,
        euid: u32,
    ) -> Identity {
        let uid = info.kp_eproc.e_ucred.cr_uid;
        let interpreter = is_shell_or_interpreter_exe(exe_path);
        let (bundle_path, bundle_id, is_gui) = bundle_fields(exe_path, bundles);
        let (bundle_path, bundle_id, icon_key) = if interpreter {
            (None, None, None)
        } else {
            let icon_key = bundle_id.as_ref().and_then(|id| icon_key_for(id));
            (bundle_path, bundle_id, icon_key)
        };
        Identity {
            ppid: u32::try_from(info.kp_eproc.e_ppid).ok(),
            name: process_name(&info.kp_proc.p_comm, exe_path),
            cmdline: command_line(info.kp_proc.p_pid, exe_path),
            owner: self.owner(uid, euid),
            uid,
            bundle_path,
            bundle_id,
            is_gui,
            icon_key,
        }
    }

    fn owner(&mut self, uid: u32, euid: u32) -> ProcessOwner {
        let kind = if uid == 0 {
            OwnerKind::System
        } else if uid == euid {
            OwnerKind::CurrentUser
        } else {
            OwnerKind::OtherUser
        };
        ProcessOwner {
            kind,
            id: Some(uid.to_string()),
            name: self.user_name(uid),
        }
    }

    fn user_name(&mut self, uid: u32) -> Option<String> {
        if let Some(name) = self.users.get(&uid) {
            return name.clone();
        }
        let name = lookup_user_name(uid);
        if self.users.len() >= USER_CACHE_LIMIT {
            self.users.clear();
        }
        self.users.insert(uid, name.clone());
        name
    }

    fn apply_cpu_deltas(&self, snapshot: &mut ScannedSnapshot) {
        for entry in &mut snapshot.raw.processes {
            let Some(stats) = entry.process.stats.as_mut() else {
                continue;
            };
            let Some(sample) = snapshot.samples.get(&entry.process.pid) else {
                continue;
            };
            let Some(previous) = self.previous.get(&entry.process.pid) else {
                continue;
            };
            stats.cpu_usage_percent = cpu_percent(previous, sample);
        }
    }

    fn details(&mut self, pid: u32) -> Result<ProcessDetails> {
        let listed = list_kinfo_procs()?;
        let pid_i = i32::try_from(pid).map_err(|_| missing_process())?;
        let info = listed
            .iter()
            .find(|info| info.kp_proc.p_pid == pid_i)
            .ok_or_else(missing_process)?;
        let exe_path = match process_exe(pid_i) {
            Ok(path) => path,
            Err(_) => return Err(missing_process()),
        };
        let mut bundles = HashMap::new();
        let identity = self.identity(info, exe_path.as_deref(), &mut bundles, current_euid());
        let bsd = read_bsdinfo(pid_i);
        let task = read_taskinfo(pid_i);
        let children = child_pids(&listed, pid_i);
        let memory_rss_bytes = task
            .as_ref()
            .map(|info| info.pti_resident_size)
            .unwrap_or(0);
        Ok(ProcessDetails {
            process: ProcessInfo {
                pid,
                ppid: identity.ppid,
                name: identity.name,
                exe_path,
                cmdline: identity.cmdline,
                owner: identity.owner,
                stats: Some(ProcessStats {
                    cpu_usage_percent: 0.0,
                    memory_rss_bytes,
                }),
            },
            started_at_ms: bsd
                .as_ref()
                .and_then(|info| info.pbi_start_tvsec.checked_mul(1000)),
            state: bsd
                .as_ref()
                .map(|info| process_state(info.pbi_status))
                .unwrap_or(ProcessState::Running),
            cpu_user_ms: task.as_ref().map(|info| ticks_to_ms(info.pti_total_user)),
            cpu_kernel_ms: task.as_ref().map(|info| ticks_to_ms(info.pti_total_system)),
            memory: DetailedMemory {
                rss_bytes: task.as_ref().map(|info| info.pti_resident_size),
                virtual_bytes: task.as_ref().map(|info| info.pti_virtual_size),
                private_bytes: None,
                peak_rss_bytes: None,
            },
            io: IoStats::default(),
            thread_count: task
                .as_ref()
                .and_then(|info| u32::try_from(info.pti_threadnum).ok()),
            handle_count: open_file_count(pid_i),
            priority: bsd.as_ref().map(|info| info.pbi_nice),
            children,
            platform: ProcessPlatformMeta::Macos(MacosProcessDetails {
                uid: Some(identity.uid),
                bundle_id: identity.bundle_id,
            }),
        })
    }
}

impl Provider for MacosProvider {
    fn collect(&mut self, include_stats: bool) -> Result<RawSnapshot> {
        let mut scanned = self.scan(include_stats)?;
        if include_stats && self.previous.is_empty() {
            self.previous.clone_from(&scanned.samples);
            std::thread::sleep(Duration::from_millis(100));
            scanned = self.scan(true)?;
        }
        if include_stats {
            self.apply_cpu_deltas(&mut scanned);
            self.previous = scanned.samples;
        }
        Ok(scanned.raw)
    }

    fn process_details(&mut self, pid: u32) -> Result<ProcessDetails> {
        self.details(pid)
    }

    #[cfg(feature = "control")]
    fn terminate_process(&mut self, pid: u32) -> Result<()> {
        if pid <= 1 {
            return Err(ProcsError::Platform(
                "refusing to terminate PID 0 or 1".to_owned(),
            ));
        }
        let pid = i32::try_from(pid)
            .map_err(|_| ProcsError::Platform("PID is out of range".to_owned()))?;
        if unsafe { libc::kill(pid, libc::SIGTERM) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error().into())
        }
    }
}

pub(crate) fn load_icon(key: &str) -> Result<Option<IconData>> {
    if key.is_empty() || key.contains('\0') || !key.starts_with("macos:") {
        return Err(ProcsError::InvalidIconKey(key.to_owned()));
    }
    Ok(None)
}

fn missing_process() -> ProcsError {
    ProcsError::Io("process does not exist or is not accessible".to_owned())
}

fn current_euid() -> u32 {
    unsafe { libc::geteuid() }
}

fn list_kinfo_procs() -> Result<Vec<KinfoProc>> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ALL, 0];
    let mut bytes_needed = sysctl_len(&mut mib)?;
    let stride = size_of::<KinfoProc>();
    for _ in 0..6 {
        let capacity = bytes_needed.saturating_add(stride.saturating_mul(32)) / stride.max(1);
        if capacity > MAX_PROCESS_COUNT {
            return Err(ProcsError::Platform(
                "process table is unreasonably large".to_owned(),
            ));
        }
        let mut procs = Vec::<KinfoProc>::with_capacity(capacity.max(1));
        let mut bytes = procs.capacity() * stride;
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                procs.as_mut_ptr().cast(),
                &mut bytes,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOMEM) {
                bytes_needed = bytes.max(bytes_needed.saturating_mul(2));
                continue;
            }
            return Err(error.into());
        }
        if stride == 0 || bytes % stride != 0 {
            return Err(ProcsError::Platform(format!(
                "KERN_PROC_ALL returned {bytes} bytes, not a multiple of kinfo_proc ({stride})"
            )));
        }
        let count = bytes / stride;
        if count > procs.capacity() {
            return Err(ProcsError::Platform(
                "KERN_PROC_ALL wrote past the supplied buffer".to_owned(),
            ));
        }
        // `sysctl` initialized `count` records. The tail of the allocation stays
        // out of `len` and is not read.
        unsafe { procs.set_len(count) };
        return Ok(procs);
    }
    Err(ProcsError::Platform(
        "KERN_PROC_ALL size kept changing".to_owned(),
    ))
}

fn sysctl_len(mib: &mut [libc::c_int]) -> Result<usize> {
    let mut size: libc::size_t = 0;
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 {
        Ok(size)
    } else {
        Err(std::io::Error::last_os_error().into())
    }
}

fn process_exe(pid: i32) -> Result<Option<PathBuf>> {
    let mut buffer = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    clear_errno();
    let written =
        unsafe { libc::proc_pidpath(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
    if written <= 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            return Err(error.into());
        }
        return Ok(None);
    }
    let length = (written as usize).min(buffer.len());
    let bytes = &buffer[..length];
    let bytes = bytes.split(|&byte| byte == 0).next().unwrap_or(bytes);
    if bytes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(PathBuf::from(
            String::from_utf8_lossy(bytes).into_owned(),
        )))
    }
}

fn clear_errno() {
    unsafe {
        *libc::__error() = 0;
    }
}

fn read_bsdinfo(pid: i32) -> Option<ProcBsdInfo> {
    read_procinfo(pid, libc::PROC_PIDTBSDINFO)
}

fn read_taskinfo(pid: i32) -> Option<ProcTaskInfo> {
    read_procinfo(pid, libc::PROC_PIDTASKINFO)
}

fn read_procinfo<T>(pid: i32, flavor: libc::c_int) -> Option<T> {
    let mut info = MaybeUninit::<T>::zeroed();
    let wrote = unsafe {
        libc::proc_pidinfo(
            pid,
            flavor,
            0,
            info.as_mut_ptr().cast(),
            size_of::<T>() as libc::c_int,
        )
    };
    if wrote < size_of::<T>() as libc::c_int {
        None
    } else {
        Some(unsafe { info.assume_init() })
    }
}

fn open_file_count(pid: i32) -> Option<u32> {
    clear_errno();
    let bytes =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if bytes <= 0 {
        return None;
    }
    let stride = libc::PROC_PIDLISTFD_SIZE;
    if stride <= 0 {
        return None;
    }
    u32::try_from(bytes / stride).ok()
}

fn command_line(pid: i32, exe: Option<&Path>) -> Vec<String> {
    read_procargs(pid).unwrap_or_else(|| match exe {
        Some(path) => vec![path.to_string_lossy().into_owned()],
        None => Vec::new(),
    })
}

fn read_procargs(pid: i32) -> Option<Vec<String>> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let reported = sysctl_len(&mut mib).ok()?;
    if reported < 4 {
        return None;
    }
    let capacity = reported.min(MAX_PROCARGS_BYTES);
    let mut buffer = vec![0u8; capacity];
    let mut actual = buffer.len();
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buffer.as_mut_ptr().cast(),
            &mut actual,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || actual < 4 {
        return None;
    }
    buffer.truncate(actual);
    parse_procargs2(&buffer)
}

fn process_name(comm: &[i8], exe: Option<&Path>) -> String {
    let name = c_chars_to_string(comm);
    if !name.is_empty() {
        return name;
    }
    exe.and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_default()
}

fn c_chars_to_string(bytes: &[i8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    let raw: Vec<u8> = bytes[..end].iter().map(|byte| *byte as u8).collect();
    String::from_utf8_lossy(&raw).into_owned()
}

fn bundle_fields(
    exe: Option<&Path>,
    cache: &mut HashMap<PathBuf, Option<String>>,
) -> (Option<PathBuf>, Option<String>, bool) {
    let bundle = exe.and_then(outermost_app_bundle);
    let bundle_id = bundle
        .as_ref()
        .and_then(|path| cached_bundle_id(path, cache));
    let is_gui = exe
        .zip(bundle.as_deref())
        .is_some_and(|(exe, bundle)| is_outer_main_executable(exe, bundle));
    (bundle, bundle_id, is_gui)
}

fn cached_bundle_id(bundle: &Path, cache: &mut HashMap<PathBuf, Option<String>>) -> Option<String> {
    if let Some(cached) = cache.get(bundle) {
        return cached.clone();
    }
    let id = read_bundle_id(bundle);
    cache.insert(bundle.to_path_buf(), id.clone());
    id
}

fn read_bundle_id(bundle: &Path) -> Option<String> {
    let bytes = fs::read(bundle.join("Contents/Info.plist")).ok()?;
    bundle_id_from_plist(&String::from_utf8_lossy(&bytes))
}

fn icon_key_for(bundle_id: &str) -> Option<String> {
    if bundle_id.is_empty() || bundle_id.contains('\0') {
        None
    } else {
        Some(format!("macos:bundle:{bundle_id}"))
    }
}

fn lookup_user_name(uid: u32) -> Option<String> {
    let mut buf_len = 16 * 1024;
    for _ in 0..3 {
        let mut buffer = vec![0u8; buf_len];
        let mut pwd = unsafe { MaybeUninit::<libc::passwd>::zeroed().assume_init() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut pwd,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            buf_len = buf_len.saturating_mul(2);
            continue;
        }
        if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
            return None;
        }
        let name = unsafe { CStr::from_ptr(pwd.pw_name) }
            .to_string_lossy()
            .into_owned();
        return if name.is_empty() { None } else { Some(name) };
    }
    None
}

fn child_pids(listed: &[KinfoProc], parent: i32) -> Vec<u32> {
    let mut children: Vec<u32> = listed
        .iter()
        .filter(|info| info.kp_eproc.e_ppid == parent && info.kp_proc.p_pid != parent)
        .filter_map(|info| u32::try_from(info.kp_proc.p_pid).ok())
        .collect();
    children.sort_unstable();
    children
}

fn process_state(status: u32) -> ProcessState {
    match status {
        SIDL => ProcessState::Idle,
        SRUN => ProcessState::Running,
        SSLEEP => ProcessState::Sleeping,
        SSTOP => ProcessState::Stopped,
        SZOMB => ProcessState::Zombie,
        _ => ProcessState::Running,
    }
}

fn cpu_percent(previous: &CpuSample, current: &CpuSample) -> f32 {
    if !same_generation(previous, current) {
        return 0.0;
    }
    let elapsed_ns = current
        .instant
        .saturating_duration_since(previous.instant)
        .as_nanos();
    if elapsed_ns == 0 {
        return 0.0;
    }
    let (numer, denom) = mach_timebase();
    if denom == 0 {
        return 0.0;
    }
    let delta = current.ticks.saturating_sub(previous.ticks);
    let delta_ns = u128::from(delta).saturating_mul(u128::from(numer)) / u128::from(denom);
    let cpus = u128::from(logical_cpus().max(1));
    let percent = (delta_ns as f64) / (elapsed_ns as f64) / (cpus as f64) * 100.0;
    if percent.is_finite() {
        (percent as f32).clamp(0.0, 100.0)
    } else {
        0.0
    }
}

fn same_generation(previous: &CpuSample, current: &CpuSample) -> bool {
    previous.start_sec.is_some()
        && previous.start_sec == current.start_sec
        && previous.start_usec == current.start_usec
}

fn ticks_to_ms(ticks: u64) -> u64 {
    let (numer, denom) = mach_timebase();
    if denom == 0 {
        return 0;
    }
    let nanos = u128::from(ticks).saturating_mul(u128::from(numer)) / u128::from(denom);
    u64::try_from(nanos / 1_000_000).unwrap_or(u64::MAX)
}

#[allow(deprecated)]
fn mach_timebase() -> (u32, u32) {
    use std::sync::OnceLock;
    static TIMEBASE: OnceLock<(u32, u32)> = OnceLock::new();
    *TIMEBASE.get_or_init(|| {
        let mut info = libc::mach_timebase_info { numer: 1, denom: 1 };
        let rc = unsafe { libc::mach_timebase_info(&mut info) };
        if rc != 0 || info.denom == 0 {
            (1, 1)
        } else {
            (info.numer, info.denom)
        }
    })
}

fn logical_cpus() -> u32 {
    use std::sync::OnceLock;
    static NCPU: OnceLock<u32> = OnceLock::new();
    *NCPU.get_or_init(|| {
        let mut mib = [libc::CTL_HW, libc::HW_NCPU];
        let mut ncpu: i32 = 0;
        let mut size = size_of::<i32>();
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                (&mut ncpu as *mut i32).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || ncpu <= 0 {
            1
        } else {
            ncpu as u32
        }
    })
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    fn field_offset<T, F>(field: *const F, base: *const T) -> usize {
        (field as usize).wrapping_sub(base as usize)
    }

    #[test]
    fn kinfo_offsets_match_the_lp64_sdk() {
        assert_eq!(size_of::<KinfoProc>(), 648);
        assert_eq!(size_of::<ProcBsdInfo>(), 136);
        assert_eq!(size_of::<ProcTaskInfo>(), 96);
        let base = MaybeUninit::<KinfoProc>::uninit();
        let proc_base = base.as_ptr();
        let bsd = MaybeUninit::<ProcBsdInfo>::uninit();
        let bsd_base = bsd.as_ptr();
        unsafe {
            assert_eq!(
                field_offset(std::ptr::addr_of!((*proc_base).kp_proc.p_pid), proc_base),
                40
            );
            assert_eq!(
                field_offset(std::ptr::addr_of!((*proc_base).kp_proc.p_stat), proc_base),
                36
            );
            assert_eq!(
                field_offset(std::ptr::addr_of!((*proc_base).kp_eproc.e_ppid), proc_base),
                560
            );
            assert_eq!(
                field_offset(std::ptr::addr_of!((*proc_base).kp_eproc.e_pgid), proc_base),
                564
            );
            assert_eq!(
                field_offset(
                    std::ptr::addr_of!((*proc_base).kp_eproc.e_ucred.cr_uid),
                    proc_base
                ),
                420
            );
            assert_eq!(
                field_offset(std::ptr::addr_of!((*bsd_base).pbi_start_tvsec), bsd_base),
                120
            );
        }
    }
}
