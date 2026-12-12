use super::{timestamp_ms, Provider, RawSnapshot};
use crate::grouper::ProcessEntry;
use crate::icons::validate_safe_path;
use crate::{
    DetailedMemory, IconData, IoStats, OwnerKind, ProcessDetails, ProcessInfo, ProcessOwner,
    ProcessPlatformMeta, ProcessState, ProcessStats, ProcsError, Result, WindowsProcessDetails,
};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
use windows_sys::Win32::Graphics::Gdi::{
    DeleteObject, GetDC, GetDIBits, GetObjectW, ReleaseDC, BITMAP, BITMAPINFO, BITMAPINFOHEADER,
    BI_RGB, DIB_RGB_COLORS,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    CreateWellKnownSid, EqualSid, GetLengthSid, GetTokenInformation, IsValidSid, LookupAccountSidW,
    TokenUser, WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows_sys::Win32::Storage::Packaging::Appx::GetApplicationUserModelId;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetPriorityClass, GetProcessHandleCount, GetProcessIoCounters,
    GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, IO_COUNTERS,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
};
#[cfg(feature = "control")]
use windows_sys::Win32::System::Threading::{TerminateProcess, PROCESS_TERMINATE};
use windows_sys::Win32::UI::Shell::ExtractIconExW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, EnumChildWindows, EnumWindows, GetIconInfo, GetWindow, GetWindowLongW,
    GetWindowThreadProcessId, IsWindowVisible, GWL_EXSTYLE, GW_OWNER, HICON, ICONINFO,
    WS_EX_TOOLWINDOW,
};

const MAX_INTERNAL_CACHE_ENTRIES: usize = 512;

#[derive(Clone, Copy)]
struct CpuSample {
    ticks: u64,
    creation: u64,
    instant: Instant,
}

#[derive(Clone, Default)]
struct VersionInfo {
    description: Option<String>,
    company: Option<String>,
}

/// 4-byte aligned SID storage safe to pass to Win32 security APIs.
#[derive(Clone, PartialEq, Eq, Hash)]
struct AlignedSid(Vec<u32>);

impl AlignedSid {
    fn from_ptr(ptr: *const c_void, byte_len: usize) -> Option<Self> {
        if ptr.is_null() || byte_len == 0 {
            return None;
        }
        let words = byte_len.div_ceil(size_of::<u32>());
        let mut buf = vec![0_u32; words];
        unsafe {
            std::ptr::copy_nonoverlapping(
                ptr.cast::<u8>(),
                buf.as_mut_ptr().cast::<u8>(),
                byte_len,
            );
        }
        Some(Self(buf))
    }

    fn as_mut_ptr(&self) -> *mut c_void {
        self.0.as_ptr().cast_mut().cast::<c_void>()
    }
}

pub(crate) struct WindowsProvider {
    previous: HashMap<u32, CpuSample>,
    versions: HashMap<PathBuf, VersionInfo>,
    identity: WindowsIdentity,
    owners: HashMap<AlignedSid, ProcessOwner>,
}

impl WindowsProvider {
    pub(crate) fn new() -> Self {
        Self {
            previous: HashMap::new(),
            versions: HashMap::new(),
            identity: WindowsIdentity::new(),
            owners: HashMap::new(),
        }
    }

    fn scan(&mut self, include_stats: bool) -> Result<(RawSnapshot, HashMap<u32, CpuSample>)> {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error().into());
        }
        let snapshot = OwnedHandle(snapshot);
        let gui_pids = visible_window_pids();
        let mut processes = Vec::new();
        let mut samples = HashMap::new();
        let mut exe_buffer = vec![0_u16; 4096];
        let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut available = unsafe { Process32FirstW(snapshot.0, &mut entry) } != 0;
        while available {
            let pid = entry.th32ProcessID;
            if pid != 0 {
                self.read_process(
                    &entry,
                    &gui_pids,
                    include_stats,
                    &mut exe_buffer,
                    &mut processes,
                    &mut samples,
                );
            }
            available = unsafe { Process32NextW(snapshot.0, &mut entry) } != 0;
        }
        Ok((
            RawSnapshot {
                timestamp_ms: timestamp_ms(),
                processes,
            },
            samples,
        ))
    }

    fn read_process(
        &mut self,
        entry: &PROCESSENTRY32W,
        gui_pids: &HashSet<u32>,
        include_stats: bool,
        exe_buffer: &mut Vec<u16>,
        processes: &mut Vec<ProcessEntry>,
        samples: &mut HashMap<u32, CpuSample>,
    ) {
        let pid = entry.th32ProcessID;
        let handle = open_process(pid);
        let exe_path = handle
            .as_ref()
            .and_then(|handle| process_exe(handle.0, exe_buffer));
        let version = exe_path.as_ref().map(|path| {
            if self.versions.len() >= MAX_INTERNAL_CACHE_ENTRIES
                && !self.versions.contains_key(path)
            {
                self.versions.clear();
            }
            self.versions
                .entry(path.clone())
                .or_insert_with(|| read_version_info(path))
                .clone()
        });
        let (aumid, memory, times) = if let Some(handle) = &handle {
            (
                application_user_model_id(handle.0),
                process_memory(handle.0),
                process_times(handle.0),
            )
        } else {
            (None, None, None)
        };
        let started_at_ms = times.and_then(|(creation, _)| filetime_unix_ms(creation));
        if let Some((creation, ticks)) = times {
            samples.insert(
                pid,
                CpuSample {
                    ticks,
                    creation,
                    instant: Instant::now(),
                },
            );
        }
        let mut session_id = 0;
        let session_id =
            unsafe { ProcessIdToSessionId(pid, &mut session_id) != 0 }.then_some(session_id);
        let is_uwp = aumid.is_some()
            || exe_path.as_deref().is_some_and(|path| {
                path.to_string_lossy()
                    .to_lowercase()
                    .contains("\\windowsapps\\")
            });
        let name = wide_array_to_string(&entry.szExeFile);
        let owner = handle
            .as_ref()
            .map(|handle| self.process_owner(handle.0))
            .unwrap_or_default();
        let stats = include_stats.then(|| ProcessStats {
            cpu_usage_percent: 0.0,
            memory_rss_bytes: memory.unwrap_or(0),
        });
        processes.push(ProcessEntry {
            process: ProcessInfo {
                pid,
                ppid: Some(entry.th32ParentProcessID),
                name,
                exe_path: exe_path.clone(),
                cmdline: exe_path
                    .as_ref()
                    .map(|path| vec![path.to_string_lossy().into_owned()])
                    .unwrap_or_default(),
                owner,
                stats,
            },
            is_gui: gui_pids.contains(&pid),
            display_name: None,
            icon_key: exe_path
                .as_ref()
                .map(|path| format!("windows:exe:{}", path.to_string_lossy())),
            cgroup_unit: None,
            desktop_id: None,
            flatpak_id: None,
            uid: None,
            app_user_model_id: aumid,
            file_description: version.as_ref().and_then(|info| info.description.clone()),
            company_name: version.as_ref().and_then(|info| info.company.clone()),
            session_id,
            is_uwp,
            started_at_ms,
            bundle_id: None,
            bundle_path: None,
        });
    }

    fn process_owner(&mut self, handle: HANDLE) -> ProcessOwner {
        let Some(sid) = process_token_sid(handle) else {
            return ProcessOwner::default();
        };
        if let Some(owner) = self.owners.get(&sid) {
            return owner.clone();
        }
        let kind = if self
            .identity
            .system_sids
            .iter()
            .any(|system| sid_equal(&sid, system))
        {
            OwnerKind::System
        } else if self
            .identity
            .current_user_sid
            .as_ref()
            .is_some_and(|current| sid_equal(&sid, current))
        {
            OwnerKind::CurrentUser
        } else {
            OwnerKind::OtherUser
        };
        let owner = ProcessOwner {
            kind,
            id: sid_string(&sid),
            name: account_name(&sid),
        };
        if self.owners.len() >= MAX_INTERNAL_CACHE_ENTRIES {
            self.owners.clear();
        }
        self.owners.insert(sid, owner.clone());
        owner
    }

    fn details(&mut self, pid: u32) -> Result<ProcessDetails> {
        let (entry, children) = find_process_and_children(pid)?;
        let handle = open_process(pid).ok_or_else(process_not_found)?;
        let mut exe_buffer = vec![0_u16; 4096];
        let exe_path = process_exe(handle.0, &mut exe_buffer);
        let owner = self.process_owner(handle.0);
        let times = process_time_values(handle.0);
        let memory = detailed_process_memory(handle.0).unwrap_or_default();
        let priority_class = {
            let value = unsafe { GetPriorityClass(handle.0) };
            (value != 0).then_some(value)
        };
        let mut handle_count = 0;
        let handle_count = unsafe { GetProcessHandleCount(handle.0, &mut handle_count) != 0 }
            .then_some(handle_count);
        let mut session_id = 0;
        let session_id =
            unsafe { ProcessIdToSessionId(pid, &mut session_id) != 0 }.then_some(session_id);
        let rss = memory.rss_bytes.unwrap_or(0);
        Ok(ProcessDetails {
            process: ProcessInfo {
                pid,
                ppid: Some(entry.th32ParentProcessID),
                name: wide_array_to_string(&entry.szExeFile),
                exe_path: exe_path.clone(),
                cmdline: exe_path
                    .as_ref()
                    .map(|path| vec![path.to_string_lossy().into_owned()])
                    .unwrap_or_default(),
                owner,
                stats: Some(ProcessStats {
                    cpu_usage_percent: 0.0,
                    memory_rss_bytes: rss,
                }),
            },
            started_at_ms: times.and_then(|(creation, _, _)| filetime_unix_ms(creation)),
            state: ProcessState::Running,
            cpu_user_ms: times.map(|(_, _, user)| user / 10_000),
            cpu_kernel_ms: times.map(|(_, kernel, _)| kernel / 10_000),
            memory,
            io: process_io(handle.0).unwrap_or_default(),
            thread_count: Some(entry.cntThreads),
            handle_count,
            priority: priority_class.map(|priority| priority as i32),
            children,
            platform: ProcessPlatformMeta::Windows(WindowsProcessDetails {
                session_id,
                priority_class,
            }),
        })
    }

    fn apply_cpu_deltas(&self, raw: &mut RawSnapshot, samples: &HashMap<u32, CpuSample>) {
        let cpus = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1) as f32;
        for entry in &mut raw.processes {
            let usage = samples
                .get(&entry.process.pid)
                .and_then(|sample| {
                    self.previous
                        .get(&entry.process.pid)
                        .filter(|previous| previous.creation == sample.creation)
                        .map(|previous| (sample, previous))
                })
                .map(|(sample, previous)| {
                    let elapsed = sample
                        .instant
                        .duration_since(previous.instant)
                        .as_secs_f32();
                    if elapsed <= f32::EPSILON {
                        0.0
                    } else {
                        (sample.ticks.saturating_sub(previous.ticks) as f32
                            / 10_000_000.0
                            / elapsed
                            / cpus
                            * 100.0)
                            .clamp(0.0, 100.0)
                    }
                })
                .unwrap_or(0.0);
            if let Some(stats) = &mut entry.process.stats {
                stats.cpu_usage_percent = usage;
            }
        }
    }
}

impl Provider for WindowsProvider {
    fn collect(&mut self, include_stats: bool) -> Result<RawSnapshot> {
        let (mut raw, mut samples) = self.scan(include_stats)?;
        if include_stats && self.previous.is_empty() {
            self.previous = samples;
            std::thread::sleep(Duration::from_millis(100));
            (raw, samples) = self.scan(true)?;
        }
        if include_stats {
            self.apply_cpu_deltas(&mut raw, &samples);
            self.previous = samples;
        }
        Ok(raw)
    }

    fn process_details(&mut self, pid: u32) -> Result<ProcessDetails> {
        self.details(pid)
    }

    #[cfg(feature = "control")]
    fn terminate_process(&mut self, pid: u32) -> Result<()> {
        if pid <= 4 {
            return Err(ProcsError::Platform(
                "refusing to terminate protected system PID".to_owned(),
            ));
        }
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        let handle = OwnedHandle(handle);
        if unsafe { TerminateProcess(handle.0, 1) } != 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error().into())
        }
    }
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

struct WindowsIdentity {
    current_user_sid: Option<AlignedSid>,
    system_sids: Vec<AlignedSid>,
}

impl WindowsIdentity {
    fn new() -> Self {
        Self {
            current_user_sid: process_token_sid(unsafe { GetCurrentProcess() }),
            system_sids: [WinLocalSystemSid, WinLocalServiceSid, WinNetworkServiceSid]
                .into_iter()
                .filter_map(well_known_sid)
                .collect(),
        }
    }
}

fn open_process(pid: u32) -> Option<OwnedHandle> {
    let mut handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    };
    if handle.is_null() {
        handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    }
    (!handle.is_null()).then(|| OwnedHandle(handle))
}

fn process_token_sid(process: HANDLE) -> Option<AlignedSid> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let token = OwnedHandle(token);
    let mut length = 0;
    unsafe {
        GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut length);
    }
    if (length as usize) < size_of::<TOKEN_USER>() {
        return None;
    }
    let word_count = (length as usize).div_ceil(size_of::<u64>());
    let mut buffer = vec![0_u64; word_count];
    let buffer_byte_len = buffer.len() * size_of::<u64>();
    let mut returned = 0;
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast::<c_void>(),
            length,
            &mut returned,
        )
    } == 0
    {
        return None;
    }
    if (returned as usize) < size_of::<TOKEN_USER>() {
        return None;
    }
    let token_user = unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast::<TOKEN_USER>()) };
    let sid = token_user.User.Sid;
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return None;
    }
    let sid_length = unsafe { GetLengthSid(sid) } as usize;
    if sid_length == 0 {
        return None;
    }
    let base_addr = buffer.as_ptr() as usize;
    let sid_addr = sid as usize;
    let end_addr = sid_addr.checked_add(sid_length)?;
    if sid_addr < base_addr || end_addr > base_addr + buffer_byte_len {
        return None;
    }
    AlignedSid::from_ptr(sid, sid_length)
}

fn well_known_sid(kind: i32) -> Option<AlignedSid> {
    let mut length = 0;
    unsafe { CreateWellKnownSid(kind, null_mut(), null_mut(), &mut length) };
    if length == 0 {
        return None;
    }
    let mut sid = vec![0_u32; (length as usize).div_ceil(size_of::<u32>())];
    (unsafe {
        CreateWellKnownSid(
            kind,
            null_mut(),
            sid.as_mut_ptr().cast::<c_void>(),
            &mut length,
        )
    } != 0)
        .then_some(AlignedSid(sid))
}

fn sid_equal(left: &AlignedSid, right: &AlignedSid) -> bool {
    unsafe { EqualSid(left.as_mut_ptr(), right.as_mut_ptr()) != 0 }
}

fn sid_string(sid: &AlignedSid) -> Option<String> {
    let mut string = null_mut();
    if unsafe { ConvertSidToStringSidW(sid.as_mut_ptr(), &mut string) } == 0 || string.is_null() {
        return None;
    }
    let length = unsafe {
        (0..256)
            .take_while(|index| *string.add(*index) != 0)
            .count()
    };
    let value = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(string, length)) };
    unsafe { LocalFree(string.cast::<c_void>()) };
    Some(value)
}

fn account_name(sid: &AlignedSid) -> Option<String> {
    let sid_ptr = sid.as_mut_ptr();
    let mut name_length = 0;
    let mut domain_length = 0;
    let mut kind = 0;
    unsafe {
        LookupAccountSidW(
            null_mut(),
            sid_ptr,
            null_mut(),
            &mut name_length,
            null_mut(),
            &mut domain_length,
            &mut kind,
        );
    }
    if name_length == 0 {
        return None;
    }
    let mut name = vec![0_u16; name_length as usize];
    let mut domain = vec![0_u16; domain_length.max(1) as usize];
    let domain_ptr = if domain_length == 0 {
        null_mut()
    } else {
        domain.as_mut_ptr()
    };
    if unsafe {
        LookupAccountSidW(
            null_mut(),
            sid_ptr,
            name.as_mut_ptr(),
            &mut name_length,
            domain_ptr,
            &mut domain_length,
            &mut kind,
        )
    } == 0
    {
        return None;
    }
    let name = wide_array_to_string(&name);
    let domain = if domain_length == 0 {
        String::new()
    } else {
        wide_array_to_string(&domain)
    };
    Some(if domain.is_empty() {
        name
    } else {
        format!("{domain}\\{name}")
    })
}

fn process_not_found() -> ProcsError {
    ProcsError::Io("process does not exist or is not accessible".to_owned())
}

fn process_exe(handle: HANDLE, buffer: &mut Vec<u16>) -> Option<PathBuf> {
    loop {
        let mut length = buffer.len() as u32;
        if unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut length) != 0 } {
            return Some(PathBuf::from(String::from_utf16_lossy(
                &buffer[..length as usize],
            )));
        }
        // ERROR_INSUFFICIENT_BUFFER (122)
        if std::io::Error::last_os_error().raw_os_error() == Some(122) && buffer.len() < 32_768 {
            buffer.resize(32_768, 0);
            continue;
        }
        return None;
    }
}

fn process_memory(handle: HANDLE) -> Option<u64> {
    let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { zeroed() };
    counters.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    (unsafe { K32GetProcessMemoryInfo(handle, &mut counters, counters.cb) } != 0)
        .then_some(counters.WorkingSetSize as u64)
}

fn detailed_process_memory(handle: HANDLE) -> Option<DetailedMemory> {
    let mut counters: PROCESS_MEMORY_COUNTERS_EX = unsafe { zeroed() };
    counters.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    let counters_ptr =
        (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>();
    (unsafe { K32GetProcessMemoryInfo(handle, counters_ptr, counters.cb) } != 0).then(|| {
        DetailedMemory {
            rss_bytes: Some(counters.WorkingSetSize as u64),
            virtual_bytes: None,
            private_bytes: Some(counters.PrivateUsage as u64),
            peak_rss_bytes: Some(counters.PeakWorkingSetSize as u64),
        }
    })
}

fn process_io(handle: HANDLE) -> Option<IoStats> {
    let mut counters: IO_COUNTERS = unsafe { zeroed() };
    (unsafe { GetProcessIoCounters(handle, &mut counters) } != 0).then(|| IoStats {
        read_bytes: Some(counters.ReadTransferCount),
        write_bytes: Some(counters.WriteTransferCount),
        read_operations: Some(counters.ReadOperationCount),
        write_operations: Some(counters.WriteOperationCount),
    })
}

fn process_times(handle: HANDLE) -> Option<(u64, u64)> {
    process_time_values(handle)
        .map(|(creation, kernel, user)| (creation, kernel.saturating_add(user)))
}

fn process_time_values(handle: HANDLE) -> Option<(u64, u64, u64)> {
    let mut creation: FILETIME = unsafe { zeroed() };
    let mut exit: FILETIME = unsafe { zeroed() };
    let mut kernel: FILETIME = unsafe { zeroed() };
    let mut user: FILETIME = unsafe { zeroed() };
    let success =
        unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) != 0 };
    success.then(|| {
        (
            filetime_value(creation),
            filetime_value(kernel),
            filetime_value(user),
        )
    })
}

fn filetime_value(value: FILETIME) -> u64 {
    (u64::from(value.dwHighDateTime) << 32) | u64::from(value.dwLowDateTime)
}

fn filetime_unix_ms(value: u64) -> Option<u64> {
    value
        .checked_sub(116_444_736_000_000_000)
        .map(|value| value / 10_000)
}

fn find_process_and_children(pid: u32) -> Result<(PROCESSENTRY32W, Vec<u32>)> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error().into());
    }
    let snapshot = OwnedHandle(snapshot);
    let mut found = None;
    let mut children = Vec::new();
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let mut available = unsafe { Process32FirstW(snapshot.0, &mut entry) } != 0;
    while available {
        if entry.th32ProcessID == pid {
            found = Some(entry);
        }
        if entry.th32ParentProcessID == pid {
            children.push(entry.th32ProcessID);
        }
        available = unsafe { Process32NextW(snapshot.0, &mut entry) } != 0;
    }
    found
        .map(|target| (target, children))
        .ok_or_else(process_not_found)
}

fn application_user_model_id(handle: HANDLE) -> Option<String> {
    let mut length = 0;
    let result = unsafe { GetApplicationUserModelId(handle, &mut length, null_mut()) };
    if length == 0 || result == 0 {
        return None;
    }
    let mut value = vec![0_u16; length as usize];
    (unsafe { GetApplicationUserModelId(handle, &mut length, value.as_mut_ptr()) } == 0)
        .then(|| {
            let used = value
                .iter()
                .position(|character| *character == 0)
                .unwrap_or(value.len());
            String::from_utf16_lossy(&value[..used])
        })
        .filter(|id| !id.is_empty())
}

fn is_window_cloaked(window: *mut c_void) -> bool {
    let mut cloaked: u32 = 0;
    let hr = unsafe {
        DwmGetWindowAttribute(
            window,
            DWMWA_CLOAKED as u32,
            (&mut cloaked as *mut u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        )
    };
    hr == 0 && cloaked != 0
}

fn visible_window_pids() -> HashSet<u32> {
    struct EnumState {
        pids: HashSet<u32>,
    }

    unsafe extern "system" fn child_callback(window: *mut c_void, data: isize) -> i32 {
        let state = &mut *(data as *mut EnumState);
        let mut pid = 0;
        if GetWindowThreadProcessId(window, &mut pid) != 0 && pid != 0 {
            state.pids.insert(pid);
        }
        1
    }

    unsafe extern "system" fn callback(window: *mut c_void, data: isize) -> i32 {
        if IsWindowVisible(window) == 0 {
            return 1;
        }
        if !GetWindow(window, GW_OWNER).is_null() {
            return 1;
        }
        let ex_style = GetWindowLongW(window, GWL_EXSTYLE) as u32;
        if (ex_style & WS_EX_TOOLWINDOW) != 0 || is_window_cloaked(window) {
            return 1;
        }
        let state = &mut *(data as *mut EnumState);
        let mut pid = 0;
        if GetWindowThreadProcessId(window, &mut pid) != 0 && pid != 0 {
            state.pids.insert(pid);
            // UWP apps host CoreWindow child windows under ApplicationFrameHost.exe.
            EnumChildWindows(window, Some(child_callback), data);
        }
        1
    }
    let mut state = EnumState {
        pids: HashSet::new(),
    };
    unsafe {
        EnumWindows(
            Some(callback),
            (&mut state as *mut EnumState).cast::<c_void>() as isize,
        );
    }
    state.pids
}

fn slice_inside_data<'a>(data: &'a [u8], ptr: *const c_void, byte_len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    let base = data.as_ptr() as usize;
    let start = ptr as usize;
    let end = start.checked_add(byte_len)?;
    let data_end = base.checked_add(data.len())?;
    if start < base || end > data_end {
        return None;
    }
    let offset = start - base;
    data.get(offset..offset + byte_len)
}

fn read_version_info(path: &Path) -> VersionInfo {
    let path_wide = wide(path.to_string_lossy().as_ref());
    let mut ignored = 0;
    let size = unsafe { GetFileVersionInfoSizeW(path_wide.as_ptr(), &mut ignored) };
    if size == 0 {
        return VersionInfo::default();
    }
    let mut data = vec![0_u8; size as usize];
    if unsafe {
        GetFileVersionInfoW(
            path_wide.as_ptr(),
            0,
            size,
            data.as_mut_ptr().cast::<c_void>(),
        )
    } == 0
    {
        return VersionInfo::default();
    }

    let mut codepages: Vec<(u16, u16)> = Vec::new();
    if let Some((ptr, len)) = query_value(&data, r"\VarFileInfo\Translation") {
        if let Some(bytes) = slice_inside_data(&data, ptr, len as usize) {
            for chunk in bytes.chunks_exact(4) {
                let raw = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let language = (raw & 0xffff) as u16;
                let codepage = (raw >> 16) as u16;
                codepages.push((language, codepage));
            }
        }
    }
    for fallback in [(0x0409, 0x04b0), (0x0409, 0x04e4), (0x0000, 0x04b0)] {
        if !codepages.contains(&fallback) {
            codepages.push(fallback);
        }
    }

    let query_property = |property: &str| {
        codepages.iter().find_map(|&(language, codepage)| {
            let subblock = wide(&format!(
                r"\StringFileInfo\{language:04x}{codepage:04x}\{property}"
            ));
            let (ptr, len) = query_value_wide(&data, &subblock)?;
            let byte_len = (len as usize).checked_mul(2)?;
            let bytes = slice_inside_data(&data, ptr, byte_len)?;
            let utf16: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|pair| u16::from_ne_bytes([pair[0], pair[1]]))
                .collect();
            let end = utf16
                .iter()
                .position(|character| *character == 0)
                .unwrap_or(utf16.len());
            let value = String::from_utf16_lossy(&utf16[..end]).trim().to_owned();
            (!value.is_empty()).then_some(value)
        })
    };

    VersionInfo {
        description: query_property("FileDescription"),
        company: query_property("CompanyName"),
    }
}

fn query_value(data: &[u8], subblock: &str) -> Option<(*mut c_void, u32)> {
    query_value_wide(data, &wide(subblock))
}

fn query_value_wide(data: &[u8], subblock: &[u16]) -> Option<(*mut c_void, u32)> {
    let mut value = null_mut();
    let mut length = 0;
    (unsafe {
        VerQueryValueW(
            data.as_ptr().cast::<c_void>(),
            subblock.as_ptr(),
            &mut value,
            &mut length,
        )
    } != 0
        && !value.is_null())
    .then_some((value, length))
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn wide_array_to_string(value: &[u16]) -> String {
    let length = value
        .iter()
        .position(|character| *character == 0)
        .unwrap_or(value.len());
    String::from_utf16_lossy(&value[..length])
}

pub(crate) fn load_icon(key: &str) -> Result<Option<IconData>> {
    let Some(raw_path) = key.strip_prefix("windows:exe:") else {
        return Err(ProcsError::InvalidIconKey(key.to_owned()));
    };
    let _ = validate_safe_path(raw_path)?;
    let path = wide(raw_path);
    let mut icon: HICON = null_mut();
    let count = unsafe { ExtractIconExW(path.as_ptr(), 0, &mut icon, null_mut(), 1) };
    if count == 0 || icon.is_null() {
        return Ok(None);
    }
    let result = icon_rgba(icon);
    unsafe { DestroyIcon(icon) };
    Ok(result)
}

fn icon_rgba(icon: HICON) -> Option<IconData> {
    let mut info: ICONINFO = unsafe { zeroed() };
    if unsafe { GetIconInfo(icon, &mut info) } == 0 || info.hbmColor.is_null() {
        unsafe {
            if !info.hbmColor.is_null() {
                DeleteObject(info.hbmColor);
            }
            if !info.hbmMask.is_null() {
                DeleteObject(info.hbmMask);
            }
        }
        return None;
    }
    let result = bitmap_rgba(info.hbmColor, info.hbmMask);
    unsafe {
        DeleteObject(info.hbmColor);
        if !info.hbmMask.is_null() {
            DeleteObject(info.hbmMask);
        }
    }
    result
}

fn read_dib_bgra(
    dc: *mut c_void,
    bitmap_handle: *mut c_void,
    width: u32,
    height: u32,
) -> Option<Vec<u8>> {
    let length = usize::try_from(width.checked_mul(height)?.checked_mul(4)?).ok()?;
    let mut bytes = vec![0_u8; length];
    let mut info: BITMAPINFO = unsafe { zeroed() };
    info.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
    info.bmiHeader.biWidth = width as i32;
    info.bmiHeader.biHeight = -(height as i32);
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    let lines = unsafe {
        GetDIBits(
            dc,
            bitmap_handle,
            0,
            height,
            bytes.as_mut_ptr().cast::<c_void>(),
            &mut info,
            DIB_RGB_COLORS,
        )
    };
    (lines != 0).then_some(bytes)
}

fn bitmap_rgba(color_handle: *mut c_void, mask_handle: *mut c_void) -> Option<IconData> {
    let mut bitmap: BITMAP = unsafe { zeroed() };
    if unsafe {
        GetObjectW(
            color_handle,
            size_of::<BITMAP>() as i32,
            (&mut bitmap as *mut BITMAP).cast::<c_void>(),
        )
    } == 0
        || bitmap.bmWidth <= 0
        || bitmap.bmHeight == 0
    {
        return None;
    }
    let width = bitmap.bmWidth as u32;
    let height = bitmap.bmHeight.unsigned_abs();
    let dc = unsafe { GetDC(null_mut()) };
    if dc.is_null() {
        return None;
    }
    let color = read_dib_bgra(dc, color_handle, width, height);
    let mask = if !mask_handle.is_null() {
        read_dib_bgra(dc, mask_handle, width, height)
    } else {
        None
    };
    unsafe { ReleaseDC(null_mut(), dc) };

    let mut bytes = color?;
    for pixel in bytes.chunks_exact_mut(4) {
        pixel.swap(0, 2);
    }
    if bytes.chunks_exact(4).all(|pixel| pixel[3] == 0) {
        if let Some(mask_bytes) = mask {
            for (pixel, mask_px) in bytes.chunks_exact_mut(4).zip(mask_bytes.chunks_exact(4)) {
                // In Win32 ICONINFO mask, white (non-zero) bits are transparent, black (0) are opaque.
                pixel[3] = if mask_px[0] == 0 { 255 } else { 0 };
            }
        } else {
            for pixel in bytes.chunks_exact_mut(4) {
                pixel[3] = 255;
            }
        }
    }
    Some(IconData::Rgba {
        width,
        height,
        bytes,
    })
}
