//! Hand-written Win32 FFI for NOIRE (no `windows-sys`, no `winapi`).
//!
//! Design rules
//! 1. Every raw import is declared exactly once in the `win_api!` table below.
//!    On Windows it expands to `extern "system"` blocks; elsewhere it expands to
//!    inert stubs with the same signature, so the whole crate type-checks and the
//!    pure logic unit-tests on any CI host.
//! 2. Raw calls never escape this module except through the safe wrappers, which
//!    own every kernel resource through RAII (`OwnedHandle`, `RegKey`,
//!    `PdhQuery`, `EtwSession`, `EtwConsumer`).
//! 3. Every parser of OS-produced bytes (`parse_*`) is a pure function over
//!    `&[u8]` with explicit bounds checks, so malformed payloads cannot panic or
//!    read out of range, and they are unit-tested with synthetic buffers.
//! 4. All `#[repr(C)]` structs carry compile-time size assertions for x86_64.

#![allow(non_snake_case, non_camel_case_types, dead_code, clippy::upper_case_acronyms, clippy::chunks_exact_to_as_chunks)]

use std::ffi::c_void;
use std::ptr::{null, null_mut};

// ------------------------------------------------------------------ basic types

pub type HANDLE = *mut c_void;
pub type HKEY = *mut c_void;
pub type BOOL = i32;
pub type DWORD = u32;
pub type ULONG = u32;
pub type LONG = i32;
pub type TRACEHANDLE = u64;

pub const INVALID_HANDLE_VALUE: HANDLE = usize::MAX as HANDLE;
pub const INVALID_PROCESSTRACE_HANDLE: TRACEHANDLE = u64::MAX;

pub const ERROR_SUCCESS: u32 = 0;
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
pub const ERROR_ALREADY_EXISTS: u32 = 183;
pub const ERROR_MORE_DATA: u32 = 234;
pub const ERROR_NOT_FOUND: u32 = 1168;

// Process access rights. NOIRE never requests VM_*, CREATE_THREAD,
// SUSPEND_RESUME or DUP_HANDLE (anti-cheat compliance invariant).
pub const PROCESS_SET_QUOTA: u32 = 0x0100;
pub const PROCESS_SET_INFORMATION: u32 = 0x0200;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub const PROCESS_SET_LIMITED_INFORMATION: u32 = 0x2000;
/// The single access mask used for the one-and-only game `OpenProcess`.
pub const GAME_ACCESS_MASK: u32 =
    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION | PROCESS_SET_LIMITED_INFORMATION;
/// Access mask for background candidates (QoS, memory priority, CPU sets).
pub const BACKGROUND_ACCESS_MASK: u32 = GAME_ACCESS_MASK;
/// Access mask for the one-shot working-set trim of a foreign process.
pub const TRIM_ACCESS_MASK: u32 = PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION;

pub const PROCESS_MEMORY_PRIORITY_CLASS: i32 = 0; // PROCESS_INFORMATION_CLASS::ProcessMemoryPriority
pub const PROCESS_POWER_THROTTLING_CLASS: i32 = 4; // ::ProcessPowerThrottling
pub const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
pub const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;
pub const PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION: u32 = 0x4;

pub const MEMORY_PRIORITY_LOW: u32 = 2;
pub const MEMORY_PRIORITY_NORMAL: u32 = 5;

// ---- ETW constants
pub const EVENT_TRACE_CONTROL_QUERY: u32 = 0;
pub const EVENT_TRACE_CONTROL_STOP: u32 = 1;
pub const EVENT_TRACE_REAL_TIME_MODE: u32 = 0x0000_0100;
pub const EVENT_TRACE_SYSTEM_LOGGER_MODE: u32 = 0x0200_0000;
pub const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;
pub const PROCESS_TRACE_MODE_REAL_TIME: u32 = 0x0000_0100;
pub const PROCESS_TRACE_MODE_RAW_TIMESTAMP: u32 = 0x0000_1000;
pub const PROCESS_TRACE_MODE_EVENT_RECORD: u32 = 0x1000_0000;
pub const EVENT_CONTROL_CODE_DISABLE_PROVIDER: u32 = 0;
pub const EVENT_CONTROL_CODE_ENABLE_PROVIDER: u32 = 1;
pub const TRACE_LEVEL_INFORMATION: u8 = 4;

pub const EVENT_TRACE_FLAG_CSWITCH: u32 = 0x0000_0010;
pub const EVENT_TRACE_FLAG_DPC: u32 = 0x0000_0020;
pub const EVENT_TRACE_FLAG_INTERRUPT: u32 = 0x0000_0040;
pub const EVENT_TRACE_FLAG_MEMORY_HARD_FAULTS: u32 = 0x0000_2000;

/// DxgKrnl keywords we enable. `Performance` (0x4000_0000_0000_0000) and
/// `Diagnostic` (0x8000_0000_0000_0000) are deliberately NEVER enabled:
/// PresentMon documents that Performance alters runtime behavior and
/// corrupts the trace.
pub const DXGKRNL_KW_BASE: u64 = 0x1;
pub const DXGKRNL_KW_DXGKRNL: u64 = 0x1_0000;
pub const DXGKRNL_KW_PRESENT: u64 = 0x800_0000;
pub const DXGKRNL_KW_PERFORMANCE: u64 = 0x4000_0000_0000_0000;
pub const DXGKRNL_KW_DIAGNOSTIC: u64 = 0x8000_0000_0000_0000;
pub const DXGKRNL_KEYWORDS: u64 = DXGKRNL_KW_BASE | DXGKRNL_KW_DXGKRNL | DXGKRNL_KW_PRESENT;
const _: () = assert!(DXGKRNL_KEYWORDS & (DXGKRNL_KW_PERFORMANCE | DXGKRNL_KW_DIAGNOSTIC) == 0);

// ---- registry
/// Registry roots NOIRE uses. A closed enum (instead of a raw `HKEY`) keeps the
/// public registry API free of raw-pointer parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegRoot {
    LocalMachine,
}
pub const HKEY_LOCAL_MACHINE: RegRoot = RegRoot::LocalMachine;

impl RegRoot {
    fn raw(self) -> HKEY {
        match self {
            RegRoot::LocalMachine => 0x8000_0002usize as HKEY,
        }
    }
}
pub const KEY_QUERY_VALUE: u32 = 0x0001;
pub const KEY_SET_VALUE: u32 = 0x0002;
pub const KEY_ENUMERATE_SUB_KEYS: u32 = 0x0008;
pub const KEY_READ: u32 = 0x0002_0019;
pub const KEY_WOW64_64KEY: u32 = 0x0100;
pub const REG_SZ: u32 = 1;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;
pub const REG_OPTION_NON_VOLATILE: u32 = 0;
pub const SC_MANAGER_CONNECT: u32 = 0x0001;
pub const SERVICE_QUERY_STATUS: u32 = 0x0004;
pub const SERVICE_RUNNING: u32 = 4;

// ---- PDH
pub const PDH_FMT_DOUBLE: u32 = 0x0000_0200;
pub const PDH_FMT_NOCAP100: u32 = 0x0000_8000;
pub const PDH_MORE_DATA: u32 = 0x8000_07D2;
pub const PDH_CSTATUS_VALID_DATA: u32 = 0;
pub const PDH_CSTATUS_NEW_DATA: u32 = 1;

// ---- NT
pub const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;

// ------------------------------------------------------------------- structures

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Guid {
        Guid { data1, data2, data3, data4 }
    }

    /// `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` (lowercase), as used in .reg files.
    pub fn to_braced(&self) -> String {
        format!(
            "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7]
        )
    }

    pub fn parse(s: &str) -> Option<Guid> {
        let t = s.trim().trim_start_matches('{').trim_end_matches('}');
        let hex: String = t.chars().filter(|c| *c != '-').collect();
        if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) || t.len() != 36 {
            return None;
        }
        let d1 = u32::from_str_radix(&hex[0..8], 16).ok()?;
        let d2 = u16::from_str_radix(&hex[8..12], 16).ok()?;
        let d3 = u16::from_str_radix(&hex[12..16], 16).ok()?;
        let mut d4 = [0u8; 8];
        for (i, b) in d4.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[16 + i * 2..18 + i * 2], 16).ok()?;
        }
        Some(Guid::new(d1, d2, d3, d4))
    }
}

pub const GUID_DXGKRNL: Guid =
    Guid::new(0x802E_C45A, 0x1E99, 0x4B83, [0x99, 0x20, 0x87, 0xC9, 0x82, 0x77, 0xBA, 0x9D]);
pub const GUID_DXGI: Guid =
    Guid::new(0xCA11_C036, 0x0102, 0x4A2D, [0xA6, 0xAD, 0xF0, 0x3C, 0xFE, 0xD5, 0xD3, 0xC9]);
/// Classic MOF class GUID of PerfInfo (DPC / ISR / TimerDPC events).
pub const GUID_PERFINFO: Guid =
    Guid::new(0xCE1D_BFB4, 0x137E, 0x4DA6, [0x87, 0xB0, 0x3F, 0x59, 0xAA, 0x10, 0x2C, 0xBC]);
/// Classic MOF class GUID of Thread (CSwitch).
pub const GUID_THREAD: Guid =
    Guid::new(0x3D6F_A8D1, 0xFE05, 0x11D0, [0x9D, 0xDA, 0x00, 0xC0, 0x4F, 0xD7, 0xBA, 0x7C]);
pub const GUID_SUB_PROCESSOR: Guid =
    Guid::new(0x5453_3251, 0x82BE, 0x4824, [0x96, 0xC1, 0x47, 0xB6, 0x0B, 0x74, 0x0D, 0x00]);
pub const GUID_PERFEPP: Guid =
    Guid::new(0x3668_7F9E, 0xE3A5, 0x4DBF, [0xB1, 0xDC, 0x15, 0xEB, 0x38, 0x1C, 0x68, 0x63]);
/// Control GUIDs for NOIRE's own ETW sessions (must not be SystemTraceControlGuid).
pub const GUID_NOIRE_PRESENT_SESSION: Guid =
    Guid::new(0x4E4F_4952, 0x0501, 0x4001, [0x8A, 0x01, 0, 0, 0, 0, 0, 0x01]);
pub const GUID_NOIRE_BURST_SESSION: Guid =
    Guid::new(0x4E4F_4952, 0x0501, 0x4001, [0x8A, 0x01, 0, 0, 0, 0, 0, 0x02]);

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct SystemPowerStatus {
    pub ac_line_status: u8,
    pub battery_flag: u8,
    pub battery_life_percent: u8,
    pub system_status_flag: u8,
    pub battery_life_time: u32,
    pub battery_full_life_time: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct ProcessPowerThrottlingState {
    pub version: u32,
    pub control_mask: u32,
    pub state_mask: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct MemoryPriorityInformation {
    pub memory_priority: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct ServiceStatus {
    pub service_type: u32,
    pub current_state: u32,
    pub controls_accepted: u32,
    pub win32_exit_code: u32,
    pub service_specific_exit_code: u32,
    pub check_point: u32,
    pub wait_hint: u32,
}

#[repr(C)]
pub struct RtlOsVersionInfoW {
    pub size: u32,
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub platform: u32,
    pub csd: [u16; 128],
}

/// WNODE_HEADER (48 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WnodeHeader {
    pub buffer_size: u32,
    pub provider_id: u32,
    pub historical_context: u64,
    pub timestamp: i64,
    pub guid: Guid,
    pub client_context: u32,
    pub flags: u32,
}

/// EVENT_TRACE_PROPERTIES (120 bytes on x64).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EventTraceProperties {
    pub wnode: WnodeHeader,
    pub buffer_size: u32,
    pub minimum_buffers: u32,
    pub maximum_buffers: u32,
    pub maximum_file_size: u32,
    pub log_file_mode: u32,
    pub flush_timer: u32,
    pub enable_flags: u32,
    pub age_limit: i32,
    pub number_of_buffers: u32,
    pub free_buffers: u32,
    pub events_lost: u32,
    pub buffers_written: u32,
    pub log_buffers_lost: u32,
    pub real_time_buffers_lost: u32,
    pub logger_thread_id: HANDLE,
    pub log_file_name_offset: u32,
    pub logger_name_offset: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct EventDescriptor {
    pub id: u16,
    pub version: u8,
    pub channel: u8,
    pub level: u8,
    pub opcode: u8,
    pub task: u16,
    pub keyword: u64,
}

/// EVENT_HEADER (80 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EventHeader {
    pub size: u16,
    pub header_type: u16,
    pub flags: u16,
    pub event_property: u16,
    pub thread_id: u32,
    pub process_id: u32,
    pub timestamp: i64,
    pub provider_id: Guid,
    pub event_descriptor: EventDescriptor,
    pub processor_time: u64,
    pub activity_id: Guid,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EtwBufferContext {
    pub processor_index: u16,
    pub logger_id: u16,
}

/// EVENT_RECORD (112 bytes on x64).
#[repr(C)]
pub struct EventRecord {
    pub header: EventHeader,
    pub buffer_context: EtwBufferContext,
    pub extended_data_count: u16,
    pub user_data_length: u16,
    pub extended_data: *mut c_void,
    pub user_data: *mut c_void,
    pub user_context: *mut c_void,
}

impl EventRecord {
    /// # Safety
    /// `self` must be a record delivered by ETW (valid `user_data`/length pair).
    pub unsafe fn payload(&self) -> &[u8] {
        if self.user_data.is_null() || self.user_data_length == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(self.user_data as *const u8, self.user_data_length as usize)
        }
    }
}

pub type EventRecordCallback = unsafe extern "system" fn(*mut EventRecord);

/// EVENT_TRACE_LOGFILEW (448 bytes on x64). The embedded EVENT_TRACE (88 B) and
/// TRACE_LOGFILE_HEADER (280 B) are opaque, correctly sized padding.
#[repr(C)]
pub struct EventTraceLogfileW {
    pub log_file_name: *mut u16,
    pub logger_name: *mut u16,
    pub current_time: i64,
    pub buffers_read: u32,
    pub process_trace_mode: u32,
    pub current_event: [u8; 88],
    pub logfile_header: [u8; 280],
    pub buffer_callback: *mut c_void,
    pub buffer_size: u32,
    pub filled: u32,
    pub events_lost: u32,
    pub event_record_callback: Option<EventRecordCallback>,
    pub is_kernel_trace: u32,
    pub context: *mut c_void,
}

/// PDH_FMT_COUNTERVALUE (16 bytes): status + 8-byte-aligned union (we use double).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PdhFmtCounterValue {
    pub c_status: u32,
    pub _pad: u32,
    pub double_value: f64,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(std::mem::size_of::<Guid>() == 16);
    assert!(std::mem::size_of::<WnodeHeader>() == 48);
    assert!(std::mem::size_of::<EventTraceProperties>() == 120);
    assert!(std::mem::size_of::<EventDescriptor>() == 16);
    assert!(std::mem::size_of::<EventHeader>() == 80);
    assert!(std::mem::size_of::<EventRecord>() == 112);
    assert!(std::mem::size_of::<EventTraceLogfileW>() == 448);
    assert!(std::mem::size_of::<PdhFmtCounterValue>() == 16);
    assert!(std::mem::size_of::<ProcessPowerThrottlingState>() == 12);
    assert!(std::mem::size_of::<SystemPowerStatus>() == 12);
    assert!(std::mem::size_of::<ServiceStatus>() == 28);
    assert!(std::mem::size_of::<RtlOsVersionInfoW>() == 276);
};

// ------------------------------------------------------------- raw import table

macro_rules! win_api {
    ($( $lib:literal { $( fn $name:ident($($arg:ident : $ty:ty),*) -> $ret:ty = $fail:expr; )* } )*) => {
        #[cfg(windows)]
        mod sys {
            use super::*;
            $(
                #[link(name = $lib, kind = "dylib")]
                extern "system" {
                    $( pub fn $name($($arg: $ty),*) -> $ret; )*
                }
            )*
        }
        #[cfg(not(windows))]
        #[allow(unused_variables)]
        mod sys {
            use super::*;
            $( $( pub unsafe fn $name($($arg: $ty),*) -> $ret { $fail } )* )*
        }
    };
}

win_api! {
    "kernel32" {
        fn CloseHandle(h: HANDLE) -> BOOL = 0;
        fn OpenProcess(access: DWORD, inherit: BOOL, pid: DWORD) -> HANDLE = null_mut();
        fn GetLastError() -> DWORD = ERROR_CALL_NOT_IMPLEMENTED;
        fn GetSystemCpuSetInformation(info: *mut u8, len: ULONG, returned: *mut ULONG, process: HANDLE, flags: ULONG) -> BOOL = 0;
        fn SetProcessDefaultCpuSets(process: HANDLE, ids: *const ULONG, count: ULONG) -> BOOL = 0;
        fn GetSystemPowerStatus(s: *mut SystemPowerStatus) -> BOOL = 0;
        fn GetLogicalProcessorInformationEx(rel: DWORD, buf: *mut u8, len: *mut DWORD) -> BOOL = 0;
        fn ProcessIdToSessionId(pid: DWORD, session: *mut DWORD) -> BOOL = 0;
        fn WTSGetActiveConsoleSessionId() -> DWORD = 0xFFFF_FFFF;
        fn SetProcessInformation(process: HANDLE, class: i32, info: *mut c_void, size: DWORD) -> BOOL = 0;
        fn GetProcessInformation(process: HANDLE, class: i32, info: *mut c_void, size: DWORD) -> BOOL = 0;
        fn GetProcessAffinityMask(process: HANDLE, pmask: *mut usize, smask: *mut usize) -> BOOL = 0;
        fn SetProcessWorkingSetSizeEx(process: HANDLE, min: usize, max: usize, flags: DWORD) -> BOOL = 0;
        fn K32EnumDeviceDrivers(bases: *mut *mut c_void, cb: DWORD, needed: *mut DWORD) -> BOOL = 0;
        fn K32GetDeviceDriverBaseNameW(base: *mut c_void, name: *mut u16, size: DWORD) -> DWORD = 0;
        fn QueryPerformanceCounter(v: *mut i64) -> BOOL = 0;
        fn QueryPerformanceFrequency(v: *mut i64) -> BOOL = 0;
        fn LocalFree(h: *mut c_void) -> *mut c_void = null_mut();
        fn GetTickCount64() -> u64 = 0;
    }
    "user32" {
        fn GetForegroundWindow() -> HANDLE = null_mut();
        fn GetWindowThreadProcessId(hwnd: HANDLE, pid: *mut DWORD) -> DWORD = 0;
    }
    "advapi32" {
        fn StartTraceW(handle: *mut TRACEHANDLE, name: *const u16, props: *mut EventTraceProperties) -> ULONG = ERROR_CALL_NOT_IMPLEMENTED;
        fn ControlTraceW(handle: TRACEHANDLE, name: *const u16, props: *mut EventTraceProperties, code: ULONG) -> ULONG = ERROR_CALL_NOT_IMPLEMENTED;
        fn OpenTraceW(logfile: *mut EventTraceLogfileW) -> TRACEHANDLE = INVALID_PROCESSTRACE_HANDLE;
        fn ProcessTrace(handles: *mut TRACEHANDLE, count: ULONG, start: *mut i64, end: *mut i64) -> ULONG = ERROR_CALL_NOT_IMPLEMENTED;
        fn CloseTrace(handle: TRACEHANDLE) -> ULONG = ERROR_CALL_NOT_IMPLEMENTED;
        fn EnableTraceEx2(handle: TRACEHANDLE, provider: *const Guid, control: ULONG, level: u8, any: u64, all: u64, timeout: ULONG, params: *mut c_void) -> ULONG = ERROR_CALL_NOT_IMPLEMENTED;
        fn RegOpenKeyExW(key: HKEY, sub: *const u16, opts: DWORD, sam: DWORD, out: *mut HKEY) -> LONG = 2;
        fn RegCloseKey(key: HKEY) -> LONG = 0;
        fn RegQueryValueExW(key: HKEY, name: *const u16, reserved: *mut DWORD, typ: *mut DWORD, data: *mut u8, len: *mut DWORD) -> LONG = 2;
        fn RegEnumKeyExW(key: HKEY, index: DWORD, name: *mut u16, name_len: *mut DWORD, reserved: *mut DWORD, class: *mut u16, class_len: *mut DWORD, last_write: *mut i64) -> LONG = 259;
        fn RegCreateKeyExW(key: HKEY, sub: *const u16, reserved: DWORD, class: *mut u16, opts: DWORD, sam: DWORD, sa: *mut c_void, out: *mut HKEY, disp: *mut DWORD) -> LONG = 5;
        fn RegSetValueExW(key: HKEY, name: *const u16, reserved: DWORD, typ: DWORD, data: *const u8, len: DWORD) -> LONG = 5;
        fn RegDeleteValueW(key: HKEY, name: *const u16) -> LONG = 5;
        fn OpenSCManagerW(machine: *const u16, db: *const u16, access: DWORD) -> HANDLE = null_mut();
        fn OpenServiceW(scm: HANDLE, name: *const u16, access: DWORD) -> HANDLE = null_mut();
        fn QueryServiceStatus(svc: HANDLE, status: *mut ServiceStatus) -> BOOL = 0;
        fn CloseServiceHandle(h: HANDLE) -> BOOL = 0;
    }
    "ntdll" {
        fn NtQuerySystemInformation(class: u32, buf: *mut c_void, len: ULONG, ret: *mut ULONG) -> i32 = 0xC000_0002u32 as i32;
        fn RtlGetVersion(info: *mut RtlOsVersionInfoW) -> i32 = 0xC000_0002u32 as i32;
    }
    "pdh" {
        fn PdhOpenQueryW(src: *const u16, user: usize, query: *mut HANDLE) -> u32 = 0xC000_0BBDu32;
        fn PdhAddEnglishCounterW(query: HANDLE, path: *const u16, user: usize, counter: *mut HANDLE) -> u32 = 0xC000_0BBDu32;
        fn PdhCollectQueryData(query: HANDLE) -> u32 = 0xC000_0BBDu32;
        fn PdhGetFormattedCounterValue(counter: HANDLE, format: DWORD, typ: *mut DWORD, value: *mut PdhFmtCounterValue) -> u32 = 0xC000_0BBDu32;
        fn PdhGetFormattedCounterArrayW(counter: HANDLE, format: DWORD, size: *mut DWORD, count: *mut DWORD, buf: *mut u8) -> u32 = 0xC000_0BBDu32;
        fn PdhCloseQuery(query: HANDLE) -> u32 = 0;
    }
    "tdh" {
        fn TdhGetEventInformation(event: *const EventRecord, ctx_count: ULONG, ctx: *const c_void, buf: *mut u8, size: *mut ULONG) -> ULONG = ERROR_CALL_NOT_IMPLEMENTED;
    }
    "powrprof" {
        fn PowerGetActiveScheme(root: HANDLE, scheme: *mut *mut Guid) -> DWORD = ERROR_CALL_NOT_IMPLEMENTED;
        fn PowerReadACValueIndex(root: HANDLE, scheme: *const Guid, sub: *const Guid, setting: *const Guid, out: *mut DWORD) -> DWORD = ERROR_CALL_NOT_IMPLEMENTED;
        fn PowerWriteACValueIndex(root: HANDLE, scheme: *const Guid, sub: *const Guid, setting: *const Guid, value: DWORD) -> DWORD = ERROR_CALL_NOT_IMPLEMENTED;
        fn PowerSetActiveScheme(root: HANDLE, scheme: *const Guid) -> DWORD = ERROR_CALL_NOT_IMPLEMENTED;
    }
}

// ------------------------------------------------------------------ utilities

/// UTF-8 → NUL-terminated UTF-16.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// UTF-16 (up to the first NUL) → String, lossy.
pub fn from_wide(w: &[u16]) -> String {
    let end = w.iter().position(|c| *c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..end])
}

pub fn last_error() -> u32 {
    // SAFETY: GetLastError takes no arguments and has no preconditions.
    unsafe { sys::GetLastError() }
}

#[cfg(windows)]
pub fn qpc() -> i64 {
    let mut v = 0i64;
    // SAFETY: valid out pointer.
    unsafe { sys::QueryPerformanceCounter(&mut v) };
    v
}

#[cfg(windows)]
pub fn qpc_freq() -> i64 {
    use std::sync::OnceLock;
    static F: OnceLock<i64> = OnceLock::new();
    *F.get_or_init(|| {
        let mut v = 0i64;
        // SAFETY: valid out pointer.
        unsafe { sys::QueryPerformanceFrequency(&mut v) };
        if v > 0 {
            v
        } else {
            10_000_000
        }
    })
}

#[cfg(not(windows))]
pub fn qpc() -> i64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static T0: OnceLock<Instant> = OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_nanos() as i64
}

#[cfg(not(windows))]
pub fn qpc_freq() -> i64 {
    1_000_000_000
}

/// Monotonic milliseconds from QPC.
pub fn now_ms() -> u64 {
    let f = qpc_freq().max(1) as i128;
    ((qpc() as i128 * 1000) / f) as u64
}

/// Milliseconds since boot (includes sleep/hibernate time, unlike QPC on some systems).
pub fn uptime_ms() -> u64 {
    // SAFETY: no arguments.
    unsafe { sys::GetTickCount64() }
}

/// Unix time at which the current boot started.
pub fn boot_unix() -> u64 {
    unix_secs().saturating_sub(uptime_ms() / 1000)
}

pub fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[inline]
pub fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off.checked_add(2)?)?.try_into().ok()?))
}
#[inline]
pub fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off.checked_add(4)?)?.try_into().ok()?))
}
#[inline]
pub fn rd_u64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off.checked_add(8)?)?.try_into().ok()?))
}
#[inline]
pub fn rd_u8(b: &[u8], off: usize) -> Option<u8> {
    b.get(off).copied()
}

/// NUL-terminated UTF-16 string at `off` inside `b`, bounds-checked.
pub fn rd_wstr(b: &[u8], off: usize) -> Option<String> {
    if off == 0 || off >= b.len() {
        return None;
    }
    let mut w = Vec::new();
    let mut i = off;
    while i + 2 <= b.len() && w.len() < 1024 {
        let c = u16::from_le_bytes([b[i], b[i + 1]]);
        if c == 0 {
            break;
        }
        w.push(c);
        i += 2;
    }
    Some(String::from_utf16_lossy(&w))
}

// ----------------------------------------------------------------- RAII handle

/// Owned kernel handle; closed exactly once on drop.
pub struct OwnedHandle(HANDLE);

// SAFETY: kernel object handles are process-wide values, usable from any thread.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    /// # Safety
    /// `h` must be a handle this process owns and nobody else will close.
    pub unsafe fn from_raw(h: HANDLE) -> Option<OwnedHandle> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(OwnedHandle(h))
        }
    }
    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: we own the handle; it is closed exactly once.
        unsafe { sys::CloseHandle(self.0) };
    }
}

/// One `OpenProcess`. Returns the Win32 error (typically 5 = access denied for
/// anti-cheat protected titles). Callers must NEVER retry with wider access.
pub fn open_process(pid: u32, access: u32) -> Result<OwnedHandle, u32> {
    // SAFETY: plain value arguments.
    let h = unsafe { sys::OpenProcess(access, 0, pid) };
    // SAFETY: OpenProcess returned a fresh handle we now own.
    match unsafe { OwnedHandle::from_raw(h) } {
        Some(o) => Ok(o),
        None => Err(last_error()),
    }
}

// ------------------------------------------------------------ CPU set / topology

fn two_call_buffer<F: FnMut(*mut u8, &mut u32) -> bool>(mut call: F) -> Result<Vec<u8>, u32> {
    let mut len: u32 = 0;
    if call(null_mut(), &mut len) {
        return Ok(Vec::new());
    }
    let e = last_error();
    if e != ERROR_INSUFFICIENT_BUFFER || len == 0 || len > 16 * 1024 * 1024 {
        return Err(e);
    }
    for _ in 0..3 {
        let mut buf = vec![0u8; len as usize];
        let mut l = len;
        if call(buf.as_mut_ptr(), &mut l) {
            buf.truncate(l as usize);
            return Ok(buf);
        }
        let e = last_error();
        if e != ERROR_INSUFFICIENT_BUFFER {
            return Err(e);
        }
        len = l.max(len + 64); // topology changed between calls (hot-add); grow
    }
    Err(ERROR_INSUFFICIENT_BUFFER)
}

/// Raw `SYSTEM_CPU_SET_INFORMATION` records for the system (Win10 1607+).
pub fn system_cpu_set_info_raw() -> Result<Vec<u8>, u32> {
    two_call_buffer(|p, len| {
        // SAFETY: `p` is null (size query) or a buffer of `*len` bytes.
        unsafe { sys::GetSystemCpuSetInformation(p, *len, len, null_mut(), 0) != 0 }
    })
}

/// Raw `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` records for `RelationCache` (=2).
pub fn cache_relationship_raw() -> Result<Vec<u8>, u32> {
    two_call_buffer(|p, len| {
        // SAFETY: `p` is null (size query) or a buffer of `*len` bytes.
        unsafe { sys::GetLogicalProcessorInformationEx(2, p, len) != 0 }
    })
}

/// Soft placement. An empty slice passes (NULL, 0), which CLEARS the default set.
pub fn set_process_cpu_sets(h: &OwnedHandle, ids: &[u32]) -> Result<(), u32> {
    let (p, n) = if ids.is_empty() { (null(), 0) } else { (ids.as_ptr(), ids.len() as u32) };
    // SAFETY: `p`/`n` describe a live slice (or NULL/0 to clear).
    if unsafe { sys::SetProcessDefaultCpuSets(h.raw(), p, n) } != 0 {
        Ok(())
    } else {
        Err(last_error())
    }
}

/// `Some(true)` if the process already carries a *hard* affinity mask narrower
/// than the system mask (we then leave placement alone). Group-0 only; `None`
/// when unknown (multi-group systems or query failure).
pub fn process_has_hard_affinity(h: &OwnedHandle) -> Option<bool> {
    let (mut pm, mut sm) = (0usize, 0usize);
    // SAFETY: valid out pointers.
    if unsafe { sys::GetProcessAffinityMask(h.raw(), &mut pm, &mut sm) } == 0 || sm == 0 {
        return None;
    }
    Some(pm != sm)
}

// ----------------------------------------------------------------------- power

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerStatus {
    pub ac_online: Option<bool>,
    pub battery_present: bool,
    pub battery_saver: bool,
    pub battery_percent: u8,
}

pub fn power_status() -> Option<PowerStatus> {
    let mut s = SystemPowerStatus::default();
    // SAFETY: valid out pointer.
    if unsafe { sys::GetSystemPowerStatus(&mut s) } == 0 {
        return None;
    }
    Some(decode_power_status(&s))
}

pub fn decode_power_status(s: &SystemPowerStatus) -> PowerStatus {
    PowerStatus {
        ac_online: match s.ac_line_status {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        },
        battery_present: s.battery_flag != 128 && s.battery_flag != 255,
        battery_saver: s.system_status_flag & 1 != 0,
        battery_percent: if s.battery_life_percent <= 100 { s.battery_life_percent } else { 0 },
    }
}

fn set_info<T>(h: &OwnedHandle, class: i32, v: &mut T) -> Result<(), u32> {
    // SAFETY: `v` is a live #[repr(C)] struct of exactly size_of::<T>() bytes.
    let ok = unsafe {
        sys::SetProcessInformation(h.raw(), class, v as *mut T as *mut c_void, std::mem::size_of::<T>() as u32)
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(last_error())
    }
}

/// ControlMask/StateMask semantics (Windows docs):
/// * EcoQoS on:   control=EXECUTION_SPEED, state=EXECUTION_SPEED
/// * HighQoS:     control=EXECUTION_SPEED, state=0
/// * system mgd:  control=0, state=0
pub fn set_power_throttling(h: &OwnedHandle, control: u32, state: u32) -> Result<(), u32> {
    let mut s = ProcessPowerThrottlingState {
        version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        control_mask: control,
        state_mask: state,
    };
    set_info(h, PROCESS_POWER_THROTTLING_CLASS, &mut s)
}

pub fn set_memory_priority(h: &OwnedHandle, prio: u32) -> Result<(), u32> {
    let mut m = MemoryPriorityInformation { memory_priority: prio };
    set_info(h, PROCESS_MEMORY_PRIORITY_CLASS, &mut m)
}

pub fn get_memory_priority(h: &OwnedHandle) -> Result<u32, u32> {
    let mut m = MemoryPriorityInformation::default();
    // SAFETY: valid out struct of the exact size.
    let ok = unsafe {
        sys::GetProcessInformation(
            h.raw(),
            PROCESS_MEMORY_PRIORITY_CLASS,
            &mut m as *mut _ as *mut c_void,
            std::mem::size_of::<MemoryPriorityInformation>() as u32,
        )
    };
    if ok != 0 {
        Ok(m.memory_priority)
    } else {
        Err(last_error())
    }
}

/// Equivalent of EmptyWorkingSet via (-1,-1). Used only on foreign processes,
/// never on the game (invariant enforced by the governor).
pub fn trim_working_set(h: &OwnedHandle) -> Result<(), u32> {
    // SAFETY: plain value arguments.
    if unsafe { sys::SetProcessWorkingSetSizeEx(h.raw(), usize::MAX, usize::MAX, 0) } != 0 {
        Ok(())
    } else {
        Err(last_error())
    }
}

// --------------------------------------------------------------- EPP (AC value)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EppState {
    pub scheme: Guid,
    pub ac_value: u32,
}

pub fn epp_read() -> Result<EppState, u32> {
    let mut p: *mut Guid = null_mut();
    // SAFETY: valid out pointer; PowerGetActiveScheme allocates with LocalAlloc.
    let e = unsafe { sys::PowerGetActiveScheme(null_mut(), &mut p) };
    if e != 0 || p.is_null() {
        return Err(if e != 0 { e } else { ERROR_NOT_FOUND });
    }
    // SAFETY: `p` points to a valid GUID owned by us until LocalFree.
    let scheme = unsafe { *p };
    // SAFETY: `p` was allocated by PowerGetActiveScheme (LocalAlloc).
    unsafe { sys::LocalFree(p as *mut c_void) };
    let mut v: u32 = 0;
    // SAFETY: all pointers reference live locals.
    let e = unsafe {
        sys::PowerReadACValueIndex(null_mut(), &scheme, &GUID_SUB_PROCESSOR, &GUID_PERFEPP, &mut v)
    };
    if e != 0 {
        return Err(e);
    }
    Ok(EppState { scheme, ac_value: v })
}

/// Writes the AC EPP of `scheme` (0 = performance … 100 = efficiency) and
/// re-applies the scheme so it takes effect immediately.
pub fn epp_write(scheme: &Guid, value: u32) -> Result<(), u32> {
    let v = value.min(100);
    // SAFETY: all pointers reference live locals/consts.
    let e = unsafe {
        sys::PowerWriteACValueIndex(null_mut(), scheme, &GUID_SUB_PROCESSOR, &GUID_PERFEPP, v)
    };
    if e != 0 {
        return Err(e);
    }
    // SAFETY: valid scheme pointer.
    let e = unsafe { sys::PowerSetActiveScheme(null_mut(), scheme) };
    if e != 0 {
        return Err(e);
    }
    Ok(())
}

// ------------------------------------------------------------- sessions / fg

pub fn process_session_id(pid: u32) -> Option<u32> {
    let mut s = 0u32;
    // SAFETY: valid out pointer.
    if unsafe { sys::ProcessIdToSessionId(pid, &mut s) } != 0 {
        Some(s)
    } else {
        None
    }
}

pub fn console_session_id() -> u32 {
    // SAFETY: no arguments.
    unsafe { sys::WTSGetActiveConsoleSessionId() }
}

pub fn foreground_pid() -> u32 {
    // SAFETY: no preconditions; null hwnd handled below.
    let hwnd = unsafe { sys::GetForegroundWindow() };
    if hwnd.is_null() {
        return 0;
    }
    let mut pid = 0u32;
    // SAFETY: valid hwnd value and out pointer.
    unsafe { sys::GetWindowThreadProcessId(hwnd, &mut pid) };
    pid
}

pub fn windows_build() -> u32 {
    let mut v = RtlOsVersionInfoW { size: std::mem::size_of::<RtlOsVersionInfoW>() as u32, major: 0, minor: 0, build: 0, platform: 0, csd: [0; 128] };
    // SAFETY: valid struct with `size` initialised.
    let st = unsafe { sys::RtlGetVersion(&mut v) };
    if st >= 0 {
        v.build
    } else {
        0
    }
}

/// Kernel module bases (sorted ascending) with their base names, for mapping a
/// DPC/ISR routine pointer to a driver. Needs SYSTEM/admin to return real bases.
pub fn kernel_modules() -> Vec<(u64, String)> {
    let mut bases = vec![null_mut::<c_void>(); 1024];
    let mut needed = 0u32;
    // SAFETY: buffer of `cb` bytes, valid out pointer.
    let ok = unsafe {
        sys::K32EnumDeviceDrivers(bases.as_mut_ptr(), (bases.len() * std::mem::size_of::<*mut c_void>()) as u32, &mut needed)
    };
    if ok == 0 {
        return Vec::new();
    }
    let n = (needed as usize / std::mem::size_of::<*mut c_void>()).min(bases.len());
    let mut out = Vec::with_capacity(n);
    for &b in &bases[..n] {
        if b.is_null() {
            continue;
        }
        let mut name = [0u16; 260];
        // SAFETY: buffer of 260 u16.
        let len = unsafe { sys::K32GetDeviceDriverBaseNameW(b, name.as_mut_ptr(), 260) } as usize;
        if len > 0 && len <= 260 {
            out.push((b as usize as u64, String::from_utf16_lossy(&name[..len]).to_ascii_lowercase()));
        }
    }
    out.sort_by_key(|(b, _)| *b);
    out
}

// -------------------------------------------------------------------- registry

pub struct RegKey(HKEY);

// SAFETY: registry handles may be used from any thread.
unsafe impl Send for RegKey {}

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: we own the key handle.
        unsafe { sys::RegCloseKey(self.0) };
    }
}

impl RegKey {
    pub fn open(root: RegRoot, path: &str, sam: u32) -> Result<RegKey, u32> {
        let w = wide(path);
        let mut out: HKEY = null_mut();
        // SAFETY: NUL-terminated path, valid out pointer.
        let r = unsafe { sys::RegOpenKeyExW(root.raw(), w.as_ptr(), 0, sam | KEY_WOW64_64KEY, &mut out) };
        if r == 0 && !out.is_null() {
            Ok(RegKey(out))
        } else {
            Err(r as u32)
        }
    }

    pub fn create(root: RegRoot, path: &str, sam: u32) -> Result<RegKey, u32> {
        let w = wide(path);
        let mut out: HKEY = null_mut();
        let mut disp = 0u32;
        // SAFETY: NUL-terminated path, valid out pointers.
        let r = unsafe {
            sys::RegCreateKeyExW(root.raw(), w.as_ptr(), 0, null_mut(), REG_OPTION_NON_VOLATILE, sam | KEY_WOW64_64KEY, null_mut(), &mut out, &mut disp)
        };
        if r == 0 && !out.is_null() {
            Ok(RegKey(out))
        } else {
            Err(r as u32)
        }
    }

    /// Raw value: `(type, bytes)`.
    pub fn query_raw(&self, name: &str) -> Option<(u32, Vec<u8>)> {
        let w = wide(name);
        let mut typ = 0u32;
        let mut len = 0u32;
        // SAFETY: size query with NULL data.
        let r = unsafe { sys::RegQueryValueExW(self.0, w.as_ptr(), null_mut(), &mut typ, null_mut(), &mut len) };
        if r != 0 || len > 1 << 20 {
            return None;
        }
        for _ in 0..3 {
            let mut buf = vec![0u8; len as usize + 2];
            let mut l = buf.len() as u32;
            // SAFETY: buffer of `l` bytes.
            let r = unsafe { sys::RegQueryValueExW(self.0, w.as_ptr(), null_mut(), &mut typ, buf.as_mut_ptr(), &mut l) };
            if r == 0 {
                buf.truncate(l as usize);
                return Some((typ, buf));
            }
            if r as u32 != ERROR_MORE_DATA {
                return None;
            }
            len = l;
        }
        None
    }

    pub fn query_string(&self, name: &str) -> Option<String> {
        let (t, b) = self.query_raw(name)?;
        if t != REG_SZ {
            return None;
        }
        let w: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Some(from_wide(&w))
    }

    pub fn query_dword(&self, name: &str) -> Option<u32> {
        let (t, b) = self.query_raw(name)?;
        if t != REG_DWORD || b.len() < 4 {
            return None;
        }
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn subkeys(&self) -> Vec<String> {
        let mut out = Vec::new();
        for i in 0..4096u32 {
            let mut name = [0u16; 256];
            let mut n = 256u32;
            // SAFETY: buffer of 256 u16; other optional params NULL.
            let r = unsafe { sys::RegEnumKeyExW(self.0, i, name.as_mut_ptr(), &mut n, null_mut(), null_mut(), null_mut(), null_mut()) };
            if r != 0 {
                break;
            }
            out.push(String::from_utf16_lossy(&name[..(n as usize).min(256)]));
        }
        out
    }

    pub fn set_dword(&self, name: &str, v: u32) -> Result<(), u32> {
        let w = wide(name);
        let b = v.to_le_bytes();
        // SAFETY: 4-byte buffer.
        let r = unsafe { sys::RegSetValueExW(self.0, w.as_ptr(), 0, REG_DWORD, b.as_ptr(), 4) };
        if r == 0 {
            Ok(())
        } else {
            Err(r as u32)
        }
    }

    pub fn set_binary(&self, name: &str, data: &[u8]) -> Result<(), u32> {
        let w = wide(name);
        // SAFETY: live slice.
        let r = unsafe { sys::RegSetValueExW(self.0, w.as_ptr(), 0, REG_BINARY, data.as_ptr(), data.len() as u32) };
        if r == 0 {
            Ok(())
        } else {
            Err(r as u32)
        }
    }

    pub fn delete_value(&self, name: &str) -> Result<(), u32> {
        let w = wide(name);
        // SAFETY: NUL-terminated name.
        let r = unsafe { sys::RegDeleteValueW(self.0, w.as_ptr()) };
        if r == 0 || r == 2 {
            Ok(())
        } else {
            Err(r as u32)
        }
    }
}

/// Service state via the SCM (`SERVICE_RUNNING` = 4). `None` if absent.
pub fn service_state(name: &str) -> Option<u32> {
    // SAFETY: NULL machine/db = local/active.
    let scm = unsafe { OwnedSc::new(sys::OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT))? };
    let w = wide(name);
    // SAFETY: valid SCM handle and NUL-terminated name.
    let svc = unsafe { OwnedSc::new(sys::OpenServiceW(scm.0, w.as_ptr(), SERVICE_QUERY_STATUS))? };
    let mut st = ServiceStatus::default();
    // SAFETY: valid service handle and out struct.
    if unsafe { sys::QueryServiceStatus(svc.0, &mut st) } != 0 {
        Some(st.current_state)
    } else {
        None
    }
}

struct OwnedSc(HANDLE);
impl OwnedSc {
    fn new(h: HANDLE) -> Option<OwnedSc> {
        if h.is_null() {
            None
        } else {
            Some(OwnedSc(h))
        }
    }
}
impl Drop for OwnedSc {
    fn drop(&mut self) {
        // SAFETY: we own this SCM/service handle.
        unsafe { sys::CloseServiceHandle(self.0) };
    }
}

/// Registry-based scan of `Services\*` for names containing any of `needles`
/// (case-insensitive). Returns matching service key names.
pub fn find_services_containing(needles: &[&str]) -> Vec<String> {
    let Ok(k) = RegKey::open(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services", KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE) else {
        return Vec::new();
    };
    k.subkeys()
        .into_iter()
        .filter(|n| {
            let l = n.to_ascii_lowercase();
            needles.iter().any(|x| l.contains(x))
        })
        .collect()
}

/// Version string of the primary display adapter driver (class key
/// `{4d36e968-e325-11ce-bfc1-08002be10318}`), or `"unknown"`.
pub fn display_driver_version() -> String {
    let base = "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    for i in 0..10 {
        if let Ok(k) = RegKey::open(HKEY_LOCAL_MACHINE, &format!("{base}\\{i:04}"), KEY_QUERY_VALUE) {
            if let Some(v) = k.query_string("DriverVersion") {
                let prov = k.query_string("ProviderName").unwrap_or_default().to_ascii_lowercase();
                // Skip Microsoft Basic Display / remote adapters.
                if !prov.contains("microsoft") {
                    return v;
                }
            }
        }
    }
    "unknown".to_string()
}

// -------------------------------------------------- NtQuerySystemInformation(5)

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcEntry {
    pub pid: u32,
    pub ppid: u32,
    /// lowercase image name, e.g. `fortniteclient-win64-shipping.exe`
    pub name: String,
    pub session: u32,
    pub create_time: u64,
    /// user+kernel time in 100 ns units (cumulative)
    pub cpu_100ns: u64,
    pub threads: u32,
    /// threads in Ready/Standby/Running
    pub runnable_threads: u32,
    pub ws_bytes: u64,
    pub hard_faults: u32,
    /// thread ids (only filled for the pid passed to the parser)
    pub tids: Vec<u32>,
}

const SPI_SIZE: usize = 256;
const SYSTHREAD_SIZE: usize = 80;

/// Snapshot of every process. Needs no process handle, so it works for
/// anti-cheat protected games too.
pub fn snapshot_processes(want_tids_for: u32) -> Vec<ProcEntry> {
    let mut size: usize = 512 * 1024;
    for _ in 0..6 {
        let mut buf = vec![0u8; size];
        let mut ret = 0u32;
        // SAFETY: buffer of `size` bytes, valid out pointer.
        let st = unsafe {
            sys::NtQuerySystemInformation(SYSTEM_PROCESS_INFORMATION_CLASS, buf.as_mut_ptr() as *mut c_void, size as u32, &mut ret)
        };
        if st >= 0 {
            buf.truncate(ret as usize);
            return parse_process_snapshot(&buf, want_tids_for);
        }
        if st == STATUS_INFO_LENGTH_MISMATCH || st == STATUS_BUFFER_TOO_SMALL || st == STATUS_BUFFER_OVERFLOW {
            size = (ret as usize).max(size) + 128 * 1024;
            if size > 64 * 1024 * 1024 {
                break;
            }
            continue;
        }
        break;
    }
    Vec::new()
}

/// Pure, bounds-checked parser of a SYSTEM_PROCESS_INFORMATION chain (x64 layout).
/// `buf` must be the exact buffer the kernel wrote into (UNICODE_STRING pointers
/// are absolute addresses inside it).
pub fn parse_process_snapshot(buf: &[u8], want_tids_for: u32) -> Vec<ProcEntry> {
    let base = buf.as_ptr() as usize;
    let mut out = Vec::new();
    let mut off = 0usize;
    for _ in 0..8192 {
        if off + SPI_SIZE > buf.len() {
            break;
        }
        let next = rd_u32(buf, off).unwrap_or(0) as usize;
        let nthreads = rd_u32(buf, off + 4).unwrap_or(0) as usize;
        let name_len = rd_u16(buf, off + 56).unwrap_or(0) as usize;
        let name_ptr = rd_u64(buf, off + 64).unwrap_or(0) as usize;
        let name = if name_len == 0 || name_ptr < base {
            String::new()
        } else {
            let o = name_ptr - base;
            match o.checked_add(name_len) {
                Some(end) if end <= buf.len() => {
                    let w: Vec<u16> = buf[o..end].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    String::from_utf16_lossy(&w).to_ascii_lowercase()
                }
                _ => String::new(),
            }
        };
        let pid = rd_u64(buf, off + 80).unwrap_or(0) as u32;
        let mut e = ProcEntry {
            pid,
            ppid: rd_u64(buf, off + 88).unwrap_or(0) as u32,
            name: if name.is_empty() && pid == 0 { "idle".to_string() } else { name },
            session: rd_u32(buf, off + 100).unwrap_or(0),
            create_time: rd_u64(buf, off + 32).unwrap_or(0),
            cpu_100ns: rd_u64(buf, off + 40).unwrap_or(0).saturating_add(rd_u64(buf, off + 48).unwrap_or(0)),
            threads: nthreads as u32,
            runnable_threads: 0,
            ws_bytes: rd_u64(buf, off + 144).unwrap_or(0),
            hard_faults: rd_u32(buf, off + 16).unwrap_or(0),
            tids: Vec::new(),
        };
        let tstart = off + SPI_SIZE;
        let max_threads = buf.len().saturating_sub(tstart) / SYSTHREAD_SIZE;
        for t in 0..nthreads.min(max_threads) {
            let to = tstart + t * SYSTHREAD_SIZE;
            let state = rd_u32(buf, to + 68).unwrap_or(99);
            // 1 = Ready, 2 = Running, 3 = Standby
            if (1..=3).contains(&state) {
                e.runnable_threads += 1;
            }
            if pid == want_tids_for && want_tids_for != 0 {
                if let Some(tid) = rd_u64(buf, to + 48) {
                    e.tids.push(tid as u32);
                }
            }
        }
        out.push(e);
        if next == 0 || next < SPI_SIZE {
            break;
        }
        off = match off.checked_add(next) {
            Some(o) => o,
            None => break,
        };
    }
    out
}

// ------------------------------------------------------------------------- PDH

pub struct PdhQuery {
    h: HANDLE,
    scratch: Vec<u64>,
}

// SAFETY: a PDH query is only ever used by the thread that owns this struct;
// moving it between threads is allowed.
unsafe impl Send for PdhQuery {}

#[derive(Clone, Copy)]
pub struct PdhCounter(HANDLE);
// SAFETY: opaque token valid only while its query lives (enforced by API use).
unsafe impl Send for PdhCounter {}

impl PdhQuery {
    pub fn open() -> Result<PdhQuery, u32> {
        let mut h: HANDLE = null_mut();
        // SAFETY: NULL source = real-time; valid out pointer.
        let st = unsafe { sys::PdhOpenQueryW(null(), 0, &mut h) };
        if st == 0 && !h.is_null() {
            Ok(PdhQuery { h, scratch: vec![0u64; 4096] })
        } else {
            Err(st)
        }
    }

    /// `PdhAddEnglishCounterW`: language-independent counter paths, immune to
    /// localized Windows installs (the classic `PdhAddCounter` breaks there).
    pub fn add_counter(&mut self, path: &str) -> Result<PdhCounter, u32> {
        let w = wide(path);
        let mut c: HANDLE = null_mut();
        // SAFETY: live query handle, NUL-terminated path, valid out pointer.
        let st = unsafe { sys::PdhAddEnglishCounterW(self.h, w.as_ptr(), 0, &mut c) };
        if st == 0 && !c.is_null() {
            Ok(PdhCounter(c))
        } else {
            Err(st)
        }
    }

    pub fn collect(&mut self) -> bool {
        // SAFETY: live query handle.
        unsafe { sys::PdhCollectQueryData(self.h) == 0 }
    }

    pub fn value(&mut self, c: PdhCounter) -> Option<f64> {
        let mut v = PdhFmtCounterValue::default();
        let mut t = 0u32;
        // SAFETY: valid counter, out pointers.
        let st = unsafe { sys::PdhGetFormattedCounterValue(c.0, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100, &mut t, &mut v) };
        if st == 0 && (v.c_status == PDH_CSTATUS_VALID_DATA || v.c_status == PDH_CSTATUS_NEW_DATA) && v.double_value.is_finite() {
            Some(v.double_value)
        } else {
            None
        }
    }

    /// Expand a wildcard counter into `(instance name, value)` pairs.
    /// PDH re-evaluates `(*)` instances on every collect, so processes/engines
    /// that appear mid-session (e.g. GPU Engine `pid_…_engtype_3D`) are picked up.
    pub fn array(&mut self, c: PdhCounter) -> Vec<(String, f64)> {
        for _ in 0..3 {
            let mut size = (self.scratch.len() * 8) as u32;
            let mut count = 0u32;
            // SAFETY: scratch is 8-byte aligned with `size` bytes.
            let st = unsafe {
                sys::PdhGetFormattedCounterArrayW(c.0, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100, &mut size, &mut count, self.scratch.as_mut_ptr() as *mut u8)
            };
            if st == 0 {
                // SAFETY: scratch outlives the slice; length is within the allocation.
                let bytes = unsafe { std::slice::from_raw_parts(self.scratch.as_ptr() as *const u8, (size as usize).min(self.scratch.len() * 8)) };
                return parse_pdh_array(bytes, count as usize, self.scratch.as_ptr() as usize);
            }
            if st == PDH_MORE_DATA && size as usize <= 64 * 1024 * 1024 {
                self.scratch = vec![0u64; (size as usize).div_ceil(8) + 256];
                continue;
            }
            break;
        }
        Vec::new()
    }
}

impl Drop for PdhQuery {
    fn drop(&mut self) {
        // SAFETY: we own the query handle; closing also frees its counters.
        unsafe { sys::PdhCloseQuery(self.h) };
    }
}

/// Parse `PDH_FMT_COUNTERVALUE_ITEM_W[count]` (24 bytes each: name ptr, status,
/// pad, double). `base_addr` is the address the PDH wrote the buffer at, because
/// `szName` pointers are absolute. Invalid/OOB entries are skipped.
pub fn parse_pdh_array(buf: &[u8], count: usize, base_addr: usize) -> Vec<(String, f64)> {
    let mut out = Vec::with_capacity(count.min(4096));
    for i in 0..count.min(65536) {
        let o = i * 24;
        let (Some(np), Some(status), Some(bits)) = (rd_u64(buf, o), rd_u32(buf, o + 8), rd_u64(buf, o + 16)) else {
            break;
        };
        let np = np as usize;
        if np < base_addr || np - base_addr >= buf.len() {
            continue;
        }
        if status != PDH_CSTATUS_VALID_DATA && status != PDH_CSTATUS_NEW_DATA {
            continue;
        }
        let v = f64::from_bits(bits);
        if !v.is_finite() {
            continue;
        }
        if let Some(name) = rd_wstr(buf, np - base_addr) {
            out.push((name, v));
        }
    }
    out
}

// ------------------------------------------------------------------------- ETW

/// 8-byte-aligned EVENT_TRACE_PROPERTIES + trailing logger name.
pub struct EtwPropsBuf {
    buf: Vec<u64>,
}

impl EtwPropsBuf {
    pub fn new(name: &str, guid: Guid, log_mode: u32, enable_flags: u32, buf_kb: u32, min_bufs: u32, max_bufs: u32) -> EtwPropsBuf {
        let name_w = wide(name);
        let total = std::mem::size_of::<EventTraceProperties>() + name_w.len() * 2 + 8;
        let mut buf = vec![0u64; total.div_ceil(8)];
        let p = buf.as_mut_ptr() as *mut EventTraceProperties;
        // SAFETY: the allocation is >= size_of::<EventTraceProperties>() and 8-aligned.
        unsafe {
            (*p).wnode.buffer_size = (buf.len() * 8) as u32;
            (*p).wnode.guid = guid;
            (*p).wnode.client_context = 1; // QPC timestamps
            (*p).wnode.flags = WNODE_FLAG_TRACED_GUID;
            (*p).buffer_size = buf_kb;
            (*p).minimum_buffers = min_bufs;
            (*p).maximum_buffers = max_bufs;
            (*p).log_file_mode = log_mode;
            (*p).enable_flags = enable_flags;
            (*p).flush_timer = 1;
            (*p).logger_name_offset = std::mem::size_of::<EventTraceProperties>() as u32;
            (*p).log_file_name_offset = 0;
        }
        EtwPropsBuf { buf }
    }
    pub fn as_mut_ptr(&mut self) -> *mut EventTraceProperties {
        self.buf.as_mut_ptr() as *mut EventTraceProperties
    }
    pub fn get(&self) -> EventTraceProperties {
        // SAFETY: allocation is at least one properties struct, 8-aligned.
        unsafe { *(self.buf.as_ptr() as *const EventTraceProperties) }
    }
}

/// Stop a session by name (used to reap orphans from a crashed previous run).
pub fn etw_stop_by_name(name: &str) -> u32 {
    let mut props = EtwPropsBuf::new(name, Guid::default(), 0, 0, 0, 0, 0);
    let w = wide(name);
    // SAFETY: valid props buffer and NUL-terminated name.
    unsafe { sys::ControlTraceW(0, w.as_ptr(), props.as_mut_ptr(), EVENT_TRACE_CONTROL_STOP) }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EtwStats {
    pub events_lost: u32,
    pub real_time_buffers_lost: u32,
    pub log_buffers_lost: u32,
    pub buffers_written: u32,
}

/// RAII ETW real-time controller. Dropping it stops the session.
pub struct EtwSession {
    handle: TRACEHANDLE,
    name: String,
    props: EtwPropsBuf,
    stopped: bool,
}

impl EtwSession {
    pub fn start(name: &str, guid: Guid, system_logger: bool, enable_flags: u32, buf_kb: u32, min_bufs: u32, max_bufs: u32) -> Result<EtwSession, u32> {
        let mode = EVENT_TRACE_REAL_TIME_MODE | if system_logger { EVENT_TRACE_SYSTEM_LOGGER_MODE } else { 0 };
        let w = wide(name);
        for attempt in 0..2 {
            let mut props = EtwPropsBuf::new(name, guid, mode, enable_flags, buf_kb, min_bufs, max_bufs);
            let mut h: TRACEHANDLE = 0;
            // SAFETY: valid props buffer, NUL-terminated name, out handle.
            let st = unsafe { sys::StartTraceW(&mut h, w.as_ptr(), props.as_mut_ptr()) };
            if st == 0 {
                return Ok(EtwSession { handle: h, name: name.to_string(), props, stopped: false });
            }
            if st == ERROR_ALREADY_EXISTS && attempt == 0 {
                // Orphan from a crashed run: clean it up, don't create a second one.
                etw_stop_by_name(name);
                continue;
            }
            return Err(st);
        }
        Err(ERROR_ALREADY_EXISTS)
    }

    pub fn handle(&self) -> TRACEHANDLE {
        self.handle
    }

    pub fn enable_provider(&self, guid: &Guid, level: u8, any_keyword: u64) -> u32 {
        // SAFETY: live session handle, valid guid pointer, NULL parameters.
        unsafe { sys::EnableTraceEx2(self.handle, guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER, level, any_keyword, 0, 0, null_mut()) }
    }

    pub fn query_stats(&mut self) -> EtwStats {
        let w = wide(&self.name);
        // SAFETY: valid props buffer, name; QUERY fills the stat fields.
        let st = unsafe { sys::ControlTraceW(self.handle, w.as_ptr(), self.props.as_mut_ptr(), EVENT_TRACE_CONTROL_QUERY) };
        if st != 0 {
            return EtwStats::default();
        }
        let p = self.props.get();
        EtwStats { events_lost: p.events_lost, real_time_buffers_lost: p.real_time_buffers_lost, log_buffers_lost: p.log_buffers_lost, buffers_written: p.buffers_written }
    }

    /// Idempotent. Returns the final statistics.
    pub fn stop(&mut self) -> EtwStats {
        if self.stopped {
            return EtwStats::default();
        }
        self.stopped = true;
        let w = wide(&self.name);
        // SAFETY: valid props buffer, name; STOP fills final stats.
        let st = unsafe { sys::ControlTraceW(self.handle, w.as_ptr(), self.props.as_mut_ptr(), EVENT_TRACE_CONTROL_STOP) };
        if st != 0 {
            return EtwStats::default();
        }
        let p = self.props.get();
        EtwStats { events_lost: p.events_lost, real_time_buffers_lost: p.real_time_buffers_lost, log_buffers_lost: p.log_buffers_lost, buffers_written: p.buffers_written }
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// RAII ETW consumer. `process()` blocks until the session is stopped.
pub struct EtwConsumer {
    handle: TRACEHANDLE,
    closed: bool,
    _name: Vec<u16>,
    _logfile: Box<EventTraceLogfileW>,
}

// SAFETY: the trace handle is an opaque value; the boxed logfile and name are
// only kept alive (never mutated) after OpenTrace.
unsafe impl Send for EtwConsumer {}

impl EtwConsumer {
    /// # Safety
    /// `context` must stay valid until `close()`/drop *and* until `process()` returned;
    /// `cb` must never unwind (wrap the body in `catch_unwind`).
    pub unsafe fn open(session_name: &str, context: *mut c_void, cb: EventRecordCallback) -> Result<EtwConsumer, u32> {
        let mut name = wide(session_name);
        let mut lf = Box::new(EventTraceLogfileW {
            log_file_name: null_mut(),
            logger_name: name.as_mut_ptr(),
            current_time: 0,
            buffers_read: 0,
            process_trace_mode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_RAW_TIMESTAMP,
            current_event: [0; 88],
            logfile_header: [0; 280],
            buffer_callback: null_mut(),
            buffer_size: 0,
            filled: 0,
            events_lost: 0,
            event_record_callback: Some(cb),
            is_kernel_trace: 0,
            context,
        });
        let h = sys::OpenTraceW(&mut *lf);
        if h == INVALID_PROCESSTRACE_HANDLE {
            return Err(last_error());
        }
        Ok(EtwConsumer { handle: h, closed: false, _name: name, _logfile: lf })
    }

    pub fn handle(&self) -> TRACEHANDLE {
        self.handle
    }

    pub fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            // SAFETY: handle came from OpenTraceW and is closed once.
            unsafe { sys::CloseTrace(self.handle) };
        }
    }
}

impl Drop for EtwConsumer {
    fn drop(&mut self) {
        self.close();
    }
}

/// Blocking pump. Returns the Win32 status once the session ends.
pub fn etw_process_trace(handle: TRACEHANDLE) -> u32 {
    let mut h = handle;
    // SAFETY: one valid handle; NULL start/end times.
    unsafe { sys::ProcessTrace(&mut h, 1, null_mut(), null_mut()) }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TdhNames {
    pub task: String,
    pub opcode: String,
    pub event: String,
}

/// Name-based decoding of a manifest event (no frozen event ids).
pub fn tdh_event_names(rec: &EventRecord, scratch: &mut Vec<u8>) -> Option<TdhNames> {
    if scratch.len() < 4096 {
        scratch.resize(4096, 0);
    }
    for _ in 0..3 {
        let mut size = scratch.len() as u32;
        // SAFETY: `rec` is a live record; scratch has `size` bytes.
        let st = unsafe { sys::TdhGetEventInformation(rec as *const EventRecord, 0, null(), scratch.as_mut_ptr(), &mut size) };
        if st == 0 {
            return Some(parse_trace_event_info(&scratch[..(size as usize).min(scratch.len())]));
        }
        if st == ERROR_INSUFFICIENT_BUFFER && size as usize <= 1 << 20 {
            scratch.resize(size as usize + 16, 0);
            continue;
        }
        return None;
    }
    None
}

/// Offsets inside TRACE_EVENT_INFO (x64): TaskNameOffset 68, OpcodeNameOffset 72,
/// EventNameOffset 92. Every offset is relative to the buffer start.
pub fn parse_trace_event_info(b: &[u8]) -> TdhNames {
    let s = |o: usize| rd_u32(b, o).and_then(|off| rd_wstr(b, off as usize)).unwrap_or_default();
    TdhNames { task: s(68), opcode: s(72), event: s(92) }
}

// ----------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn put32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn put16(b: &mut [u8], o: usize, v: u16) {
        b[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_w(b: &mut [u8], o: usize, s: &str) -> usize {
        let w = wide(s);
        for (i, c) in w.iter().enumerate() {
            put16(b, o + i * 2, *c);
        }
        w.len() * 2
    }

    #[test]
    fn guid_roundtrip_and_known_values() {
        let g = GUID_DXGKRNL;
        assert_eq!(g.to_braced(), "{802ec45a-1e99-4b83-9920-87c98277ba9d}");
        assert_eq!(Guid::parse("{802EC45A-1E99-4B83-9920-87C98277BA9D}"), Some(g));
        assert_eq!(Guid::parse(&GUID_PERFEPP.to_braced()), Some(GUID_PERFEPP));
        assert_eq!(GUID_DXGI.to_braced(), "{ca11c036-0102-4a2d-a6ad-f03cfed5d3c9}");
        assert!(Guid::parse("nonsense").is_none());
        assert!(Guid::parse("{802EC45A-1E99-4B83-9920-87C98277BA9}").is_none());
    }

    #[test]
    fn performance_keyword_never_enabled() {
        assert_eq!(DXGKRNL_KEYWORDS & DXGKRNL_KW_PERFORMANCE, 0);
        assert_eq!(DXGKRNL_KEYWORDS & DXGKRNL_KW_DIAGNOSTIC, 0);
    }

    #[test]
    fn game_access_mask_has_no_forbidden_rights() {
        const VM_READ: u32 = 0x10;
        const VM_WRITE: u32 = 0x20;
        const VM_OPERATION: u32 = 0x8;
        const CREATE_THREAD: u32 = 0x2;
        const SUSPEND_RESUME: u32 = 0x800;
        const DUP_HANDLE: u32 = 0x40;
        const TERMINATE: u32 = 0x1;
        for m in [GAME_ACCESS_MASK, BACKGROUND_ACCESS_MASK, TRIM_ACCESS_MASK] {
            assert_eq!(m & (VM_READ | VM_WRITE | VM_OPERATION | CREATE_THREAD | SUSPEND_RESUME | DUP_HANDLE | TERMINATE), 0);
        }
    }

    #[test]
    fn struct_layouts() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<EventRecord>(), 112);
        assert_eq!(offset_of!(EventRecord, buffer_context), 80);
        assert_eq!(offset_of!(EventRecord, user_data), 96);
        assert_eq!(offset_of!(EventHeader, process_id), 12);
        assert_eq!(offset_of!(EventHeader, timestamp), 16);
        assert_eq!(offset_of!(EventHeader, event_descriptor), 40);
        assert_eq!(offset_of!(EventTraceProperties, logger_name_offset), 116);
        assert_eq!(offset_of!(EventTraceProperties, events_lost), 88);
        assert_eq!(offset_of!(EventTraceLogfileW, event_record_callback), 424);
        assert_eq!(offset_of!(EventTraceLogfileW, context), 440);
        assert_eq!(offset_of!(PdhFmtCounterValue, double_value), 8);
    }

    #[test]
    fn power_status_decoding() {
        let s = SystemPowerStatus { ac_line_status: 1, battery_flag: 128, battery_life_percent: 255, system_status_flag: 0, battery_life_time: 0, battery_full_life_time: 0 };
        let d = decode_power_status(&s);
        assert_eq!(d.ac_online, Some(true));
        assert!(!d.battery_present);
        assert_eq!(d.battery_percent, 0);
        let s = SystemPowerStatus { ac_line_status: 0, battery_flag: 1, battery_life_percent: 55, system_status_flag: 1, ..Default::default() };
        let d = decode_power_status(&s);
        assert_eq!(d.ac_online, Some(false));
        assert!(d.battery_present && d.battery_saver);
        assert_eq!(decode_power_status(&SystemPowerStatus { ac_line_status: 255, ..Default::default() }).ac_online, None);
    }

    #[test]
    fn wide_helpers() {
        let w = wide("héllo");
        assert_eq!(*w.last().unwrap(), 0);
        assert_eq!(from_wide(&w), "héllo");
        assert_eq!(from_wide(&[0x41, 0, 0x42]), "A");
    }

    #[test]
    fn readers_never_panic_out_of_range() {
        let b = [1u8, 2, 3];
        assert_eq!(rd_u32(&b, 0), None);
        assert_eq!(rd_u16(&b, 2), None);
        assert_eq!(rd_u64(&b, usize::MAX), None);
        assert_eq!(rd_wstr(&b, 5), None);
        assert_eq!(rd_wstr(&b, 0), None, "offset 0 means absent");
        assert_eq!(rd_wstr(&[0, 0, 0x41, 0, 0, 0], 2), Some("A".to_string()));
    }

    fn build_snapshot() -> Vec<u8> {
        // two processes: pid 4 "system" (1 thread), pid 1234 "game.exe" (2 threads)
        let p0 = 0usize;
        let p1 = SPI_SIZE + SYSTHREAD_SIZE;
        let names_off = p1 + SPI_SIZE + 2 * SYSTHREAD_SIZE;
        let mut b = vec![0u8; names_off + 64];
        let base = b.as_ptr() as usize;
        put32(&mut b, p0, p1 as u32);
        put32(&mut b, p0 + 4, 1);
        put64(&mut b, p0 + 80, 4);
        put32(&mut b, p0 + 100, 0);
        put32(&mut b, SPI_SIZE + 68, 2); // running
        let len = put_w(&mut b, names_off, "Game.EXE") - 2;
        put32(&mut b, p1, 0);
        put32(&mut b, p1 + 4, 2);
        put16(&mut b, p1 + 56, len as u16);
        put64(&mut b, p1 + 64, (base + names_off) as u64);
        put64(&mut b, p1 + 80, 1234);
        put64(&mut b, p1 + 88, 77);
        put32(&mut b, p1 + 100, 1);
        put64(&mut b, p1 + 40, 100);
        put64(&mut b, p1 + 48, 23);
        put64(&mut b, p1 + 144, 3 << 30);
        let t0 = p1 + SPI_SIZE;
        put64(&mut b, t0 + 48, 5001);
        put32(&mut b, t0 + 68, 1); // ready
        put64(&mut b, t0 + 80 + 48, 5002);
        put32(&mut b, t0 + 80 + 68, 5); // waiting
        b
    }

    #[test]
    fn process_snapshot_parser() {
        let b = build_snapshot();
        let v = parse_process_snapshot(&b, 1234);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].pid, 4);
        assert_eq!(v[0].runnable_threads, 1);
        assert_eq!(v[1].name, "game.exe");
        assert_eq!(v[1].ppid, 77);
        assert_eq!(v[1].session, 1);
        assert_eq!(v[1].cpu_100ns, 123);
        assert_eq!(v[1].ws_bytes, 3 << 30);
        assert_eq!(v[1].runnable_threads, 1);
        assert_eq!(v[1].tids, vec![5001, 5002]);
        assert!(v[0].tids.is_empty());
    }

    #[test]
    fn process_snapshot_parser_survives_truncation_and_garbage() {
        let b = build_snapshot();
        for cut in [0, 1, 100, 255, 256, 300, 400, 700, b.len() - 1] {
            let _ = parse_process_snapshot(&b[..cut.min(b.len())], 1234);
        }
        let garbage = vec![0xFFu8; 4096];
        let _ = parse_process_snapshot(&garbage, 1);
        // NextEntryOffset pointing backwards / into itself must terminate.
        let mut loopy = vec![0u8; 1024];
        put32(&mut loopy, 0, 8);
        assert!(parse_process_snapshot(&loopy, 0).len() <= 1);
        // absurd thread count with tiny buffer
        let mut big = vec![0u8; 512];
        put32(&mut big, 4, u32::MAX);
        assert_eq!(parse_process_snapshot(&big, 0).len(), 1);
    }

    #[test]
    fn pdh_array_parser() {
        let mut buf = vec![0u64; 64];
        let base = buf.as_ptr() as usize;
        let bytes = unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, 512) };
        let n0 = 24 * 3;
        let l0 = put_w(bytes, n0, "0,3");
        let n1 = n0 + l0;
        put_w(bytes, n1, "pid_42_luid_0x0_phys_0_eng_0_engtype_3D");
        put64(bytes, 0, (base + n0) as u64);
        put32(bytes, 8, 0);
        put64(bytes, 16, 42.5f64.to_bits());
        put64(bytes, 24, (base + n1) as u64);
        put32(bytes, 32, 1);
        put64(bytes, 40, 7.0f64.to_bits());
        // third: invalid status → skipped
        put64(bytes, 48, (base + n0) as u64);
        put32(bytes, 56, 0x80000000);
        put64(bytes, 64, 1.0f64.to_bits());
        let ro = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, 512) };
        let v = parse_pdh_array(ro, 3, base);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0], ("0,3".to_string(), 42.5));
        assert!(v[1].0.ends_with("engtype_3D"));
        // wild pointer + huge count are ignored safely
        assert!(parse_pdh_array(ro, 100_000, base ^ 0x1000).is_empty());
    }

    #[test]
    fn tdh_name_parser() {
        let mut b = vec![0u8; 512];
        let t = put_w(&mut b, 200, "Present");
        put_w(&mut b, 200 + t, "win:Start");
        put32(&mut b, 68, 200);
        put32(&mut b, 72, (200 + t) as u32);
        put32(&mut b, 92, 0);
        let n = parse_trace_event_info(&b);
        assert_eq!(n.task, "Present");
        assert_eq!(n.opcode, "win:Start");
        assert_eq!(n.event, "");
        assert_eq!(parse_trace_event_info(&[1, 2, 3]), TdhNames::default());
    }

    #[test]
    fn etw_props_buffer_layout() {
        let mut p = EtwPropsBuf::new("NoireTest", GUID_NOIRE_BURST_SESSION, EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE, EVENT_TRACE_FLAG_DPC, 256, 8, 32);
        let g = p.get();
        assert_eq!(g.logger_name_offset, 120);
        assert_eq!(g.log_file_name_offset, 0);
        assert_eq!(g.enable_flags, EVENT_TRACE_FLAG_DPC);
        assert_eq!(g.wnode.client_context, 1);
        assert!(g.wnode.buffer_size as usize >= 120 + 2 * 10);
        assert_eq!(p.as_mut_ptr() as usize % 8, 0);
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_stubs_fail_cleanly() {
        assert!(open_process(1, GAME_ACCESS_MASK).is_err());
        assert!(system_cpu_set_info_raw().is_err());
        assert!(snapshot_processes(0).is_empty());
        assert!(power_status().is_none());
        assert!(PdhQuery::open().is_err());
        assert_eq!(windows_build(), 0);
    }
}
