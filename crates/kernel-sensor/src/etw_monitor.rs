use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Bounded ring buffer capacity to enforce < 15-25 MB RAM budget under sustained ETW bursts.
pub const ETW_RING_CAPACITY: usize = 4096;

pub const PROVIDER_KERNEL_PROCESS: &str = "Microsoft-Windows-Kernel-Process";
pub const PROVIDER_KERNEL_FILE: &str = "Microsoft-Windows-Kernel-File";
pub const PROVIDER_KERNEL_NETWORK: &str = "Microsoft-Windows-Kernel-Network";
pub const PROVIDER_KERNEL_AUDIT_API: &str = "Microsoft-Windows-Kernel-Audit-API-Calls";
pub const PROVIDER_THREAT_INTEL: &str = "Microsoft-Windows-Threat-Intelligence";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum EtwEventCategory {
    ProcessStart,
    FileWrite,
    NetworkConnect,
    MemoryProtectOrAlloc,
    DirectSyscallAnomaly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwSecurityEvent {
    pub timestamp_secs: u64,
    pub pid: u32,
    pub provider: String,
    pub category: EtwEventCategory,
    pub return_address: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwSensorStatus {
    pub active: bool,
    pub mode: String,
    pub session_name: String,
    pub providers_enabled: Vec<String>,
    pub buffered_events: usize,
    pub dropped_events: u64,
    pub syscall_anomalies: u64,
}

#[derive(Debug, Clone)]
pub struct LoadedModuleRange {
    pub name: String,
    pub base_addr: u64,
    pub size: u64,
}

/// Evaluates whether a syscall/API return address originates outside legitimate signed system modules
/// (detects Hell's Gate / Halo's Gate / direct syscalls executed from dynamically allocated shellcode).
pub fn detect_unbacked_syscall_origin(
    return_addr: u64,
    trusted_system_modules: &[LoadedModuleRange],
) -> Option<String> {
    if return_addr == 0 {
        return None;
    }
    let inside_trusted_sys_module = trusted_system_modules.iter().any(|m| {
        let name_lower = m.name.to_lowercase();
        let is_core_dll = name_lower.ends_with("ntdll.dll")
            || name_lower.ends_with("kernelbase.dll")
            || name_lower.ends_with("kernel32.dll")
            || name_lower.ends_with("win32u.dll");
        is_core_dll
            && return_addr >= m.base_addr
            && return_addr < m.base_addr.saturating_add(m.size)
    });

    if !inside_trusted_sys_module {
        Some(format!(
            "Direct syscall / unbacked call-stack origin at 0x{return_addr:016X} outside ntdll/kernelbase"
        ))
    } else {
        None
    }
}

/// Bounded FIFO ring buffer for low-RAM ETW event ingestion with backpressure accounting.
#[derive(Debug)]
pub struct BoundedEtwRing {
    events: VecDeque<EtwSecurityEvent>,
    capacity: usize,
    dropped_count: u64,
    syscall_anomalies: u64,
}

impl BoundedEtwRing {
    pub fn new(capacity: usize) -> Self {
        Self {
            events: VecDeque::with_capacity(capacity.min(ETW_RING_CAPACITY)),
            capacity: capacity.max(1),
            dropped_count: 0,
            syscall_anomalies: 0,
        }
    }

    pub fn push(&mut self, event: EtwSecurityEvent) {
        if event.category == EtwEventCategory::DirectSyscallAnomaly {
            self.syscall_anomalies += 1;
        }
        if self.events.len() >= self.capacity {
            self.events.pop_front();
            self.dropped_count += 1;
        }
        self.events.push_back(event);
    }

    pub fn recent(&self, limit: usize) -> Vec<EtwSecurityEvent> {
        self.events.iter().rev().take(limit).cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    pub fn syscall_anomalies(&self) -> u64 {
        self.syscall_anomalies
    }
}

fn generate_random_etw_session_name() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let mix = nanos ^ ((std::process::id() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    format!("etw_telemetry_{mix:012x}")
}

/// Low-overhead kernel-backed ETW sensor with async Tokio ingestion and graceful non-admin fallback.
pub struct EtwTelemetryMonitor {
    session_name: String,
    running: Arc<AtomicBool>,
    ring: Arc<Mutex<BoundedEtwRing>>,
    providers_enabled: Arc<Mutex<Vec<String>>>,
    mode: Arc<Mutex<String>>,
    worker_handle: Option<std::thread::JoinHandle<()>>,
}

impl EtwTelemetryMonitor {
    pub fn new() -> Self {
        Self {
            session_name: generate_random_etw_session_name(),
            running: Arc::new(AtomicBool::new(false)),
            ring: Arc::new(Mutex::new(BoundedEtwRing::new(ETW_RING_CAPACITY))),
            providers_enabled: Arc::new(Mutex::new(Vec::new())),
            mode: Arc::new(Mutex::new("Initialized".into())),
            worker_handle: None,
        }
    }

    /// Starts real-time ETW kernel trace session (or degrades cleanly to UserModeTelemetry if unprivileged).
    pub fn start(&mut self) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }

        let session_name = self.session_name.clone();
        let running = Arc::clone(&self.running);
        let ring = Arc::clone(&self.ring);
        let providers_enabled = Arc::clone(&self.providers_enabled);
        let mode = Arc::clone(&self.mode);

        let handle = std::thread::Builder::new()
            .name("etw-sensor".into())
            .spawn(move || {
                #[cfg(target_os = "windows")]
                {
                    Self::run_windows_etw_session(
                        &session_name,
                        &running,
                        &ring,
                        &providers_enabled,
                        &mode,
                    );
                }
                #[cfg(not(target_os = "windows"))]
                {
                    let _ = (&session_name, &ring, &providers_enabled);
                    if let Ok(mut m) = mode.lock() {
                        *m = "UserModeTelemetry (Non-Windows)".into();
                    }
                    while running.load(Ordering::Relaxed) {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                    }
                }
            })
            .ok();

        self.worker_handle = handle;
    }

    #[cfg(target_os = "windows")]
    fn run_windows_etw_session(
        session_name: &str,
        running: &Arc<AtomicBool>,
        ring: &Arc<Mutex<BoundedEtwRing>>,
        providers_enabled: &Arc<Mutex<Vec<String>>>,
        mode: &Arc<Mutex<String>>,
    ) {
        use windows_sys::core::GUID;
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Diagnostics::Etw::{
            CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
            CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
            EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
            EVENT_TRACE_REAL_TIME_MODE, PROCESS_TRACE_MODE_EVENT_RECORD,
            PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION,
        };

        #[inline]
        fn guid_to_u128(g: &GUID) -> u128 {
            ((g.data1 as u128) << 96)
                | ((g.data2 as u128) << 80)
                | ((g.data3 as u128) << 64)
                | (u64::from_be_bytes(g.data4) as u128)
        }

        // Allocate single buffer holding EVENT_TRACE_PROPERTIES + wide session name
        let name_wide: Vec<u16> = session_name.encode_utf16().chain(std::iter::once(0)).collect();
        let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + name_wide.len() * 2 + 64;
        let mut props_buf = vec![0u8; props_size];

        let props_ptr = props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        unsafe {
            (*props_ptr).Wnode.BufferSize = props_size as u32;
            (*props_ptr).Wnode.Flags = 0x0002_0000; // WNODE_FLAG_TRACED_GUID
            (*props_ptr).Wnode.ClientContext = 1; // QPC clock
            (*props_ptr).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*props_ptr).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
            (*props_ptr).BufferSize = 64; // 64 KB low-RAM ETW buffers
            (*props_ptr).MinimumBuffers = 2;
            (*props_ptr).MaximumBuffers = 8;
        }

        let mut trace_handle = CONTROLTRACE_HANDLE { Value: 0 };
        let start_status = unsafe { StartTraceW(&mut trace_handle, name_wide.as_ptr(), props_ptr) };

        if start_status != ERROR_SUCCESS {
            if let Ok(mut m) = mode.lock() {
                *m = format!("UserModeTelemetry (ETW requires elevation, code {start_status})");
            }
            // Keep sensor idle with zero busy-wait while user-mode sweeps feed events
            while running.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            return;
        }

        // Enable kernel-backed providers
        let providers: [(&str, GUID); 5] = [
            (
                PROVIDER_KERNEL_PROCESS,
                GUID::from_u128(0x22FB2CD6_0E7B_422B_A0C7_2FAD1FD0E716),
            ),
            (
                PROVIDER_KERNEL_FILE,
                GUID::from_u128(0xEDD08927_9CC4_4E65_B970_C2560FB5C289),
            ),
            (
                PROVIDER_KERNEL_NETWORK,
                GUID::from_u128(0x7DD42A49_5329_4832_8DFD_43D979153A88),
            ),
            (
                PROVIDER_KERNEL_AUDIT_API,
                GUID::from_u128(0xE02A841C_75A3_4FA7_AFC8_AE09CF9B7F23),
            ),
            (
                PROVIDER_THREAT_INTEL,
                GUID::from_u128(0xF4E1897C_BB5D_5668_F1D8_040F4D8DD344),
            ),
        ];

        let mut active_names = Vec::new();
        for (pname, guid) in providers {
            let st = unsafe {
                EnableTraceEx2(
                    trace_handle,
                    &guid,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    0xFFFF_FFFF_FFFF_FFFF,
                    0,
                    0,
                    std::ptr::null(),
                )
            };
            if st == ERROR_SUCCESS {
                active_names.push(pname.to_string());
            }
        }
        if let Ok(mut p) = providers_enabled.lock() {
            *p = active_names;
        }
        if let Ok(mut m) = mode.lock() {
            *m = "KernelETWActive".into();
        }

        // Bounded async Tokio channel with backpressure to decouple ProcessTrace callback from ring lock
        let (tx, mut rx) = tokio::sync::mpsc::channel::<EtwSecurityEvent>(1024);
        let ring_ingest = Arc::clone(ring);
        let running_ingest = Arc::clone(running);
        let rt_handle = std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
            {
                rt.block_on(async move {
                    while running_ingest.load(Ordering::Relaxed) {
                        match tokio::time::timeout(
                            std::time::Duration::from_millis(250),
                            rx.recv(),
                        )
                        .await
                        {
                            Ok(Some(ev)) => {
                                if let Ok(mut guard) = ring_ingest.lock() {
                                    guard.push(ev);
                                }
                            }
                            Ok(None) => break,
                            Err(_) => {}
                        }
                    }
                });
            }
        });

        struct TraceCtx {
            tx: tokio::sync::mpsc::Sender<EtwSecurityEvent>,
            running: Arc<AtomicBool>,
        }

        unsafe extern "system" fn event_callback(event_record: *mut EVENT_RECORD) {
            if event_record.is_null() {
                return;
            }
            let rec = &*event_record;
            let ctx_ptr = rec.UserContext as *const TraceCtx;
            if ctx_ptr.is_null() {
                return;
            }
            let ctx = &*ctx_ptr;
            if !ctx.running.load(Ordering::Relaxed) {
                return;
            }
            let pid = rec.EventHeader.ProcessId;
            let provider_u128 = guid_to_u128(&rec.EventHeader.ProviderId);
            let (provider, category) = match provider_u128 {
                0x22FB2CD6_0E7B_422B_A0C7_2FAD1FD0E716 => (
                    PROVIDER_KERNEL_PROCESS.to_string(),
                    EtwEventCategory::ProcessStart,
                ),
                0xEDD08927_9CC4_4E65_B970_C2560FB5C289 => (
                    PROVIDER_KERNEL_FILE.to_string(),
                    EtwEventCategory::FileWrite,
                ),
                0x7DD42A49_5329_4832_8DFD_43D979153A88 => (
                    PROVIDER_KERNEL_NETWORK.to_string(),
                    EtwEventCategory::NetworkConnect,
                ),
                0xE02A841C_75A3_4FA7_AFC8_AE09CF9B7F23 => (
                    PROVIDER_KERNEL_AUDIT_API.to_string(),
                    EtwEventCategory::MemoryProtectOrAlloc,
                ),
                _ => (
                    PROVIDER_THREAT_INTEL.to_string(),
                    EtwEventCategory::MemoryProtectOrAlloc,
                ),
            };

            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            let _ = ctx.tx.try_send(EtwSecurityEvent {
                timestamp_secs: ts,
                pid,
                provider,
                category,
                return_address: None,
                detail: format!("ETW EventId={} Opcode={}", rec.EventHeader.EventDescriptor.Id, rec.EventHeader.EventDescriptor.Opcode),
            });
        }

        let ctx_box = Box::new(TraceCtx {
            tx,
            running: Arc::clone(running),
        });
        let ctx_raw = Box::into_raw(ctx_box);

        let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
        let mut name_mut = name_wide.clone();
        logfile.LoggerName = name_mut.as_mut_ptr();
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(event_callback);
        logfile.Context = ctx_raw as *mut _;

        let open_handle = unsafe { OpenTraceW(&mut logfile) };
        if open_handle.Value != u64::MAX {
            let handles = [open_handle];
            unsafe {
                let _ = ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null());
                CloseTrace(open_handle);
            }
        }

        unsafe {
            let _ = ControlTraceW(trace_handle, std::ptr::null(), props_ptr, EVENT_TRACE_CONTROL_STOP);
            drop(Box::from_raw(ctx_raw));
        }
        let _ = rt_handle.join();
    }

    pub fn push_telemetry_event(&self, event: EtwSecurityEvent) {
        if let Ok(mut guard) = self.ring.lock() {
            guard.push(event);
        }
    }

    pub fn status(&self) -> EtwSensorStatus {
        let (buffered_events, dropped_events, syscall_anomalies) = self
            .ring
            .lock()
            .map(|r| (r.len(), r.dropped_count(), r.syscall_anomalies()))
            .unwrap_or((0, 0, 0));
        let providers_enabled = self
            .providers_enabled
            .lock()
            .map(|p| p.clone())
            .unwrap_or_default();
        let mode = self
            .mode
            .lock()
            .map(|m| m.clone())
            .unwrap_or_else(|_| "Unknown".into());

        EtwSensorStatus {
            active: self.running.load(Ordering::Relaxed),
            mode,
            session_name: self.session_name.clone(),
            providers_enabled,
            buffered_events,
            dropped_events,
            syscall_anomalies,
        }
    }

    pub fn recent_events(&self, limit: usize) -> Vec<EtwSecurityEvent> {
        self.ring.lock().map(|r| r.recent(limit)).unwrap_or_default()
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(handle) = self.worker_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Default for EtwTelemetryMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for EtwTelemetryMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_direct_syscall_unbacked_origin_detection() {
        let modules = vec![
            LoadedModuleRange {
                name: "C:\\Windows\\System32\\ntdll.dll".into(),
                base_addr: 0x7FF8_1000_0000,
                size: 0x0020_0000,
            },
            LoadedModuleRange {
                name: "C:\\Windows\\System32\\KERNELBASE.dll".into(),
                base_addr: 0x7FF8_2000_0000,
                size: 0x0030_0000,
            },
        ];

        // Legitimate call from inside ntdll.dll
        assert!(detect_unbacked_syscall_origin(0x7FF8_1005_1234, &modules).is_none());

        // Direct syscall executed from unbacked shellcode heap page (0x0000_01A0_0000_1200)
        let anomaly = detect_unbacked_syscall_origin(0x0000_01A0_0000_1200, &modules);
        assert!(anomaly.is_some());
        assert!(anomaly.unwrap().contains("Direct syscall"));
    }

    #[test]
    fn test_bounded_etw_ring_memory_cap() {
        let mut ring = BoundedEtwRing::new(128);
        for i in 0..500u64 {
            ring.push(EtwSecurityEvent {
                timestamp_secs: i,
                pid: (i % 10) as u32,
                provider: PROVIDER_KERNEL_PROCESS.into(),
                category: EtwEventCategory::ProcessStart,
                return_address: None,
                detail: format!("ev-{i}"),
            });
        }
        assert_eq!(ring.len(), 128);
        assert_eq!(ring.dropped_count(), 372);
    }
}
