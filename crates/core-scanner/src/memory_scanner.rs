use crate::matcher;
use crate::pe_inspector;
use std::io;
use std::path::Path;
use yara_x::Rules;

const MAX_REGION_SCAN_BYTES: usize = 1024 * 1024; // 1 MB per region
const MAX_TOTAL_PROCESS_SCAN_BYTES: usize = 8 * 1024 * 1024; // 8 MB per sweep

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryFinding {
    pub offset: usize,
    pub region_base: usize,
    pub is_unbacked_rwx: bool,
    pub matched_rule: Option<String>,
    pub description: String,
}

/// Scans a raw memory buffer for injected PE headers, shellcode prologues, and optional YARA-X rules.
pub fn scan_memory_buffer_with_rules(buffer: &[u8], rules: Option<&Rules>) -> Vec<MemoryFinding> {
    let mut findings = Vec::new();

    // 1. Injected unbacked PE header in memory (MZ header with valid PE\0\0 signature)
    for (i, window) in buffer.windows(2).enumerate() {
        if window == b"MZ" && i + 0x40 <= buffer.len() {
            let e_lfanew = u32::from_le_bytes([
                buffer[i + 0x3C],
                buffer[i + 0x3D],
                buffer[i + 0x3E],
                buffer[i + 0x3F],
            ]) as usize;
            if e_lfanew < 4096
                && i + e_lfanew + 4 <= buffer.len()
                && &buffer[i + e_lfanew..i + e_lfanew + 4] == b"PE\0\0"
            {
                findings.push(MemoryFinding {
                    offset: i,
                    region_base: 0,
                    is_unbacked_rwx: true,
                    matched_rule: Some("InMemory_Reflective_PE".into()),
                    description: "Unbacked PE executable image detected in private memory".into(),
                });
                break;
            }
        }
    }

    // 2. Common x64/x86 shellcode prologues (Cobalt Strike / Metasploit / Sliver egg)
    for (i, window) in buffer.windows(4).enumerate() {
        if window == b"\xFC\x48\x83\xE4" || window[..2] == [0xFC, 0xE8] {
            findings.push(MemoryFinding {
                offset: i,
                region_base: 0,
                is_unbacked_rwx: true,
                matched_rule: Some("InMemory_Shellcode_Prologue".into()),
                description: "Shellcode prologue detected in executable memory page".into(),
            });
            break;
        }
    }

    // 3. Direct YARA-X in-memory buffer scan
    if let Some(compiled_rules) = rules {
        for rule_id in matcher::scan_bytes_with_rules(compiled_rules, buffer) {
            findings.push(MemoryFinding {
                offset: 0,
                region_base: 0,
                is_unbacked_rwx: true,
                matched_rule: Some(rule_id.clone()),
                description: format!("YARA-X in-memory match: {rule_id}"),
            });
        }
    }

    findings
}

/// Backward-compatible wrapper without compiled YARA-X rules.
pub fn scan_memory_buffer(buffer: &[u8]) -> Vec<MemoryFinding> {
    scan_memory_buffer_with_rules(buffer, None)
}

/// Compares disk PE entry-point RVA and code bytes against in-memory image bytes to detect Process Hollowing.
pub fn detect_hollowed_image_divergence(disk_pe: &[u8], mem_pe: &[u8]) -> Option<String> {
    let disk_info = pe_inspector::analyze_pe_bytes(disk_pe)?;
    let mem_info = pe_inspector::analyze_pe_bytes(mem_pe)?;

    if disk_info.entry_point_rva != mem_info.entry_point_rva {
        return Some(format!(
            "Process Hollowing: in-memory entry point RVA (0x{:X}) diverges from disk PE (0x{:X})",
            mem_info.entry_point_rva, disk_info.entry_point_rva
        ));
    }

    if disk_info.size_of_image != mem_info.size_of_image {
        return Some(format!(
            "Process Tampering: in-memory SizeOfImage (0x{:X}) diverges from disk PE (0x{:X})",
            mem_info.size_of_image, disk_info.size_of_image
        ));
    }

    // Compare first 32 bytes of entry point section if present in both buffers
    if let (Some(d_sec), Some(m_sec)) = (
        disk_info.sections.iter().find(|s| {
            disk_info.entry_point_rva >= s.virtual_address
                && disk_info.entry_point_rva < s.virtual_address.saturating_add(s.virtual_size.max(s.raw_size))
        }),
        mem_info.sections.iter().find(|s| {
            mem_info.entry_point_rva >= s.virtual_address
                && mem_info.entry_point_rva < s.virtual_address.saturating_add(s.virtual_size.max(s.raw_size))
        }),
    ) {
        let d_off = (d_sec.raw_offset + (disk_info.entry_point_rva - d_sec.virtual_address)) as usize;
        let m_off = (m_sec.raw_offset + (mem_info.entry_point_rva - m_sec.virtual_address)) as usize;
        if d_off + 32 <= disk_pe.len() && m_off + 32 <= mem_pe.len() {
            if disk_pe[d_off..d_off + 32] != mem_pe[m_off..m_off + 32] {
                return Some("Process Hollowing: entry point opcodes in memory diverge from disk PE".into());
            }
        }
    }

    None
}

/// Scans private unbacked executable virtual memory regions of a running process (Windows `VirtualQueryEx` + `ReadProcessMemory`).
pub fn scan_process_memory_with_rules(pid: u32, rules: Option<&Rules>) -> io::Result<Vec<MemoryFinding>> {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows_sys::Win32::System::Memory::{
            VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE,
            PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
        };
        use windows_sys::Win32::System::ProcessStatus::K32GetMappedFileNameW;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
        };

        let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
        if handle.is_null() {
            return Ok(Vec::new());
        }

        let mut findings = Vec::new();
        let mut addr: usize = 0;
        let mut total_bytes_read: usize = 0;
        let mut reuse_buf = Vec::new();
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let mbi_size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();

        loop {
            let ret = unsafe { VirtualQueryEx(handle, addr as *const c_void, &mut mbi, mbi_size) };
            if ret == 0 {
                break;
            }

            let is_exec = matches!(
                mbi.Protect,
                PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
            );

            if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && is_exec && mbi.RegionSize > 0 {
                // Verify region is genuinely unbacked (no mapped file on disk)
                let mut name_buf = [0u16; 260];
                let mapped_len = unsafe {
                    K32GetMappedFileNameW(
                        handle,
                        mbi.BaseAddress,
                        name_buf.as_mut_ptr(),
                        name_buf.len() as u32,
                    )
                };

                if mapped_len == 0 {
                    let to_read = mbi
                        .RegionSize
                        .min(MAX_REGION_SCAN_BYTES)
                        .min(MAX_TOTAL_PROCESS_SCAN_BYTES.saturating_sub(total_bytes_read));

                    if to_read > 0 {
                        reuse_buf.resize(to_read, 0);
                        let mut bytes_read = 0usize;
                        let ok = unsafe {
                            ReadProcessMemory(
                                handle,
                                mbi.BaseAddress,
                                reuse_buf.as_mut_ptr() as *mut c_void,
                                to_read,
                                &mut bytes_read,
                            )
                        };
                        if ok != 0 && bytes_read > 0 {
                            total_bytes_read += bytes_read;
                            let mut region_findings =
                                scan_memory_buffer_with_rules(&reuse_buf[..bytes_read], rules);
                            for f in &mut region_findings {
                                f.region_base = mbi.BaseAddress as usize;
                            }
                            if region_findings.is_empty()
                                && (mbi.Protect == PAGE_EXECUTE_READWRITE)
                                && bytes_read >= 4096
                            {
                                region_findings.push(MemoryFinding {
                                    offset: 0,
                                    region_base: mbi.BaseAddress as usize,
                                    is_unbacked_rwx: true,
                                    matched_rule: None,
                                    description: format!(
                                        "Unbacked private PAGE_EXECUTE_READWRITE region ({} KB) at 0x{:X}",
                                        bytes_read / 1024,
                                        mbi.BaseAddress as usize
                                    ),
                                });
                            }
                            findings.extend(region_findings);
                        }
                    }
                }
            }

            let next_addr = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            if next_addr <= addr || total_bytes_read >= MAX_TOTAL_PROCESS_SCAN_BYTES {
                break;
            }
            addr = next_addr;
        }

        unsafe { CloseHandle(handle) };
        return Ok(findings);
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (pid, rules);
        Ok(Vec::new())
    }
}

/// Inspects a running process main module header against its disk executable for Process Hollowing.
pub fn check_process_hollowing(pid: u32, disk_exe_path: &Path) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::{CloseHandle, HMODULE};
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows_sys::Win32::System::ProcessStatus::K32EnumProcessModules;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
        };

        let disk_bytes = std::fs::read(disk_exe_path).ok()?;
        if disk_bytes.len() > 32 * 1024 * 1024 {
            return None;
        }

        let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
        if handle.is_null() {
            return None;
        }

        let mut modules: [HMODULE; 1] = [std::ptr::null_mut()];
        let mut needed = 0u32;
        let ok = unsafe {
            K32EnumProcessModules(
                handle,
                modules.as_mut_ptr(),
                std::mem::size_of::<HMODULE>() as u32,
                &mut needed,
            )
        };
        if ok == 0 || modules[0].is_null() {
            unsafe { CloseHandle(handle) };
            return None;
        }

        let mut mem_hdr = vec![0u8; 4096];
        let mut bytes_read = 0usize;
        let read_ok = unsafe {
            ReadProcessMemory(
                handle,
                modules[0] as *const c_void,
                mem_hdr.as_mut_ptr() as *mut c_void,
                mem_hdr.len(),
                &mut bytes_read,
            )
        };
        unsafe { CloseHandle(handle) };

        if read_ok == 0 || bytes_read < 512 {
            return None;
        }
        mem_hdr.truncate(bytes_read);

        let disk_pe = pe_inspector::analyze_pe_bytes(&disk_bytes)?;
        let mem_pe = pe_inspector::analyze_pe_bytes(&mem_hdr)?;
        if disk_pe.entry_point_rva != mem_pe.entry_point_rva {
            return Some(format!(
                "Process Hollowing: in-memory entry point RVA (0x{:X}) diverges from disk PE (0x{:X})",
                mem_pe.entry_point_rva, disk_pe.entry_point_rva
            ));
        }
        if disk_pe.size_of_image != mem_pe.size_of_image {
            return Some(format!(
                "Process Tampering: in-memory SizeOfImage (0x{:X}) diverges from disk PE (0x{:X})",
                mem_pe.size_of_image, disk_pe.size_of_image
            ));
        }
        None
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (pid, disk_exe_path);
        None
    }
}

pub fn scan_process_memory_targeted(pid: u32) -> io::Result<Vec<MemoryFinding>> {
    scan_process_memory_with_rules(pid, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_minimal_pe() -> Vec<u8> {
        let mut buf = vec![0u8; 0x400];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        buf[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        buf[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes());
        buf[0xA8..0xAC].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[0x188..0x190].copy_from_slice(b".text\0\0\0");
        buf[0x190..0x194].copy_from_slice(&0x200u32.to_le_bytes());
        buf[0x194..0x198].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[0x198..0x19C].copy_from_slice(&0x200u32.to_le_bytes());
        buf[0x19C..0x1A0].copy_from_slice(&0x200u32.to_le_bytes());
        buf[0x1AC..0x1B0].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        buf
    }

    #[test]
    fn test_memory_buffer_pe_injection_detection() {
        let mut mock_memory = vec![0u8; 1024];
        mock_memory[128] = b'M';
        mock_memory[129] = b'Z';
        mock_memory[128 + 0x3C] = 0x40;
        mock_memory[128 + 0x40..128 + 0x44].copy_from_slice(b"PE\0\0");

        let findings = scan_memory_buffer(&mock_memory);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].offset, 128);
        assert!(findings[0].is_unbacked_rwx);
    }

    #[test]
    fn test_memory_buffer_shellcode_detection() {
        let mut mock_memory = vec![0x90; 256];
        mock_memory[32..36].copy_from_slice(b"\xFC\x48\x83\xE4");

        let findings = scan_memory_buffer(&mock_memory);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].offset, 32);
    }

    #[test]
    fn test_process_hollowing_divergence_heuristic() {
        let disk_pe = local_minimal_pe();
        let mut mem_pe = disk_pe.clone();
        // Modify in-memory AddressOfEntryPoint RVA (at 0x98 + 16 = 0xA8)
        mem_pe[0xA8..0xAC].copy_from_slice(&0x2400u32.to_le_bytes());

        let finding = detect_hollowed_image_divergence(&disk_pe, &mem_pe);
        assert!(finding.is_some());
        assert!(finding.unwrap().contains("Process Hollowing"));
    }
}
