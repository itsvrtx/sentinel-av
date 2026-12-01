use nom::bytes::complete::{tag, take};
use nom::number::complete::{le_u16, le_u32};
use nom::IResult;
use serde::{Deserialize, Serialize};

pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
pub const ENTROPY_PACKED_THRESHOLD: f64 = 7.2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeSectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
    pub entropy: f64,
    pub is_rwx: bool,
    pub has_size_mismatch: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeAnomalyReport {
    pub is_pe: bool,
    pub is_64bit: bool,
    pub entry_point_rva: u32,
    pub size_of_image: u32,
    pub overall_entropy: f64,
    pub has_authenticode_dir: bool,
    pub import_count: usize,
    pub imports: Vec<(String, String)>,
    pub sections: Vec<PeSectionInfo>,
    pub rwx_sections: Vec<String>,
    pub high_entropy_sections: Vec<String>,
    pub size_mismatch_sections: Vec<String>,
    pub has_stripped_imports: bool,
    pub has_upx_markers: bool,
    pub overlay_offset: Option<usize>,
}

/// Computes Shannon entropy in [0.0, 8.0] over any byte slice.
pub fn compute_shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn parse_dos_lfanew(input: &[u8]) -> IResult<&[u8], u32> {
    let (rest, _) = tag(&b"MZ"[..])(input)?;
    let (rest, _) = take(0x3Ausize)(rest)?;
    le_u32(rest)
}

fn parse_coff_header(input: &[u8]) -> IResult<&[u8], (u16, u16)> {
    let (rest, _) = tag(&b"PE\0\0"[..])(input)?;
    let (rest, _machine) = le_u16(rest)?;
    let (rest, num_sections) = le_u16(rest)?;
    let (rest, _) = take(12usize)(rest)?; // TimeDateStamp, PointerToSymbolTable, NumberOfSymbols
    let (rest, opt_size) = le_u16(rest)?;
    let (rest, _characteristics) = le_u16(rest)?;
    Ok((rest, (num_sections, opt_size)))
}

fn parse_section_header(input: &[u8]) -> IResult<&[u8], PeSectionInfo> {
    let (rest, raw_name) = take(8usize)(input)?;
    let (rest, virtual_size) = le_u32(rest)?;
    let (rest, virtual_address) = le_u32(rest)?;
    let (rest, raw_size) = le_u32(rest)?;
    let (rest, raw_offset) = le_u32(rest)?;
    let (rest, _) = take(12usize)(rest)?; // relocs, linenumbers, counts
    let (rest, characteristics) = le_u32(rest)?;

    let name = raw_name
        .split(|&b| b == 0)
        .next()
        .map(|s| String::from_utf8_lossy(s).to_string())
        .unwrap_or_default();

    let is_rwx = (characteristics & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE))
        == (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE);
    let has_size_mismatch = (raw_size == 0 && virtual_size >= 4096)
        || (raw_size > 0 && virtual_size > raw_size.saturating_mul(4));

    Ok((
        rest,
        PeSectionInfo {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_offset,
            characteristics,
            entropy: 0.0,
            is_rwx,
            has_size_mismatch,
        },
    ))
}

fn rva_to_offset(rva: u32, sections: &[PeSectionInfo]) -> Option<usize> {
    for sec in sections {
        let span = sec.virtual_size.max(sec.raw_size);
        if rva >= sec.virtual_address && rva < sec.virtual_address.saturating_add(span) {
            let delta = rva - sec.virtual_address;
            if delta < sec.raw_size {
                return Some(sec.raw_offset.saturating_add(delta) as usize);
            }
        }
    }
    None
}

fn read_c_string(data: &[u8], offset: usize, max_len: usize) -> Option<String> {
    if offset >= data.len() {
        return None;
    }
    let slice = &data[offset..data.len().min(offset + max_len)];
    let end = slice.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&slice[..end]).to_string())
}

fn parse_imports(data: &[u8], import_rva: u32, is_64bit: bool, sections: &[PeSectionInfo]) -> Vec<(String, String)> {
    let mut imports = Vec::new();
    if import_rva == 0 {
        return imports;
    }
    let Some(mut desc_off) = rva_to_offset(import_rva, sections) else {
        return imports;
    };

    // Guard against corrupted/malicious descriptor loops
    for _ in 0..128 {
        if desc_off + 20 > data.len() {
            break;
        }
        let oft = u32::from_le_bytes(data[desc_off..desc_off + 4].try_into().unwrap_or([0; 4]));
        let name_rva = u32::from_le_bytes(data[desc_off + 12..desc_off + 16].try_into().unwrap_or([0; 4]));
        let ft = u32::from_le_bytes(data[desc_off + 16..desc_off + 20].try_into().unwrap_or([0; 4]));
        desc_off += 20;

        if oft == 0 && name_rva == 0 && ft == 0 {
            break;
        }
        let Some(dll_off) = rva_to_offset(name_rva, sections) else {
            continue;
        };
        let Some(dll_name) = read_c_string(data, dll_off, 128) else {
            continue;
        };
        let thunk_rva = if oft != 0 { oft } else { ft };
        let Some(mut thunk_off) = rva_to_offset(thunk_rva, sections) else {
            continue;
        };

        let entry_size = if is_64bit { 8 } else { 4 };
        for _ in 0..1024 {
            if thunk_off + entry_size > data.len() {
                break;
            }
            let raw_val = if is_64bit {
                u64::from_le_bytes(data[thunk_off..thunk_off + 8].try_into().unwrap_or([0; 8]))
            } else {
                u32::from_le_bytes(data[thunk_off..thunk_off + 4].try_into().unwrap_or([0; 4])) as u64
            };
            thunk_off += entry_size;
            if raw_val == 0 {
                break;
            }

            let ordinal_flag = if is_64bit { 1u64 << 63 } else { 1u64 << 31 };
            if (raw_val & ordinal_flag) != 0 {
                let ord = (raw_val & 0xFFFF) as u16;
                imports.push((dll_name.clone(), format!("ord{ord}")));
            } else {
                let hint_rva = (raw_val & 0x7FFF_FFFF) as u32;
                if let Some(hint_off) = rva_to_offset(hint_rva, sections) {
                    if let Some(fn_name) = read_c_string(data, hint_off + 2, 128) {
                        if !fn_name.is_empty() {
                            imports.push((dll_name.clone(), fn_name));
                        }
                    }
                }
            }
        }
    }
    imports
}

/// Zero-copy nom PE32/PE32+ analyzer extracting structural anomalies and import sequences.
pub fn analyze_pe_bytes(data: &[u8]) -> Option<PeAnomalyReport> {
    let (_, e_lfanew) = parse_dos_lfanew(data).ok()?;
    let pe_off = e_lfanew as usize;
    if pe_off >= data.len() || pe_off > 1024 * 1024 {
        return None;
    }

    let (opt_and_sections, (num_sections, opt_size)) = parse_coff_header(&data[pe_off..]).ok()?;
    if opt_size < 20 || opt_and_sections.len() < opt_size as usize {
        return None;
    }

    let opt = &opt_and_sections[..opt_size as usize];
    let magic = u16::from_le_bytes([opt[0], opt[1]]);
    let is_64bit = match magic {
        0x10B => false,
        0x20B => true,
        _ => return None,
    };

    let entry_point_rva = if opt.len() >= 20 {
        u32::from_le_bytes(opt[16..20].try_into().unwrap_or([0; 4]))
    } else {
        0
    };
    let size_of_image = if opt.len() >= 60 {
        u32::from_le_bytes(opt[56..60].try_into().unwrap_or([0; 4]))
    } else {
        0
    };

    let dd_offset = if is_64bit { 112 } else { 96 };
    let num_rva_offset = if is_64bit { 108 } else { 92 };
    let num_dd = if opt.len() >= num_rva_offset + 4 {
        u32::from_le_bytes(opt[num_rva_offset..num_rva_offset + 4].try_into().unwrap_or([0; 4])).min(16) as usize
    } else {
        0
    };

    let mut import_rva = 0u32;
    let mut import_size = 0u32;
    let mut has_authenticode_dir = false;

    if num_dd > 1 && opt.len() >= dd_offset + 16 {
        import_rva = u32::from_le_bytes(opt[dd_offset + 8..dd_offset + 12].try_into().unwrap_or([0; 4]));
        import_size = u32::from_le_bytes(opt[dd_offset + 12..dd_offset + 16].try_into().unwrap_or([0; 4]));
    }
    if num_dd > 4 && opt.len() >= dd_offset + 40 {
        let cert_off = u32::from_le_bytes(opt[dd_offset + 32..dd_offset + 36].try_into().unwrap_or([0; 4]));
        let cert_sz = u32::from_le_bytes(opt[dd_offset + 36..dd_offset + 40].try_into().unwrap_or([0; 4]));
        has_authenticode_dir = cert_off > 0 && cert_sz > 0;
    }

    let mut sec_cursor = &opt_and_sections[opt_size as usize..];
    let mut sections = Vec::with_capacity((num_sections as usize).min(64));
    let mut rwx_sections = Vec::new();
    let mut high_entropy_sections = Vec::new();
    let mut size_mismatch_sections = Vec::new();
    let mut has_upx_markers = false;
    let mut max_raw_end = 0usize;

    for _ in 0..num_sections.min(64) {
        let Ok((next, mut sec)) = parse_section_header(sec_cursor) else {
            break;
        };
        sec_cursor = next;

        let raw_start = sec.raw_offset as usize;
        let raw_end = raw_start.saturating_add(sec.raw_size as usize).min(data.len());
        if raw_start < raw_end {
            sec.entropy = compute_shannon_entropy(&data[raw_start..raw_end]);
            max_raw_end = max_raw_end.max(raw_end);
        }

        if sec.name.starts_with("UPX") {
            has_upx_markers = true;
        }
        if sec.is_rwx {
            rwx_sections.push(sec.name.clone());
        }
        if sec.entropy > ENTROPY_PACKED_THRESHOLD {
            high_entropy_sections.push(sec.name.clone());
        }
        if sec.has_size_mismatch {
            size_mismatch_sections.push(sec.name.clone());
        }
        sections.push(sec);
    }

    if data.windows(4).take(4096).any(|w| w == b"UPX!") {
        has_upx_markers = true;
    }

    let imports = parse_imports(data, import_rva, is_64bit, &sections);
    let import_count = imports.len();
    let has_stripped_imports = import_rva == 0 || import_size == 0 || import_count <= 2;
    let overall_entropy = compute_shannon_entropy(data);
    let overlay_offset = if max_raw_end > 0 && data.len() > max_raw_end + 64 {
        Some(max_raw_end)
    } else {
        None
    };

    Some(PeAnomalyReport {
        is_pe: true,
        is_64bit,
        entry_point_rva,
        size_of_image,
        overall_entropy,
        has_authenticode_dir,
        import_count,
        imports,
        sections,
        rwx_sections,
        high_entropy_sections,
        size_mismatch_sections,
        has_stripped_imports,
        has_upx_markers,
        overlay_offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn build_minimal_pe(rwx: bool, upx_name: bool, high_entropy_payload: Option<&[u8]>) -> Vec<u8> {
        let mut buf = vec![0u8; 0x400];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

        // PE header at 0x80
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // x64
        buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        buf[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes()); // opt header size

        // Optional header PE32+ at 0x98
        buf[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes());
        buf[0xA8..0xAC].copy_from_slice(&0x1000u32.to_le_bytes()); // entry point RVA
        buf[0x104..0x108].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        // Section table starts at 0x98 + 0xF0 = 0x188
        let sec_off = 0x188;
        let sec_name = if upx_name { b"UPX0\0\0\0\0" } else { b".text\0\0\0" };
        buf[sec_off..sec_off + 8].copy_from_slice(sec_name);
        let raw_size = high_entropy_payload.map(|p| p.len() as u32).unwrap_or(0x200);
        let vsize = if upx_name { raw_size.saturating_mul(6).max(0x2000) } else { raw_size };
        buf[sec_off + 8..sec_off + 12].copy_from_slice(&vsize.to_le_bytes());
        buf[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec_off + 16..sec_off + 20].copy_from_slice(&raw_size.to_le_bytes());
        buf[sec_off + 20..sec_off + 24].copy_from_slice(&0x200u32.to_le_bytes());
        let chars = if rwx {
            0xE000_0020u32
        } else {
            0x6000_0020u32
        };
        buf[sec_off + 36..sec_off + 40].copy_from_slice(&chars.to_le_bytes());

        if let Some(payload) = high_entropy_payload {
            if buf.len() < 0x200 + payload.len() {
                buf.resize(0x200 + payload.len(), 0);
            }
            buf[0x200..0x200 + payload.len()].copy_from_slice(payload);
        }
        buf
    }

    #[test]
    fn test_pe_anomaly_detection_rwx_and_mismatch() {
        let mut high_ent = Vec::with_capacity(2048);
        for i in 0..2048 {
            high_ent.push(((i * 73 + 19) % 256) as u8);
        }
        let pe = build_minimal_pe(true, true, Some(&high_ent));
        let report = analyze_pe_bytes(&pe).expect("Valid PE");
        assert!(report.is_pe);
        assert!(report.is_64bit);
        assert!(report.has_upx_markers);
        assert!(report.has_stripped_imports);
        assert_eq!(report.rwx_sections, vec!["UPX0".to_string()]);
        assert_eq!(report.high_entropy_sections, vec!["UPX0".to_string()]);
        assert_eq!(report.size_mismatch_sections, vec!["UPX0".to_string()]);
    }
}
