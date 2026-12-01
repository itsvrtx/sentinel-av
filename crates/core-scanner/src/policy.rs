use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuthenticodeInfo {
    pub is_signed: bool,
    pub trust_verified: bool,
    pub publisher: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowlistEntry {
    pub kind: String, // "publisher" | "directory" | "sha256"
    pub value: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdrPolicy {
    #[serde(default)]
    pub strict_mode: bool,
    #[serde(default)]
    pub allowlist: Vec<AllowlistEntry>,
}

impl Default for EdrPolicy {
    fn default() -> Self {
        Self {
            strict_mode: false,
            allowlist: vec![
                AllowlistEntry {
                    kind: "publisher".into(),
                    value: "Microsoft Corporation".into(),
                    note: "Signed OS & Visual Studio / MSBuild binaries".into(),
                },
                AllowlistEntry {
                    kind: "publisher".into(),
                    value: "Microsoft Windows".into(),
                    note: "Signed core Windows system executables".into(),
                },
                AllowlistEntry {
                    kind: "publisher".into(),
                    value: "Google LLC".into(),
                    note: "Signed Chrome browser binaries".into(),
                },
                AllowlistEntry {
                    kind: "publisher".into(),
                    value: "JetBrains s.r.o.".into(),
                    note: "Signed developer IDE tools".into(),
                },
                AllowlistEntry {
                    kind: "publisher".into(),
                    value: "Valve Corp.".into(),
                    note: "Signed gaming runtime / anti-cheat binaries".into(),
                },
            ],
        }
    }
}

pub fn get_default_policy_path() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local).join("SentinelAV").join("edr_policy.json")
    } else {
        PathBuf::from("edr_policy.json")
    }
}

impl EdrPolicy {
    pub fn load_from_path(path: &Path) -> Self {
        if path.exists() {
            if let Ok(raw) = fs::read_to_string(path) {
                if let Ok(policy) = serde_json::from_str::<EdrPolicy>(&raw) {
                    return policy;
                }
            }
        }
        Self::default()
    }

    pub fn save_to_path(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::write(path, json)
    }

    pub fn is_allowlisted(
        &self,
        path: Option<&Path>,
        sha256: Option<&str>,
        auth: Option<&AuthenticodeInfo>,
    ) -> bool {
        if let Some(p) = path {
            let p_lower = p.to_string_lossy().to_lowercase();
            for entry in &self.allowlist {
                if entry.kind.eq_ignore_ascii_case("directory") {
                    let dir_lower = entry.value.to_lowercase();
                    if !dir_lower.is_empty() && p_lower.starts_with(&dir_lower) {
                        return true;
                    }
                }
            }
        }

        if let Some(hash) = sha256 {
            let h_lower = hash.to_lowercase();
            for entry in &self.allowlist {
                if entry.kind.eq_ignore_ascii_case("sha256") && entry.value.to_lowercase() == h_lower {
                    return true;
                }
            }
        }

        if let Some(info) = auth {
            if info.is_signed && info.trust_verified {
                if let Some(pub_name) = &info.publisher {
                    let pub_lower = pub_name.to_lowercase();
                    for entry in &self.allowlist {
                        if entry.kind.eq_ignore_ascii_case("publisher")
                            && pub_lower.contains(&entry.value.to_lowercase())
                        {
                            return true;
                        }
                    }
                }
            }
        }

        false
    }
}

/// Inspects Authenticode digital signature and extracts publisher subject name on Windows.
pub fn inspect_authenticode_signature(path: &Path) -> AuthenticodeInfo {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::core::GUID;
        use windows_sys::Win32::Security::Cryptography::{
            CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext,
            CertGetNameStringW, CryptMsgClose, CryptMsgGetParam, CryptQueryObject,
            CERT_FIND_ANY, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO_PARAM,
            X509_ASN_ENCODING, PKCS_7_ASN_ENCODING,
        };
        use windows_sys::Win32::Security::WinTrust::{
            WinVerifyTrust, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
            WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
        };

        if !path.exists() {
            return AuthenticodeInfo::default();
        }

        let wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // 1. Verify signature trust chain via WinVerifyTrust
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: wide_path.as_ptr(),
            hFile: std::ptr::null_mut(),
            pgKnownSubject: std::ptr::null_mut(),
        };

        let mut action_guid = GUID::from_u128(0x00AAC56B_CD44_11d0_8CC2_00C04FC295EE); // WINTRUST_ACTION_GENERIC_VERIFY_V2
        let mut wtd: WINTRUST_DATA = unsafe { std::mem::zeroed() };
        wtd.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        wtd.dwUIChoice = WTD_UI_NONE;
        wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wtd.dwUnionChoice = WTD_CHOICE_FILE;
        wtd.Anonymous.pFile = &mut file_info;
        wtd.dwStateAction = WTD_STATEACTION_VERIFY;

        let trust_status = unsafe {
            WinVerifyTrust(
                std::ptr::null_mut(),
                &mut action_guid,
                &mut wtd as *mut _ as *mut _,
            )
        };
        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe {
            let _ = WinVerifyTrust(
                std::ptr::null_mut(),
                &mut action_guid,
                &mut wtd as *mut _ as *mut _,
            );
        }

        let trust_verified = trust_status == 0;

        // 2. Extract signer certificate subject via CryptQueryObject
        let mut encoding = 0u32;
        let mut content_type = 0u32;
        let mut format_type = 0u32;
        let mut h_store = std::ptr::null_mut();
        let mut h_msg = std::ptr::null_mut();

        let q_ok = unsafe {
            CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                wide_path.as_ptr() as *const _,
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                &mut encoding,
                &mut content_type,
                &mut format_type,
                &mut h_store,
                &mut h_msg,
                std::ptr::null_mut(),
            )
        };

        let mut publisher = None;
        let is_signed = q_ok != 0;

        if is_signed && !h_store.is_null() {
            let cert_ctx = unsafe {
                CertFindCertificateInStore(
                    h_store,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    0,
                    CERT_FIND_ANY,
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if !cert_ctx.is_null() {
                let mut name_buf = [0u16; 256];
                let n = unsafe {
                    CertGetNameStringW(
                        cert_ctx,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        std::ptr::null(),
                        name_buf.as_mut_ptr(),
                        name_buf.len() as u32,
                    )
                };
                if n > 1 {
                    publisher = Some(String::from_utf16_lossy(&name_buf[..(n as usize - 1)]));
                }
                unsafe { CertFreeCertificateContext(cert_ctx) };
            }
        }

        if !h_msg.is_null() {
            let mut sz = 0u32;
            let _ = unsafe { CryptMsgGetParam(h_msg, CMSG_SIGNER_INFO_PARAM, 0, std::ptr::null_mut(), &mut sz) };
            unsafe { CryptMsgClose(h_msg) };
        }
        if !h_store.is_null() {
            unsafe { CertCloseStore(h_store, 0) };
        }

        return AuthenticodeInfo {
            is_signed,
            trust_verified,
            publisher,
        };
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
        AuthenticodeInfo::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_allowlist_policy_matching() {
        let mut policy = EdrPolicy::default();
        policy.allowlist.push(AllowlistEntry {
            kind: "directory".into(),
            value: "C:\\Dev\\TrustedBuilds".into(),
            note: "Local developer workspace".into(),
        });
        policy.allowlist.push(AllowlistEntry {
            kind: "sha256".into(),
            value: "abcd1234".into(),
            note: "Known internal tool".into(),
        });

        let signed_ms = AuthenticodeInfo {
            is_signed: true,
            trust_verified: true,
            publisher: Some("Microsoft Corporation".into()),
        };

        assert!(policy.is_allowlisted(None, None, Some(&signed_ms)));
        assert!(policy.is_allowlisted(Some(Path::new("C:\\Dev\\TrustedBuilds\\app.exe")), None, None));
        assert!(policy.is_allowlisted(None, Some("ABCD1234"), None));
        assert!(!policy.is_allowlisted(Some(Path::new("C:\\Users\\Public\\evil.exe")), Some("deadbeef"), None));
    }
}
