//! Read and verify existing grants. This file does not install or modify them.
use super::*;
use std::{
    fs,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{Authorization::*, Cryptography::*, *},
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};
pub const HOME: &str = r"C:\Program Files\RiverTun";
pub const IMAGE: &str = r"C:\Program Files\RiverTun\RiverTun.exe";
pub const CORE: &str = r"C:\Program Files\RiverTun\verge-mihomo.exe";
pub const NAME: *const u16 = windows_sys::w!("RiverTun");
pub struct Security(pub PSECURITY_DESCRIPTOR);
impl Security {
    pub fn new(s: &str) -> Result<Self> {
        let mut d = null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(s).as_ptr(),
                SDDL_REVISION_1,
                &mut d,
                null_mut(),
            )
        };
        ensure!(ok != 0, "无法创建 Windows 访问控制表");
        Ok(Self(d))
    }
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}
impl Drop for Security {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
pub fn identity() -> Result<String> {
    let sid = current_user_sid()?;
    validate_sid(&sid)?;
    Ok(sid)
}

// User storage also supports Windows identities outside the narrower
// service grant format. This SID always comes from the process token.
pub(crate) fn current_user_sid() -> Result<String> {
    let mut raw = null_mut();
    ensure!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } != 0,
        "无法确认 Windows 身份"
    );
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut block = [0usize; 128];
    let mut size = 0;
    ensure!(
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                block.as_mut_ptr().cast(),
                std::mem::size_of_val(&block) as u32,
                &mut size,
            )
        } != 0,
        "无法读取当前账户标识"
    );
    let sid = unsafe { (*block.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut value = null_mut();
    ensure!(
        unsafe { ConvertSidToStringSidW(sid, &mut value) } != 0,
        "账户标识无效"
    );
    let text = unsafe {
        let mut n = 0;
        while n < 190 && *value.add(n) != 0 {
            n += 1
        }
        let value_text = String::from_utf16_lossy(std::slice::from_raw_parts(value, n));
        LocalFree(value.cast());
        value_text
    };
    Ok(text)
}
pub fn validate_sid(s: &str) -> Result<()> {
    ensure!(
        s.len() < 190
            && s.starts_with("S-1-5-")
            && s[6..]
                .split('-')
                .all(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
            && s != "S-1-5-18",
        "仅允许当前交互账户授权"
    );
    Ok(())
}
pub fn digest(bytes: &[u8]) -> Result<String> {
    let mut output = [0u8; 32];
    let mut alg = null_mut();
    let n = u32::try_from(bytes.len())?;
    unsafe {
        ensure!(
            BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_SHA256_ALGORITHM, null(), 0) >= 0,
            "无法初始化文件校验"
        );
        let status = BCryptHash(alg, null(), 0, bytes.as_ptr(), n, output.as_mut_ptr(), 32);
        BCryptCloseAlgorithmProvider(alg, 0);
        ensure!(status >= 0, "无法校验文件");
    }
    Ok(crate::engine::hex_32(&output))
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub owner: String,
    pub port: u16,
    pub(super) profile: String,
    pub protocol: u32,
    #[serde(default)]
    pub allow_reload: bool,
    #[serde(default)]
    pub allow_diagnostics: bool,
    #[serde(default)]
    pub allow_profiles: Vec<String>,
}
fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
impl Grant {
    pub fn read() -> Result<Self> {
        let path = Path::new(HOME).join("approval.json");
        let blob = fs::read(path)?;
        ensure!(blob.len() < 8192, "授权文件异常");
        let g: Self = serde_json::from_slice(&blob)?;
        validate_sid(&g.owner)?;
        ensure!(
            matches!(g.protocol, PROTOCOL | PROTOCOL_V2)
                && g.port >= 1024
                && is_sha256_hex(&g.profile),
            "授权失效"
        );
        if g.protocol == PROTOCOL {
            ensure!(
                !g.allow_reload && !g.allow_diagnostics && g.allow_profiles.is_empty(),
                "授权失效"
            );
        } else {
            ensure!(
                g.allow_profiles.len() <= 64
                    && g.allow_profiles.iter().all(|h| is_sha256_hex(h)),
                "授权失效"
            );
        }
        Ok(g)
    }
    pub fn caps(&self) -> ServiceCaps {
        if self.protocol == PROTOCOL_V2 {
            ServiceCaps {
                reload: self.allow_reload,
                diagnostics: self.allow_diagnostics,
                close_all: true,
                memory: true,
                flush_cache: true,
            }
        } else {
            ServiceCaps::default()
        }
    }
    pub fn accepts(&self, port: u16, yaml: &[u8]) -> bool {
        if self.port != port || yaml.is_empty() || yaml.len() > MAX_PROFILE {
            return false;
        }
        let Ok(hash) = digest(yaml) else {
            return false;
        };
        if hash.eq_ignore_ascii_case(&self.profile) {
            return true;
        }
        if self.protocol == PROTOCOL_V2 {
            if self
                .allow_profiles
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&hash))
            {
                return true;
            }
            if self.allow_reload && self.allow_profiles.is_empty() {
                return true;
            }
        }
        false
    }
}
fn reject_file_refs(v: &serde_yaml::Value) -> Result<()> {
    use serde_yaml::Value::*;
    match v {
        Mapping(m) => {
            for (key, item) in m {
                let key = key.as_str().unwrap_or_default();
                let lowered;
                let k = if key.as_bytes().iter().any(u8::is_ascii_uppercase) {
                    lowered = key.to_ascii_lowercase();
                    lowered.as_str()
                } else {
                    key
                };
                ensure!(
                    !matches!(
                        k,
                        "certificate"
                            | "private-key-file"
                            | "ca-file"
                            | "plugin-path"
                            | "script"
                            | "command"
                            | "certificate-file"
                            | "client-fingerprint-path"
                            | "client-cert"
                            | "client-key"
                            | "ca"
                            | "ssh-private-key-path"
                    ) && !(k == "private-key"
                        && item.as_str().is_some_and(|s| s.contains('\\')
                            || s.starts_with('/')
                            || s.contains(":"))),
                    "服务模式不支持外部证书、文件或脚本"
                );
                reject_file_refs(item)?
            }
        }
        Sequence(items) => {
            for item in items {
                reject_file_refs(item)?
            }
        }
        Tagged(_) => bail!("服务模式不允许自定义 YAML 标签"),
        _ => {}
    }
    Ok(())
}
pub fn validate_profile(yaml: &str) -> Result<()> {
    checked_profile(yaml).map(drop)
}

/// Always called after the grant comparison on the service path.
pub fn checked_profile(yaml: &str) -> Result<serde_yaml::Value> {
    let cfg = crate::engine::normalize(yaml)?;
    for key in ["proxy-providers", "rule-providers"] {
        if let Some(m) = cfg[key].as_mapping() {
            ensure!(
                m.values().all(|v| v["type"] == "inline"),
                "服务授权仅支持已内嵌的节点和规则"
            );
        }
    }
    reject_file_refs(&cfg)?;
    Ok(cfg)
}
