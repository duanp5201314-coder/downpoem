//! Portable clients may inspect an existing RiverTun service and request a
//! start. They never install a service or write a new authorization.
pub(super) use super::grant::*;
use super::*;
#[cfg(any(not(feature = "preview"), test))]
use crate::profiles;
#[cfg(not(feature = "preview"))]
use crate::profiles::Library;
use windows_sys::Win32::Foundation::{GetLastError, ERROR_SERVICE_DOES_NOT_EXIST};

#[cfg(feature = "preview")]
fn prepare() -> Result<Grant> {
    bail!("预览模式禁止访问实际服务授权")
}
#[cfg(not(feature = "preview"))]
fn prepare() -> Result<Grant> {
    let library = Library::load(&profiles::data_dir()?)?;
    ensure!(
        crate::bundle::bundled(&library.exe) && library.port >= 1024,
        "请使用随附的 Mihomo 内核和大于 1023 的端口"
    );
    let yaml = library.effective_yaml()?;
    validate_profile(&yaml)?;
    Ok(Grant {
        owner: identity()?,
        port: library.port,
        profile: digest(yaml.as_bytes())?,
        protocol: PROTOCOL,
        allow_reload: false,
        allow_diagnostics: false,
        allow_profiles: Vec::new(),
    })
}
pub struct Sc(pub SC_HANDLE);
impl Drop for Sc {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
impl Sc {
    fn manager() -> Result<Self> {
        let h = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        ensure!(!h.is_null(), "无法访问 Windows 服务管理器");
        Ok(Self(h))
    }
    pub fn service(permissions: u32) -> Result<Option<Self>> {
        ensure!(
            permissions == SERVICE_QUERY_STATUS
                || permissions == (SERVICE_START | SERVICE_QUERY_STATUS),
            "便携版只允许查询或启动已有服务"
        );
        let scm = Self::manager()?;
        let handle = unsafe { OpenServiceW(scm.0, NAME, permissions) };
        if handle.is_null() {
            let code = unsafe { GetLastError() };
            if code == ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(None);
            }
            bail!("账户无权使用 RiverTun 服务（{code}）");
        }
        Ok(Some(Self(handle)))
    }
    pub fn status(&self) -> Result<SERVICE_STATUS_PROCESS> {
        let mut info: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let mut count = 0;
        let ok = unsafe {
            QueryServiceStatusEx(
                self.0,
                SC_STATUS_PROCESS_INFO,
                (&mut info as *mut SERVICE_STATUS_PROCESS).cast(),
                std::mem::size_of_val(&info) as u32,
                &mut count,
            )
        };
        ensure!(ok != 0, "无法获取 TUN 服务状态");
        Ok(info)
    }
}
pub fn available() -> bool {
    matches!(
        Sc::service(SERVICE_START | SERVICE_QUERY_STATUS),
        Ok(Some(_))
    )
}

pub fn self_check() -> Result<()> {
    let g = prepare()?;
    let _verified_core = crate::bundle::verified_core(&crate::bundle::core())?;
    ensure!(!g.owner.is_empty(), "无法确认当前用户");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn approval_locked_to_raw_profile_and_port() {
        let yaml = profiles::DIRECT.as_bytes();
        let g = Grant {
            owner: "S-1-5-21-1-2-3-1000".into(),
            profile: digest(yaml).unwrap(),
            protocol: PROTOCOL,
            port: 17890,
            allow_reload: false,
            allow_diagnostics: false,
            allow_profiles: Vec::new(),
        };
        assert!(g.accepts(17890, yaml));
        assert!(!g.accepts(17891, yaml));
        assert!(!g.accepts(17890, b"changed"));
        assert!(validate_sid(&g.owner).is_ok());
        assert!(validate_sid("S-1-5-18").is_err());
        assert!(validate_sid("S-1-5-21)(A;;GA;;;WD").is_err());
    }
    #[test]
    fn service_rejects_file_references() {
        validate_profile(profiles::DIRECT).unwrap();
        assert!(validate_profile(
            "proxies: [{name: a, type: http, certificate: local.pem}]\nrules: ['MATCH,DIRECT']"
        )
        .is_err());
        assert!(validate_profile("proxy-providers: {p: {type: http, url: 'https://example.com'}}\nrules: ['MATCH,DIRECT']").is_err());
    }
}
