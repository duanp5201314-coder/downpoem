use anyhow::{anyhow, ensure, Result};
use std::{io::Read, path::{Path, PathBuf}};
pub(crate) use crate::core_pin::verified_core;
use crate::core_pin::{sha256, EXPECTED_VERSION};

const LEGACY_CORE: &str = r"C:\Program Files\Clash Verge\verge-mihomo.exe";
pub const GEO: [(&str, &str); 4] = [
    (
        "ASN.mmdb",
        "c9d3c3f57a9dc394e754094f5ff8d596857066efd4a5a862afe817bc97b98f66",
    ),
    (
        "Country.mmdb",
        "83d74f5ddede7aa8a842e4025318f5428e06db969593a9210b92c80b17c09c1d",
    ),
    (
        "geoip.dat",
        "0c4d0fa776ca4b35daa40b49ab5d8dde48295c488a51643575936a94d6b56d63",
    ),
    (
        "geosite.dat",
        "8013bf08212e9cef6ce714457f6cf8b3608a026f4b5b2bd16b0722ce091d2268",
    ),
];
pub fn verify_runtime() -> Result<()> {
    verify_portable()
}
pub(crate) fn verify_portable() -> Result<()> {
    let path = core();
    let _verified = verified_core(&path)?;
    let resources = path
        .parent()
        .ok_or_else(|| anyhow!("找不到内置资源目录"))?
        .join("resources");
    for (name, expected) in GEO {
        let input = crate::inline_files::open_checked(&resources.join(name))
            .map_err(|_| anyhow!("缺少地理数据 {name}"))?;
        check_geo(name, expected, input)?;
    }
    Ok(())
}
pub fn check_geo(name: &str, expected: &str, input: impl Read) -> Result<()> {
    ensure!(
        sha256(input)? == expected,
        "内置地理数据 {name} 校验失败，请恢复完整发行包"
    );
    Ok(())
}

pub fn core() -> PathBuf {
    std::env::current_exe()
        .ok()
        .filter(|exe| exe.is_absolute())
        .and_then(|exe| {
            exe.parent()
                .map(|dir| dir.join("runtime").join("mihomo.exe"))
        })
        .unwrap_or_default()
}

// Keep migration lexical. Even checking whether an old path exists could touch
// a retired installation or a network share.
fn same_path(left: &Path, right: &Path) -> bool {
    fn ordinary(path: &Path) -> &Path {
        path.to_str()
            .and_then(|s| s.strip_prefix(r"\\?\"))
            .map(Path::new)
            .filter(|p| p.is_absolute())
            .unwrap_or(path)
    }
    let mut parts = ordinary(right).components();
    ordinary(left).components().all(|part| {
        parts.next().is_some_and(|p| {
            p.as_os_str()
                .as_encoded_bytes()
                .eq_ignore_ascii_case(part.as_os_str().as_encoded_bytes())
        })
    }) && parts.next().is_none()
}

fn previous_bundle(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    // Recognize only absolute local drive paths, without probing the old location.
    let mut parts = path.components();
    if !path.is_absolute()
        || !matches!(parts.next(), Some(Component::Prefix(p))
            if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        || parts.any(|part| part == Component::ParentDir)
    {
        return false;
    }
    let Some(root) = path.parent().and_then(Path::parent) else {
        return false;
    };
    if !same_path(path, &root.join("runtime").join("mihomo.exe")) {
        return false;
    }
    let Some(name) = root.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    // Match exact package names, never arbitrary River-* custom folders.
    if matches!(
        name.as_str(),
        "river-0.1.7-desktop3"
            | "river-0.1.7-desktop3-windows-x64"
            | "river-0.1.7-full.1-windows-x64"
            | "river-0.1.7-full.2-windows-x64"
            | "river-0.1.7-full.3-windows-x64"
            | "river-0.1.7-full.4-windows-x64"
            | "river-0.1.7-full.5-windows-x64"
            | "river-0.1.7-full.6-windows-x64"
            | "river-0.1.7-full.7-windows-x64"
            | "river-0.1.7-full.7-fix3-windows-x64"
            | "river-0.1.7-full.7-fix4-windows-x64"
            | "river-0.1.7-full.7-fix5-windows-x64"
            | "river-0.1.7-full.7-fix6-windows-x64"
            | "river-0.1.7-full.7-fix7-windows-x64"
            | "river-0.1.7-full.8-windows-x64"
    ) {
        return true;
    }
    let Some(suffix) = name.strip_prefix("river") else {
        return false;
    };
    if suffix.is_empty() {
        return true;
    }
    // Match River015 and River-v0.1.5-x64, but leave River-custom and other
    // user-chosen directories alone when migrating older libraries.
    let suffix = suffix.trim_start_matches(['-', '_', ' ', '.']);
    let version = suffix.strip_prefix('v').unwrap_or(suffix);
    let version = version.strip_suffix("-x64").unwrap_or(version);
    let mut parts = version.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match (parts.next(), parts.next(), parts.next()) {
        (None, None, None) => major.len() == 3 && numeric(major),
        (Some(minor), Some(patch), None) => numeric(major) && numeric(minor) && numeric(patch),
        _ => false,
    }
}

pub fn migrate(stored: &Path) -> PathBuf {
    if same_path(stored, Path::new(LEGACY_CORE)) || previous_bundle(stored) {
        core()
    } else {
        stored.to_owned()
    }
}

pub fn bundled(path: &Path) -> bool {
    let current = core();
    !current.as_os_str().is_empty() && same_path(path, &current)
}

/// This compares a public version label only. A matching response is not
/// attestation of the separately installed, protected service image.
pub(crate) fn version_differs(reported: &str) -> bool {
    let s = reported.trim();
    let number = s.strip_prefix('v').unwrap_or(s);
    !number.is_empty() && number != EXPECTED_VERSION
}

pub(crate) fn check_policy() -> Result<()> {
    crate::node_ss::check_bundled_methods()?;
    ensure!(!version_differs("v1.19.35-river.5") && !version_differs("1.19.35-river.5"));
    ensure!(version_differs("v1.19.35") && version_differs("v1.19.35-custom"));
    ensure!(!version_differs("") && version_differs("v1.19.350"));
    let own_exe = std::env::current_exe()?;
    ensure!(verified_core(&own_exe).is_err(), "不匹配的内核未被拦截");
    ensure!(verified_core(Path::new("relative.exe")).is_err());
    verify_portable()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrate_legacy_and_relocated_bundles() {
        let expected = core();
        assert!(expected.is_absolute());
        assert!(expected.ends_with(r"runtime\mihomo.exe"));
        assert!(bundled(&expected));
        assert!(!bundled(Path::new("")));
        for old in [
            LEGACY_CORE,
            r"\\?\C:\Program Files\CLASH VERGE\verge-mihomo.exe",
            r"D:\旧目录\River\runtime\mihomo.exe",
            r"D:/tools/River-v0.1.5-x64/RUNTIME/Mihomo.exe",
            r"D:\archive\River015\runtime\mihomo.exe",
        ] {
            assert_eq!(migrate(Path::new(old)), expected);
        }
    }

    #[test]
    fn preserve_custom_paths() {
        for custom in [
            r"C:\Tools\verge-mihomo.exe",
            r"C:\Program Files\Clash Verge\custom.exe",
            r"D:\Riverside\runtime\mihomo.exe",
            r"D:\River-custom\runtime\mihomo.exe",
            r"D:\River-v1.2.3-local\runtime\mihomo.exe",
            r"D:\River.测试\runtime\mihomo.exe",
            r"D:\tools\runtime\mihomo.exe",
            r"D:\River\custom\mihomo.exe",
            r"River\runtime\mihomo.exe",
            r"mihomo.exe",
        ] {
            let path = Path::new(custom);
            assert_eq!(migrate(path), path);
            assert!(!bundled(path));
        }
    }

    #[test]
    fn sha256_empty_and_multiple_chunks() {
        assert_eq!(
            sha256(std::io::empty()).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256(std::io::repeat(b'a').take(1_000_000)).unwrap(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }
}
