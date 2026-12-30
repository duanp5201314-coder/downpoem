use anyhow::{anyhow, ensure, Result};
use std::{io::Read, path::{Path, PathBuf}};
pub(crate) use crate::core_pin::verified_core;
use crate::core_pin::{sha256, EXPECTED_VERSION};

const LEGACY_CORE: &str = r"C:\Program Files\Clash Verge\verge-mihomo.exe";
pub const GEO: [(&str, &str); 4] = [
    (
        "ASN.mmdb",
        "e8cede591d160c88646a255db7f25da9088bbc9fcf8a3301425e375da07f462b",
    ),
    (
        "Country.mmdb",
        "c03dce77031b24ae3fe1aa1c2206cedf8cbbbd0b563002f6e83f71d72a8584aa",
    ),
    (
        "geoip.dat",
        "51f2d65dc6427334235b09e1477963c087241d25f0c16bbf9da744d1f4b51013",
    ),
    (
        "geosite.dat",
        "346e6ea9fe56ad1d72d5b1b9a91cd849fdfae705c09c4c2619e283d53e7fbf4d",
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
    let Some(root) = path.parent().and_then(Path::parent) else {
        return false;
    };
    if !path.is_absolute() || !same_path(path, &root.join("runtime").join("mihomo.exe")) {
        return false;
    }
    let Some(name) = root.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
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
    ensure!(!version_differs("v1.19.35") && !version_differs("1.19.35"));
    ensure!(version_differs("v1.19.34") && version_differs("v1.19.35-custom"));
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
