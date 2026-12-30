use crate::compat::extensions;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

// Keep every synthetic Verge installation separate, including parallel test runs.
fn fixture() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("rvtests");
    fs::create_dir_all(&base).unwrap();
    let root = base.join(format!(
        "compat-{}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT.fetch_add(1, Ordering::Relaxed),
    ));
    fs::create_dir(&root).unwrap();
    fs::create_dir(root.join("profiles")).unwrap();
    fs::write(root.join("profiles/selected.yaml"), "proxies: []\n").unwrap();
    root
}

const INDEX: &str = r#"
current: active
items:
  - {uid: active, type: local, file: other.yaml, option: {script: unrelated}}
  - {uid: unrelated, type: script, file: unrelated.js}
  - {uid: S2, type: script, file: 自定义.js}
  - {uid: R2, type: remote, file: SELECTED.yaml, option: {script: S2, merge: M2}}
  - {uid: Script, type: script, file: common.js}
  - {uid: M2, type: merge, file: scoped.yml}
  - {uid: Merge, type: merge, file: common.yaml}
"#;

#[test]
fn imports_only_selected_links_in_application_order_with_verbatim_text() {
    let root = fixture();
    let profiles = root.join("profiles");
    fs::write(root.join("profiles.yaml"), INDEX).unwrap();
    for (file, text) in [
        ("other.yaml", "proxies: []\n"),
        ("unrelated.js", "// other profile\n"),
        ("common.yaml", "mode: rule\n"),
        ("common.js", "// 全局草稿\r\n"),
        ("scoped.yml", "ipv6: false\n"),
        ("自定义.js", "  // 配置草稿\r\n\r\n"),
    ] {
        fs::write(profiles.join(file), text).unwrap();
    }

    let found = extensions(&profiles.join("selected.yaml")).unwrap();
    let drafts: Vec<_> = found
        .iter()
        .map(|l| (l.kind.label(), l.source.as_str(), l.kind.script()))
        .collect();
    assert_eq!(
        drafts,
        [
            ("全局合并覆写", "mode: rule\n", false),
            ("全局脚本", "// 全局草稿\r\n", true),
            ("配置合并覆写", "ipv6: false\n", false),
            ("配置脚本", "  // 配置草稿\r\n\r\n", true),
        ]
    );
}

#[test]
fn never_falls_back_to_current_or_global_drafts_for_an_unrelated_file() {
    let root = fixture();
    let selected = root.join("profiles/selected.yaml");
    assert!(extensions(&selected).unwrap().is_empty());
    fs::write(root.join("profiles.yaml"), INDEX).unwrap();
    fs::create_dir(root.join("exports")).unwrap();
    for file in [
        "exports/selected.yaml",
        "profiles/unlisted.yaml",
        "profiles/common.yaml",
    ] {
        let path = root.join(file);
        fs::write(&path, "mode: direct\n").unwrap();
        assert!(extensions(&path).unwrap().is_empty(), "{file}");
    }
}

#[test]
fn ambiguous_selected_file_is_rejected_even_when_one_entry_is_current() {
    let root = fixture();
    fs::write(
        root.join("profiles.yaml"),
        r#"current: active
items:
  - {uid: active, type: local, file: selected.yaml}
  - {uid: remote, type: remote, file: SELECTED.YAML}
"#,
    )
    .unwrap();
    assert!(extensions(&root.join("profiles/selected.yaml")).is_err());
}

#[test]
fn refuses_existing_files_outside_profiles_or_inside_subdirectories() {
    for file in ["../outside.yaml", r"..\outside.yaml", "nested/inside.yaml"] {
        let root = fixture();
        fs::write(root.join("outside.yaml"), "mode: direct\n").unwrap();
        fs::create_dir(root.join("profiles/nested")).unwrap();
        fs::write(root.join("profiles/nested/inside.yaml"), "mode: rule\n").unwrap();
        let index = r#"items:
  - {uid: L, type: local, file: selected.yaml, option: {merge: M}}
  - {uid: M, type: merge, file: 'DRAFT_FILE'}
"#
        .replace("DRAFT_FILE", file);
        fs::write(root.join("profiles.yaml"), index).unwrap();
        assert!(
            extensions(&root.join("profiles/selected.yaml")).is_err(),
            "{file}"
        );
    }
}

#[test]
fn broken_link_fails_the_whole_import_without_exposing_draft_text() {
    let root = fixture();
    let selected = root.join("profiles/selected.yaml");
    fs::write(
        root.join("profiles.yaml"),
        r#"items:
  - {uid: L, type: local, file: selected.yaml, option: {script: S}}
  - {uid: Merge, type: merge, file: common.yaml}
  - {uid: S, type: script, file: private_marker.js}
"#,
    )
    .unwrap();
    fs::write(root.join("profiles/common.yaml"), "mode: rule\n").unwrap();
    let missing = extensions(&selected).unwrap_err();
    assert!(!format!("{missing:#}").contains("private_marker"));
    fs::write(
        root.join("profiles/private_marker.js"),
        b"// private_marker\0",
    )
    .unwrap();
    let invalid = extensions(&selected).unwrap_err();
    assert!(!format!("{invalid:#}").contains("private_marker"));
}

#[test]
fn draft_size_limit_is_inclusive_and_counts_utf8_bytes() {
    const LIMIT: usize = 1024 * 1024;
    for extra in [0, 1] {
        let root = fixture();
        fs::write(
            root.join("profiles.yaml"),
            r#"items:
  - {uid: L, type: local, file: selected.yaml}
  - {uid: Merge, type: merge, file: global.yaml}
"#,
        )
        .unwrap();
        let source = format!("#{}", "字".repeat((LIMIT - 1) / 3)) + &" ".repeat(extra);
        assert_eq!(source.len(), LIMIT + extra);
        fs::write(root.join("profiles/global.yaml"), &source).unwrap();
        let result = extensions(&root.join("profiles/selected.yaml"));
        if extra == 0 {
            let drafts = result.unwrap();
            assert_eq!(drafts.len(), 1);
            assert_eq!(drafts[0].source.len(), LIMIT);
        } else {
            assert!(result.is_err());
        }
    }
}
