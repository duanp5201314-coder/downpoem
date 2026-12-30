use crate::{platform, profiles::Library};
use serde_json::{json, Value};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const OLD: &str = "library.dat";
const NEW: &str = "library-017.dat";
const DEFAULT_015: &str = r"C:\Program Files\Clash Verge\verge-mihomo.exe";
const CUSTOM: &str = r"D:\手动选择\runtime\mihomo.exe";
const SUB: &str = "https://example.invalid/feed?token=synthetic%2Btoken%3D";
const RAW: &str = "# 保留原样  \r\nmode: 'rule'\r\nrules:\r\n  - MATCH,DIRECT\r\n\r\n";
const RULE: &str = "DOMAIN,example.invalid,REJECT";

fn isolated_dir() -> PathBuf {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("rvtests");
    fs::create_dir_all(&parent).unwrap();
    let pid = std::process::id();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    for n in 0..100 {
        let path = parent.join(format!("migration-{pid}-{stamp}-{n}"));
        match fs::create_dir(&path) {
            Ok(()) => return path,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(_) => panic!("无法创建迁移测试目录"),
        }
    }
    panic!("无法取得独立迁移测试目录")
}

// Use the 0.1.5 wire format directly. Serializing today's Library would add
// fields such as use_bundle, schedule and enhancement before the migration.
fn legacy(exe: &str) -> Value {
    json!({
        "profiles": [
            {"name": "本地", "url": null, "yaml": "rules:\n  - MATCH,DIRECT\n",
             "updated": 1700000000, "overrides": [RULE]},
            {"name": "订阅", "url": SUB, "yaml": RAW,
             "updated": 1700000001, "overrides": []}
        ],
        "selected": 2, "port": 27531, "exe": exe,
        "dark": true, "hide_on_close": false
    })
}

fn write_fixture(dir: &Path, file: &str, doc: &Value) -> Vec<u8> {
    let encrypted = platform::seal(&serde_json::to_vec(doc).unwrap()).unwrap();
    fs::write(dir.join(file), &encrypted).unwrap();
    encrypted
}

fn check_migration(lib: &Library) {
    assert!(lib.use_bundle);
    let exe = std::env::current_exe().unwrap();
    assert!(lib.exe == exe.parent().unwrap().join("runtime/mihomo.exe"));
    assert!(lib.dark && !lib.hide_on_close);
    assert_eq!(lib.port, 27531);
    assert_eq!(lib.profiles.len(), 2);
    assert_eq!(lib.selected, 2);
    let remote = lib.selected_profile().unwrap();
    assert!(remote.name == "订阅" && remote.url.as_deref() == Some(SUB));
    assert_eq!(remote.updated, 1700000001);
    assert!(remote.overrides.is_empty());
    assert!(lib.yaml().as_bytes() == RAW.as_bytes());
    assert!(lib.effective_yaml().unwrap().as_bytes() == RAW.as_bytes());
    for p in &lib.profiles {
        assert!(!p.enhancement.active() && p.usage.is_none());
        assert_eq!(p.schedule.minutes, 0);
        assert!(p.schedule.pending.is_none());
        assert_eq!(p.schedule.clone().due_at(p.updated, 2000000000), None);
    }
    // Protocol 1 also binds the serialized rule order for overridden profiles.
    let mut local = lib.clone();
    local.selected = 1;
    let p = local.selected_profile().unwrap();
    assert!(p.name == "本地" && p.url.is_none());
    assert_eq!(p.updated, 1700000000);
    assert!(p.overrides == [RULE]);
    let expected = b"rules:\n- DOMAIN,example.invalid,REJECT\n- MATCH,DIRECT\n";
    assert!(local.effective_yaml().unwrap().as_bytes() == expected);
}

#[test]
fn migrate_015_preserves_grant_bytes_preferences_and_encrypted_rollback_file() {
    let dir = isolated_dir();
    let original = write_fixture(&dir, OLD, &legacy(DEFAULT_015));
    let lib = Library::load(&dir).unwrap();
    check_migration(&lib);
    assert!(!dir.join(NEW).try_exists().unwrap());
    assert!(fs::read(dir.join(OLD)).unwrap() == original);

    lib.save(&dir).unwrap();
    let encrypted = fs::read(dir.join(NEW)).unwrap();
    assert!(!encrypted.windows(SUB.len()).any(|w| w == SUB.as_bytes()));
    assert!(platform::open_sealed(&encrypted).is_ok());
    let mut saved = Library::load(&dir).unwrap();
    check_migration(&saved);

    // A second save must replace only 0.1.7, which wins over a valid 0.1.5.
    saved.selected = 1;
    saved.save(&dir).unwrap();
    assert_eq!(Library::load(&dir).unwrap().selected, 1);
    assert!(fs::read(dir.join(OLD)).unwrap() == original);
}

#[test]
fn invalid_current_library_never_falls_back_to_valid_015() {
    let mut bad_index = legacy(DEFAULT_015);
    bad_index["selected"] = json!(3);
    let mut bad_port = legacy(DEFAULT_015);
    bad_port["port"] = json!(0);
    for damaged in [
        b"invalid encrypted data".to_vec(),
        platform::seal(b"{").unwrap(),
        platform::seal(&serde_json::to_vec(&bad_index).unwrap()).unwrap(),
        platform::seal(&serde_json::to_vec(&bad_port).unwrap()).unwrap(),
    ] {
        let dir = isolated_dir();
        let original = write_fixture(&dir, OLD, &legacy(DEFAULT_015));
        fs::write(dir.join(NEW), &damaged).unwrap();
        assert!(Library::load(&dir).is_err());
        assert!(fs::read(dir.join(OLD)).unwrap() == original);
        assert!(fs::read(dir.join(NEW)).unwrap() == damaged);
    }
}

#[test]
fn relocated_bundle_follows_executable_but_user_selected_core_stays_put() {
    let dir = isolated_dir();
    write_fixture(&dir, OLD, &legacy(CUSTOM));
    let custom = Library::load(&dir).unwrap();
    assert!(!custom.use_bundle && custom.exe == Path::new(CUSTOM));
    custom.save(&dir).unwrap();
    let saved = Library::load(&dir).unwrap();
    assert!(!saved.use_bundle && saved.exe == Path::new(CUSTOM));

    // Simulate the same absolute path stored by a portable 0.1.6 installation.
    // Only the saved flag distinguishes it from the explicitly chosen path.
    let moved = isolated_dir();
    let mut doc = serde_json::to_value(&saved).unwrap();
    doc["use_bundle"] = json!(true);
    write_fixture(&moved, NEW, &doc);
    check_migration(&Library::load(&moved).unwrap());
}
