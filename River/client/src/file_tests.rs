use crate::profiles::{import, Source};
use serde_yaml::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const NODES: &str = "proxies: [{name: sample-node, type: direct}]\n";

fn fixture(label: &str) -> PathBuf {
    // Keep a normal absolute drive path: canonicalize can add a verbatim
    // prefix on Windows, and retaining a literal ".." would test traversal.
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("rvtests");
    fs::create_dir_all(&base).unwrap();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = base.join(format!("file-{label}-{}-{stamp}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    dir
}

#[test]
fn file_import_snapshots_local_nodes_and_rules() {
    let dir = fixture("snapshot");
    let data = dir.join("数据");
    fs::create_dir(&data).unwrap();
    fs::write(data.join("pool.yml"), NODES).unwrap();
    fs::write(data.join("domains.yml"), "payload: ['+.example.test']\n").unwrap();
    fs::write(
        data.join("extra.txt"),
        "\u{feff}# comment\r\n  DOMAIN,extra.test  \r\n// comment\r\n",
    )
    .unwrap();
    let yaml = r#"
proxy-providers:
  pool: {type: file, path: './数据\pool.yml', filter: sample, interval: 60}
proxy-groups:
  - {name: group, type: select, use: [pool]}
rule-providers:
  domains: {type: file, path: 数据/domains.yml, behavior: domain}
  extra: {type: file, path: 数据/extra.txt, format: text, behavior: classical}
rules:
  - RULE-SET,domains,group
  - RULE-SET,extra,DIRECT
  - MATCH,DIRECT
"#;
    let path = dir.join("profile.yaml");
    fs::write(&path, yaml).unwrap();
    let canonical = fs::canonicalize(&path).unwrap();
    let result = import("snapshot".into(), Source::File(path)).unwrap();
    let long_path = import("snapshot".into(), Source::File(canonical)).unwrap();
    assert_eq!(result.yaml, long_path.yaml);
    assert!(result.url.is_none());
    let doc: Value = serde_yaml::from_str(&result.yaml).unwrap();
    let pool = &doc["proxy-providers"]["pool"];
    let domains = &doc["rule-providers"]["domains"];
    let extra = &doc["rule-providers"]["extra"];
    for provider in [pool, domains, extra] {
        assert_eq!(provider["type"], "inline");
        assert!(provider.get("path").is_none());
    }
    assert_eq!(pool["payload"][0]["name"], "sample-node");
    assert_eq!(pool["filter"], "sample");
    assert!(pool.get("interval").is_none());
    assert_eq!(doc["proxy-groups"][0]["use"][0], "pool");
    assert_eq!(domains["payload"][0], "+.example.test");
    assert_eq!(extra["behavior"], "classical");
    assert!(extra.get("format").is_none());
    assert_eq!(
        extra["payload"],
        Value::Sequence(vec![Value::from("DOMAIN,extra.test")])
    );
    assert_eq!(doc["rules"][0], "RULE-SET,domains,group");
    // Text import has no source directory and must work from the snapshot alone.
    let again = import("snapshot".into(), Source::Text(result.yaml.clone())).unwrap();
    assert_eq!(again.yaml, result.yaml);
}

fn assert_rejected(dir: &Path, kind: &str, relative: &str) {
    let path = dir.join("profile.yaml");
    let yaml = format!("proxy-providers:\n  pool:\n    type: {kind}\n    path: '{relative}'\n");
    fs::write(&path, yaml).unwrap();
    let err = import("rejected".into(), Source::File(path))
        .err()
        .expect("unexpectedly accepted a local provider");
    let message = format!("{err:#}");
    assert!(!message.contains("fixture-private"));
    assert!(!message.contains("sample-node"));
}

#[test]
fn file_import_rejects_existing_provider_above_profile_directory() {
    let dir = fixture("traversal");
    fs::write(dir.join("fixture-private.yml"), NODES).unwrap();
    let subdir = dir.join("profiles");
    fs::create_dir(&subdir).unwrap();
    assert_rejected(&subdir, "file", "../fixture-private.yml");
}

#[test]
fn file_import_rejects_missing_provider() {
    let dir = fixture("missing");
    assert_rejected(&dir, "file", "fixture-private.yml");
}

#[test]
fn file_import_rejects_tagged_provider_type() {
    let dir = fixture("tagged");
    fs::write(dir.join("fixture-private.yml"), NODES).unwrap();
    assert_rejected(&dir, "!synthetic file", "fixture-private.yml");
}
