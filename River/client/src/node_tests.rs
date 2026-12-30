//! Share links, subscriptions and native YAML must agree at the profile boundary.
use crate::{engine, profiles};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use serde_yaml::Value;
use std::{fs, path::Path};

fn links() -> String {
    let ss = URL_SAFE_NO_PAD.encode("aes-128-gcm:demo:ss");
    let ssr = URL_SAFE_NO_PAD.encode(format!(
        "ssr.invalid:8443:origin:aes-256-cfb:plain:{}/?remarks={}",
        URL_SAFE_NO_PAD.encode("demo-ssr"),
        URL_SAFE_NO_PAD.encode("节点选择 (2)")
    ));
    let vmess = STANDARD.encode(
        r#"{"v":"2","ps":"节点选择","add":"vm.invalid","port":"443",
            "id":"01234567-89ab-4cde-8fab-0123456789ab","aid":"0","net":"ws",
            "tls":"tls","host":"ws.invalid","path":"/stream"}"#,
    );
    let mut text = format!(
        "\u{feff}# ~~~\r\nSS://{ss}@[2001:db8::1]:443#节点选择\r\n\
         ssr://{ssr}\r\n\r\nvmess://{vmess}\r\n"
    );
    text.push_str(concat!(
        "vless://0123456789ab4cde8fab0123456789ab@vl.invalid:443?security=tls",
        "&sni=tls.invalid&type=grpc&serviceName=demo#VLESS\n",
        "trojan://demo%40%3A%2B@tr.invalid?peer=peer.invalid&allowInsecure=0#Trojan\n",
        "hysteria2://demo-hy@hy.invalid:4443?obfs=salamander&obfs-password=demo%23hy#HY\n",
        "hy2://demo-h2@h2.invalid?sni=h2.invalid#HY\n",
        "tuic://01234567-89ab-4cde-8fab-0123456789ab:demo-tu@tu.invalid:443",
        "?alpn=h3&congestion_control=bbr&udp_relay_mode=native#TUIC\n",
        "socks://demo:demo%2520@s.invalid#DIRECT\n",
        "socks5://s5.invalid:1081?udp=false#SOCKS\n",
        "http://plain.invalid:8080#HTTP\n",
        "https://demo:demo%40tls@secure.invalid#HTTPS\n",
    ));
    // Force padding in padded variants. The initial comment supplies a '+' or '-'.
    if text.len() % 3 == 0 {
        text.push('\n');
    }
    text
}

// Independent reference, including the expected choice order and generated fallback.
const YAML: &str = r#"
proxies:
  - {name: 节点选择, type: ss, server: '2001:db8::1', port: 443, cipher: aes-128-gcm,
     password: 'demo:ss', udp: true}
  - {name: 节点选择 (2), type: ssr, server: ssr.invalid, port: 8443, cipher: aes-256-cfb,
     password: demo-ssr, protocol: origin, obfs: plain, udp: true}
  - {name: 节点选择 (3), type: vmess, server: vm.invalid, port: 443, cipher: auto,
     uuid: 01234567-89ab-4cde-8fab-0123456789ab, alterId: 0, udp: true, tls: true,
     skip-cert-verify: false, servername: ws.invalid, network: ws,
     ws-opts: {path: /stream, headers: {Host: ws.invalid}}}
  - {name: VLESS, type: vless, server: vl.invalid, port: 443, tls: true, udp: true,
     uuid: 01234567-89ab-4cde-8fab-0123456789ab, servername: tls.invalid,
     network: grpc, grpc-opts: {grpc-service-name: demo}}
  - {name: Trojan, type: trojan, server: tr.invalid, port: 443, password: 'demo@:+',
     sni: peer.invalid, skip-cert-verify: false, network: tcp, udp: true}
  - {name: HY, type: hysteria2, server: hy.invalid, port: 4443, password: demo-hy,
     obfs: salamander, obfs-password: 'demo#hy'}
  - {name: HY (2), type: hysteria2, server: h2.invalid, port: 443, password: demo-h2,
     sni: h2.invalid}
  - {name: TUIC, type: tuic, server: tu.invalid, port: 443, password: demo-tu,
     uuid: 01234567-89ab-4cde-8fab-0123456789ab, alpn: [h3],
     congestion-controller: bbr, udp-relay-mode: native}
  - {name: DIRECT (2), type: socks5, server: s.invalid, port: 1080, username: demo,
     password: 'demo%20', udp: true}
  - {name: SOCKS, type: socks5, server: s5.invalid, port: 1081, udp: false}
  - {name: HTTP, type: http, server: plain.invalid, port: 8080}
  - {name: HTTPS, type: http, server: secure.invalid, port: 443, tls: true,
     username: demo, password: 'demo@tls'}
proxy-groups:
  - name: 节点选择·
    type: select
    proxies: [节点选择, 节点选择 (2), 节点选择 (3), VLESS, Trojan, HY, HY (2), TUIC,
              DIRECT (2), SOCKS, HTTP, HTTPS, DIRECT]
rules:
  - MATCH,节点选择·
"#;

fn normalized(input: String) -> Value {
    let profile = profiles::import("合成样本".into(), profiles::Source::Text(input)).unwrap();
    assert!(profile.url.is_none() && profile.usage.is_none());
    assert!(!profile.yaml.contains("://"));
    engine::normalize(&profile.yaml).unwrap()
}

#[test]
fn all_schemes_match_native_yaml_and_keep_unique_group_choices() {
    let reference = normalized(YAML.to_owned());
    let plain = links();
    assert_eq!(normalized(plain.clone()), reference);
    for alphabet in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
        let encoded = alphabet.encode(&plain);
        let wrapped = encoded
            .as_bytes()
            .chunks(73)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n");
        assert_eq!(normalized(wrapped), reference);
    }
}

#[test]
fn bad_entry_rejects_whole_subscription_without_disclosing_parameters() {
    let vmess = STANDARD.encode(r#"{"ps":"hidden-label","id":"hidden-id","port":0}"#);
    for bad in [
        "https://hidden-user:hidden-pass@hidden.invalid:0#hidden-label".to_owned(),
        "trojan://hidden-pass@hidden.invalid?allowInsecure=0&insecure=1#hidden-label".to_owned(),
        "vless://hidden-id@hidden.invalid:443?security=reality&pbk=hidden-key".to_owned(),
        format!("vmess://{vmess}"),
        "unknown://hidden-user:hidden-pass@hidden.invalid?token=hidden-key".to_owned(),
    ] {
        let list = format!("# demo\nhttp://first.invalid#A\n{bad}\nhttp://last.invalid#B");
        let encoded = URL_SAFE_NO_PAD.encode(&list);
        for input in [list, encoded.clone()] {
            let err = profiles::import("合成样本".into(), profiles::Source::Text(input))
                .err()
                .expect("不应跳过无效节点并导入部分订阅");
            let message = format!("{err:#}");
            assert!(message.contains("第 3 行"));
            for marker in [
                "hidden",
                ".invalid",
                "://",
                "allowInsecure",
                "pbk",
                vmess.as_str(),
                &encoded[..16],
            ] {
                assert!(!message.contains(marker));
            }
        }
    }
}

#[test]
#[ignore = "Writes a synthetic config for an offline Mihomo configuration check"]
fn export_protocols_yaml() {
    let mut config = normalized(links());
    assert_eq!(config, normalized(YAML.to_owned()));
    let any = normalized(
        "anytls://demo%40key@any.invalid:443?sni=example.invalid&fp=chrome#any-demo".to_owned(),
    );
    config["proxies"]
        .as_sequence_mut()
        .unwrap()
        .push(any["proxies"][0].clone());
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("rvtests");
    fs::create_dir_all(&dir).unwrap();
    let yaml = serde_yaml::to_string(&config).unwrap();
    fs::write(dir.join("protocols.yaml"), yaml).unwrap();
}
