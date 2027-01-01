//! Transport only the messages exchanged with the network worker. Never
//! include imported archives, migration plans, UI-only events, or raw errors
//! from the serializer (which could quote private configuration).
use crate::worker::{Command, Event};
use anyhow::{anyhow, ensure, Result};
use serde::{Deserialize, Deserializer};

pub(crate) use crate::activity::wire::{cancelled, Bindings};

// Using a type alias here prevents serde from implicitly borrowing &str
// from the input buffer. The readers select pre-existing constants only.
pub(crate) type Label = &'static str;

pub(crate) fn encode_command(command: &Command) -> Result<Vec<u8>> {
    serde_json::to_vec(command).map_err(|_| anyhow!("无法编码内核指令"))
}

pub(crate) fn decode_command(bytes: &[u8]) -> Result<Command> {
    serde_json::from_slice(bytes).map_err(|_| anyhow!("无法识别内核指令"))
}

pub(crate) fn encode_event(event: &Event) -> Result<Vec<u8>> {
    serde_json::to_vec(event).map_err(|_| anyhow!("无法编码内核事件"))
}

pub(crate) fn decode_event(bytes: &[u8]) -> Result<Event> {
    serde_json::from_slice(bytes).map_err(|_| anyhow!("无法识别内核事件"))
}

pub(crate) fn cache_message<'de, D: Deserializer<'de>>(d: D) -> Result<&'static str, D::Error> {
    const MESSAGES: &[&str] = &[
        "已清理 Fake-IP 与 DNS 缓存。",
        "已清理 Fake-IP 缓存。",
        "已清理 DNS 缓存。",
    ];
    let s = String::deserialize(d)?;
    MESSAGES.iter().copied().find(|&v| v == s).ok_or_else(|| serde::de::Error::custom("cache"))
}

// Traffic's regular HTTP deserializer counts a JSON array. Here the count
// has already been computed; never transfer the connection array again.
pub(crate) mod traffic {
    use crate::api::Traffic;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub(crate) fn serialize<S: Serializer>(v: &Traffic, s: S) -> Result<S::Ok, S::Error> {
        (v.up, v.down, v.connections).serialize(s)
    }
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Traffic, D::Error> {
        let (up, down, connections) = Deserialize::deserialize(d)?;
        Ok(Traffic { up, down, connections })
    }
}

pub(crate) fn offline_check() -> Result<()> {
    use crate::{api::Traffic, meter::Counters, platform::ProxyState, tunnel::ServiceCaps};
    use std::time::Instant;
    for command in [
        Command::Takeover {
            action: crate::takeover::Action::Confirm(42), slot: 1,
            choices: Default::default(), exe: "offline".into(), yaml: "fixture".into(), port: 17890,
        },
        Command::Start {
            slot: 3,
            choices: Default::default(),
            exe: r"C:\offline tests\中文\mihomo.exe".into(),
            yaml: "fake: \"a\\b\"\n".into(),
            port: 8888,
            tun: true,
            allow_lan: false,
        },
        Command::ProxyPolicy { bypass: None, guard: true, reapply: false },
        Command::Stop,
        Command::Connections(87, Default::default()),
    ] {
        let bytes = encode_command(&command)?;
        ensure!(encode_command(&decode_command(&bytes)?)? == bytes);
    }
    let now = Instant::now();
    for event in [
        Event::Traffic(Traffic {up: u64::MAX, down: 930, connections: 258}, now, 83),
        Event::Interface(Some(Counters::default()), now, 75),
        Event::Ready("1.2.3".into(), "rule".into(), true),
        Event::TunCaps(ServiceCaps::all()),
        Event::CacheFlushed("已清理 DNS 缓存。"),
        Event::Proxy(ProxyState::On),
        Event::Takeover(crate::takeover::Status::Eligible(42)),
        Event::Takeover(crate::takeover::Status::Failed(crate::takeover::Recovery::Restored)),
        Event::Connections(73, Err("内核返回的连接格式异常")),
    ] {
        let bytes = encode_event(&event)?;
        ensure!(encode_event(&decode_event(&bytes)?)? == bytes);
    }
    ensure!(encode_event(&Event::Checked(None)).is_err());
    ensure!(decode_event(br#"{"Checked":null}"#).is_err());
    ensure!(decode_event(br#"{"CacheFlushed":"untrusted"}"#).is_err());
    ensure!(decode_event(br#"{"Connections":[123,{"Err":"untrusted"}]}"#).is_err());
    ensure!(decode_command(br#"{"Unexpected":"private"}"#).is_err());
    crate::activity::wire::offline_check()
}
