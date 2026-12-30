// Controller for River's own loopback-only Mihomo process.
use anyhow::{anyhow, bail, ensure, Result};
use serde::{
    de::{DeserializeOwned, IgnoredAny, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::json;
use std::{collections::BTreeMap, fmt, time::Duration};

#[path = "brief_groups.rs"]
mod borrowed;
#[path = "traffic_pool.rs"]
pub(crate) mod traffic_pool;
const MAX_RESPONSE: usize = 32 * 1024 * 1024;
pub(crate) const DEFAULT_LATENCY_URL: &str = "https://www.gstatic.com/generate_204";
const DELAY_QUERY: &str = "?timeout=5000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204";

#[derive(Clone)]
pub struct Api {
    port: u16,
    secret: String,
    poll: Option<crate::loopback::poll_http::Scope>,
}

#[derive(Clone, Debug, serde::Serialize, Deserialize)]
pub struct Group<N = Vec<String>> {
    pub name: String,
    pub kind: String,
    pub now: String,
    pub nodes: N,
    pub selectable: bool,
}

#[derive(Clone, Debug, serde::Serialize, Deserialize)]
pub struct Rule {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub payload: String,
    pub proxy: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Traffic {
    /// Cumulative byte counts since core startup.
    #[serde(rename = "uploadTotal")]
    pub up: u64,
    #[serde(rename = "downloadTotal")]
    pub down: u64,
    #[serde(default, deserialize_with = "count_connections")]
    pub connections: usize,
}

// Don't materialize connection metadata (hosts, process names, IPs) on each tick.
fn count_connections<'de, D: Deserializer<'de>>(d: D) -> Result<usize, D::Error> {
    struct Counter;
    impl<'de> Visitor<'de> for Counter {
        type Value = usize;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a connection array or null")
        }
        fn visit_unit<E>(self) -> Result<usize, E> {
            Ok(0)
        }
        fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<usize, S::Error> {
            let mut n = 0;
            while seq.next_element::<IgnoredAny>()?.is_some() {
                n += 1;
            }
            Ok(n)
        }
    }
    d.deserialize_any(Counter)
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "N: Deserialize<'de> + NodeNames"))]
pub(crate) struct ProxyList<N = Vec<String>> {
    #[serde(deserialize_with = "borrowed::groups")]
    proxies: BTreeMap<String, Proxy<N>>,
}

#[derive(Deserialize)]
struct Proxy<N> {
    #[serde(rename = "type")]
    kind: String,
    all: Option<N>,
    now: Option<String>,
    #[serde(default)]
    hidden: bool,
}

pub(crate) trait NodeNames {
    fn in_map<R>(read: impl FnOnce() -> R) -> R {
        read()
    }
    // A service can reuse equal immutable lists within one response. The
    // desktop representation has no shared storage and needs no extra work.
    fn share<'a>(&mut self, _others: impl Iterator<Item = &'a Self>)
    where
        Self: 'a,
    {
    }
    fn positions(&self, visit: impl FnMut(usize, &str));
}
impl NodeNames for Vec<String> {
    fn positions(&self, mut visit: impl FnMut(usize, &str)) {
        for (i, v) in self.iter().enumerate() {
            visit(i, v.as_str());
        }
    }
}
impl<N: NodeNames> ProxyList<N> {
    pub(crate) fn into_groups(mut self) -> Vec<Group<N>> {
        fn visible<N>((name, p): (String, Proxy<N>)) -> Option<Group<N>> {
            if p.hidden {
                return None;
            }
            let nodes = p.all?;
            Some(Group {
                name,
                selectable: ["selector", "urltest", "fallback"]
                    .iter()
                    .any(|k| p.kind.eq_ignore_ascii_case(k)),
                kind: p.kind,
                now: p.now.unwrap_or_default(),
                nodes,
            })
        }
        // Only group names enter the order map. A hidden GLOBAL still
        // determines order. For duplicate names the final position wins.
        let global = self.proxies.remove_entry("GLOBAL");
        let mut groups: Vec<Group<N>> = self.proxies.into_iter().filter_map(visible).collect();
        if let Some(entry) = global {
            if let Some(names) = entry.1.all.as_ref().filter(|_| groups.len() > 1) {
                let mut order = BTreeMap::new();
                // BTreeMap yielded sorted groups. Index only names present in
                // the result, never thousands of unselectable leaf proxies.
                names.positions(|i, name| {
                    if groups
                        .binary_search_by(|g| g.name.as_str().cmp(name))
                        .is_ok()
                    {
                        order.insert(name.to_string(), i);
                    }
                });
                groups.sort_by_key(|g| order.get(g.name.as_str()).copied().unwrap_or(usize::MAX));
            }
            groups.extend(visible(entry));
        }
        groups
    }
}

fn mode_name(s: &str) -> Result<String> {
    let mode = s.to_ascii_lowercase();
    ensure!(
        matches!(mode.as_str(), "rule" | "global" | "direct"),
        "内核模式无效"
    );
    Ok(mode)
}

// Names originate in untrusted profiles. Encode UTF-8 bytes as *one* path
// component, including slash, plus, percent, backslash and control characters.
fn segment(name: &str) -> Result<String> {
    ensure!(!matches!(name, "" | "." | ".."), "节点或分组名称无效");
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(name.len());
    for c in name.bytes() {
        if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) {
            out.push(c as char);
        } else {
            out.push('%');
            out.push(HEX[(c >> 4) as usize] as char);
            out.push(HEX[(c & 15) as usize] as char);
        }
    }
    Ok(out)
}

// Neither the control key, response nor profile names are included in errors.
pub(crate) fn checked<B>((status, bytes): (u16, B)) -> Result<B> {
    match status {
        200..=299 => Ok(bytes),
        401 | 403 => bail!("本地内核认证失败"),
        408 | 504 => bail!("节点测试超时"),
        _ => bail!("内核请求失败（HTTP {}）", status),
    }
}
fn decode<T: DeserializeOwned>(response: (u16, Vec<u8>)) -> Result<T> {
    let bytes = checked(response)?;
    serde_json::from_slice(&bytes).map_err(|_| anyhow!("内核返回的数据格式异常"))
}

impl Api {
    // Only a verified local session opts into read-only connection reuse.
    pub(crate) fn for_polling(mut self) -> Self {
        self.poll = Some(Default::default());
        self
    }

    pub fn new(api_port: u16, secret: &str) -> Result<Self> {
        ensure!(
            api_port != 0 && !secret.is_empty() && secret.bytes().all(|c| c.is_ascii_graphic()),
            "内核控制参数无效"
        );
        Ok(Self {
            port: api_port,
            secret: secret.to_owned(),
            poll: None,
        })
    }
    fn get(&self, path: &str, seconds: u64) -> Result<(u16, Vec<u8>)> {
        crate::loopback::request(
            self.port,
            &self.secret,
            "GET",
            path,
            None,
            MAX_RESPONSE,
            Duration::from_secs(seconds),
        )
    }
    fn update(&self, method: &str, path: &str, body: serde_json::Value) -> Result<()> {
        let data = serde_json::to_vec(&body).map_err(|_| anyhow!("无法编码内核请求"))?;
        checked(crate::loopback::request(
            self.port,
            &self.secret,
            method,
            path,
            Some(&data),
            MAX_RESPONSE,
            Duration::from_secs(4),
        )?)?;
        Ok(())
    }

    pub fn version(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct Version {
            version: String,
        }
        let info: Version = decode(self.get("/version", 1)?)?;
        ensure!(!info.version.is_empty(), "未获取到内核版本");
        Ok(info.version)
    }

    pub fn mode(&self) -> Result<String> {
        borrowed::mode(checked(self.get("/configs", 4)?)?)
    }

    pub fn set_mode(&self, mode: &str) -> Result<()> {
        self.update("PATCH", "/configs", json!({"mode":mode_name(mode)?}))
    }

    pub fn groups(&self) -> Result<Vec<Group>> {
        self.groups_as::<Vec<String>>()
    }
    pub(crate) fn groups_as<N: DeserializeOwned + NodeNames>(&self) -> Result<Vec<Group<N>>> {
        Ok(self.brief::<ProxyList<N>>("/proxies", 4)?.into_groups())
    }

    pub fn select(&self, group: &str, node: &str) -> Result<()> {
        ensure!(!node.is_empty(), "请选择节点");
        self.update(
            "PUT",
            &format!("/proxies/{}", segment(group)?),
            json!({"name":node}),
        )
    }

    pub fn delay(&self, node: &str) -> Result<u64> {
        #[derive(Deserialize)]
        struct Delay {
            delay: u64,
        }
        let name = segment(node)?;
        let probe = |path: String| self.get(&format!("{path}{DELAY_QUERY}"), 7);
        let mut res = probe(format!("/proxies/{name}/delay"))?;
        // Provider-only nodes are absent from Mihomo's top-level /proxies.
        if res.0 == 404 {
            let provider = self.provider_for(node)?;
            res = probe(format!("/providers/proxies/{provider}/{name}/healthcheck"))?;
        }
        let ms = decode::<Delay>(res)?.delay;
        ensure!(ms > 0, "节点不可达");
        Ok(ms)
    }

    fn provider_for(&self, node: &str) -> Result<String> {
        #[derive(Deserialize)]
        struct Providers {
            providers: BTreeMap<String, Provider>,
        }
        #[derive(Deserialize)]
        struct Provider {
            proxies: Option<Vec<Node>>,
        }
        #[derive(Deserialize)]
        struct Node {
            name: String,
        }
        let list: Providers = decode(self.get("/providers/proxies", 4)?)?;
        for (name, p) in list.providers {
            if p.proxies.iter().flatten().any(|n| n.name == node) {
                return segment(&name);
            }
        }
        bail!("内核未找到该节点，请刷新分组")
    }

    pub(crate) fn rule_response<T: DeserializeOwned>(&self) -> Result<T> {
        if let Some(scope) = &self.poll {
            return scope.projected(
                self.port,
                &self.secret,
                "/rules",
                MAX_RESPONSE,
                Duration::from_secs(4),
            );
        }
        decode(self.get("/rules", 4)?)
    }

    pub fn rules(&self) -> Result<Vec<Rule>> {
        #[derive(Deserialize)]
        struct Rules {
            rules: Vec<Rule>,
        }
        Ok(decode::<Rules>(self.get("/rules", 4)?)?.rules)
    }

    fn brief<T: DeserializeOwned>(&self, path: &str, seconds: u64) -> Result<T> {
        if let Some(scope) = &self.poll {
            return scope.projected(
                self.port,
                &self.secret,
                path,
                MAX_RESPONSE,
                Duration::from_secs(seconds),
            );
        }
        let mut loan = traffic_pool::Loan::take();
        let code = crate::loopback::request_to(
            self.port,
            &self.secret,
            "GET",
            path,
            None,
            MAX_RESPONSE,
            Duration::from_secs(seconds),
            &mut loan.buf,
        )?;
        checked((code, ()))?;
        serde_json::from_slice(&loan.buf).map_err(|_| {
            if self.poll.is_some() {
                crate::loopback::poll_http::forget();
            }
            anyhow!("内核返回的数据格式异常")
        })
    }
    pub fn traffic(&self) -> Result<Traffic> {
        self.brief("/connections", 2)
    }

    pub fn memory(&self) -> Result<(u64, u64)> {
        crate::loopback::read_memory_once(self.port, &self.secret)
    }

    pub(crate) fn close_all_connections_direct(&self) -> Result<()> {
        crate::loopback::delete_all_connections(self.port, &self.secret)
    }

    pub(crate) fn flush_cache_direct(&self, fakeip: bool, dns: bool) -> Result<()> {
        if fakeip {
            crate::loopback::flush_cache_path(self.port, &self.secret, "/cache/fakeip/flush")?;
        }
        if dns {
            crate::loopback::flush_cache_path(self.port, &self.secret, "/cache/dns/flush")?;
        }
        Ok(())
    }

    pub(crate) fn reload_config_raw(&self, yaml: &str) -> Result<()> {
        let data = serde_json::to_vec(&json!({ "payload": yaml }))
            .map_err(|_| anyhow!("无法编码内核请求"))?;
        checked(crate::loopback::request(
            self.port,
            &self.secret,
            "PUT",
            "/configs?force=true",
            Some(&data),
            MAX_RESPONSE,
            Duration::from_secs(15),
        )?)?;
        Ok(())
    }

    pub(crate) fn connections_raw(&self) -> Result<String> {
        let bytes = checked(crate::loopback::request(
            self.port,
            &self.secret,
            "GET",
            "/connections",
            None,
            8 * 1024 * 1024,
            Duration::from_secs(2),
        )?)?;
        String::from_utf8(bytes).map_err(|_| anyhow!("连接快照编码异常"))
    }

    pub(crate) fn log_sample_sanitized(
        &self,
    ) -> Result<(Vec<(String, String, String)>, usize, bool, bool)> {
        crate::loopback::sample_warning_logs_once(self.port, &self.secret)
    }
    // Tests may read a projection without granting manual actions. Desktop
    // snapshots additionally check IDs across the complete response.
    #[cfg(test)]
    pub(crate) fn connections<T: DeserializeOwned>(&self) -> Result<T> {
        decode(self.get("/connections", 2)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        thread,
    };

    type Step = (&'static str, &'static str, &'static str, &'static str);

    // Own a unique loopback socket per test. No real core or internet required.
    fn run_mock(steps: Vec<Step>, exercise: impl FnOnce(Api)) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let api = Api::new(listener.local_addr().unwrap().port(), "mock-token").unwrap();
        let task = thread::spawn(move || {
            for (endpoint, body, code, reply) in steps {
                let (mut sock, _) = listener.accept().unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut reader = BufReader::new(&sock);
                let mut lines = (&mut reader).lines().map(Result::unwrap);
                assert_eq!(lines.next().unwrap(), format!("{endpoint} HTTP/1.1"));
                let mut len = 0;
                let mut authenticated = false;
                for line in lines.take_while(|l| !l.is_empty()) {
                    let (key, value) = line.split_once(':').unwrap();
                    if key.eq_ignore_ascii_case("authorization") {
                        authenticated = value.trim() == "Bearer mock-token";
                    } else if key.eq_ignore_ascii_case("content-length") {
                        len = value.trim().parse::<usize>().unwrap();
                    }
                }
                assert!(authenticated);
                let mut bytes = vec![0; len];
                reader.read_exact(&mut bytes).unwrap();
                assert_eq!(bytes, body.as_bytes());
                write!(
                    sock,
                    "HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                )
                .unwrap();
            }
        });
        exercise(api);
        task.join().unwrap();
    }

    #[test]
    fn global_orders_even_if_hidden_and_ties_are_stable() {
        for hidden in [false, true] {
            let mut input = json!({"proxies":{"GLOBAL":{"type":"selector","all":["A","Z","A"],"hidden":hidden}}});
            for k in ["z", "global", "Z", "A"] {
                input["proxies"][k] = json!({"type":"sElEcToR","all":[]});
            }
            let groups = serde_json::from_value::<ProxyList>(input)
                .unwrap()
                .into_groups();
            let mut names = vec!["Z", "A", "global", "z"];
            if !hidden {
                names.push("GLOBAL");
            }
            assert_eq!(
                groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
                names
            );
            assert!(groups.iter().all(|g| g.selectable));
        }
    }

    #[test]
    fn names_are_utf8_encoded_path_segments() {
        assert_eq!(
            segment("星🌟 +/?#%\\\n").unwrap(),
            "%E6%98%9F%F0%9F%8C%9F%20%2B%2F%3F%23%25%5C%0A"
        );
        for name in ["", ".", ".."] {
            assert!(segment(name).is_err());
        }
        assert!(Api::new(0, "token").is_err());
        assert!(Api::new(1, "header\r\ninjection").is_err());
        assert!(Api::new(1, "").is_err());
        assert!(mode_name("invalid").is_err());
    }

    #[test]
    fn parses_group_order_and_ignores_plain_nodes() {
        let list: ProxyList = serde_json::from_str(
            r#"{"proxies":{
              "GLOBAL":{"type":"Selector","all":["Z","A","节点"]},
              "节点":{"type":"Direct"},
              "隐藏":{"type":"Selector","hidden":true,"all":[]},
              "A":{"type":"LoadBalance","all":["节点"]},
              "Z":{"type":"Selector","all":["节点"],"now":"节点"}
            }}"#,
        )
        .unwrap();
        let groups = list.into_groups();
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].name, "Z");
        assert_eq!(groups[0].now, "节点");
        assert_eq!(groups[0].nodes, ["节点"]);
        assert!(groups[0].selectable);
        assert_eq!(groups[1].kind, "LoadBalance");
        assert!(!groups[1].selectable);
        assert_eq!(groups[2].name, "GLOBAL");
    }

    #[test]
    fn parses_traffic_without_touching_connection_details() {
        for (data, n) in [
            ("null", 0),
            ("[]", 0),
            (r#"[{},{"metadata":{"port":42}}]"#, 2),
        ] {
            let payload = format!(
                r#"{{"connections":{data},"uploadTotal":9007199254740993,"downloadTotal":99}}"#
            );
            let t: Traffic = serde_json::from_str(&payload).unwrap();
            assert_eq!((t.up, t.down, t.connections), (9007199254740993, 99, n));
        }
    }

    #[test]
    fn requests_use_auth_json_and_escaped_names() {
        run_mock(
            vec![
                ("GET /version", "", "200 OK", r#"{"version":"v-test"}"#),
                ("GET /configs", "", "200 OK", r#"{"mode":"Rule"}"#),
                (
                    "PATCH /configs",
                    r#"{"mode":"global"}"#,
                    "204 No Content",
                    "",
                ),
                (
                    "PUT /proxies/%E7%BB%84%20%2B%2F%25",
                    r#"{"name":"节点\"\n🌟"}"#,
                    "204 No Content",
                    "",
                ),
                (
                    "GET /rules",
                    "",
                    "200 OK",
                    r#"{"rules":[{"type":"Match","payload":"","proxy":"DIRECT"}]}"#,
                ),
            ],
            |api| {
                assert_eq!(api.version().unwrap(), "v-test");
                assert_eq!(api.mode().unwrap(), "rule");
                api.set_mode("GLOBAL").unwrap();
                api.select("组 +/%", "节点\"\n🌟").unwrap();
                let rules = api.rules().unwrap();
                assert_eq!(rules[0].kind, "Match");
                assert_eq!(rules[0].proxy, "DIRECT");
            },
        );
    }

    #[test]
    fn provider_only_delay_uses_provider_endpoint() {
        run_mock(
            vec![
                ("GET /proxies/a%2Fb/delay?timeout=5000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204", "", "404 Not Found", ""),
                ("GET /providers/proxies", "", "200 OK", r#"{"providers":{"p 1":{"proxies":[{"name":"a/b"}]}}}"#),
                ("GET /providers/proxies/p%201/a%2Fb/healthcheck?timeout=5000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204", "", "200 OK", r#"{"delay":42}"#),
            ],
            |api| assert_eq!(api.delay("a/b").unwrap(), 42),
        );
    }

    #[test]
    fn errors_do_not_echo_secret_or_invalid_data() {
        run_mock(
            vec![
                ("GET /version", "", "401 Unauthorized", "mock-token"),
                ("GET /version", "", "200 OK", "mock-token"),
            ],
            |api| {
                for _ in 0..2 {
                    let err = api.version().unwrap_err();
                    assert!(!format!("{err:#}").contains("mock-token"));
                }
            },
        );
    }
}
