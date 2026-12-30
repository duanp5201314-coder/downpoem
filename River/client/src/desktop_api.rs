//! The SCM binary imports api.rs directly. Inspection capabilities only exist
//! in the desktop target, with no corresponding service or pipe dispatch.
include!("api.rs");

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ProviderInfo {
    pub name: String,
    pub vehicle: String,
    pub behavior: String,
    pub count: usize,
    pub updated_at: String,
}

fn delay_query(url: &str, timeout_ms: u32) -> String {
    let target = if crate::profiles::valid_latency_url(url) {
        url.trim()
    } else {
        DEFAULT_LATENCY_URL
    };
    let timeout = timeout_ms.clamp(1000, 15000);
    let encoded = percent_encoding::utf8_percent_encode(target, percent_encoding::NON_ALPHANUMERIC);
    format!("?timeout={timeout}&url={encoded}")
}

impl Api {
    pub(crate) fn activity_scope(&self) -> Result<&crate::loopback::poll_http::Scope> {
        self.poll
            .as_ref()
            .ok_or_else(|| anyhow!("请重新读取本机连接"))
    }

    pub(crate) fn current_connections(
        &self,
        scope: &crate::loopback::poll_http::Scope,
    ) -> Result<Vec<u8>> {
        ensure!(
            self.activity_scope()?.same_session(scope),
            "内核已更换，请刷新快照"
        );
        match self.get("/connections", 2)? {
            (408 | 504, _) => bail!("连接快照读取超时"),
            response => checked(response),
        }
    }

    pub(crate) fn disconnect_one(
        &self,
        scope: &crate::loopback::poll_http::Scope,
        id: &crate::loopback::inspection::ConnectionId,
        allowed: impl FnOnce() -> bool,
    ) -> Result<()> {
        ensure!(
            self.activity_scope()?.same_session(scope),
            "内核已更换，请刷新快照"
        );
        crate::loopback::inspection::disconnect_one(self.port, &self.secret, id, allowed)
    }

    pub(crate) fn close_all_connections(&self) -> Result<()> {
        self.activity_scope()?;
        crate::loopback::inspection::disconnect_all(self.port, &self.secret)
    }

    pub(crate) fn flush_fakeip(&self) -> Result<()> {
        self.activity_scope()?;
        crate::loopback::inspection::flush_fakeip(self.port, &self.secret)
    }

    pub(crate) fn flush_dns(&self) -> Result<()> {
        self.activity_scope()?;
        crate::loopback::inspection::flush_dns(self.port, &self.secret)
    }

    pub(crate) fn reload_config(&self, yaml: &str) -> Result<()> {
        self.activity_scope()?;
        let data =
            serde_json::to_vec(&json!({ "payload": yaml })).map_err(|_| anyhow!("无法编码内核请求"))?;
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

    pub(crate) fn delay_with(&self, node: &str, url: &str, timeout_ms: u32) -> Result<u64> {
        #[derive(Deserialize)]
        struct Delay {
            delay: u64,
        }
        let name = segment(node)?;
        let query = delay_query(url, timeout_ms);
        let wait_secs = (u64::from(timeout_ms.clamp(1000, 15000)) / 1000 + 3).max(6);
        let probe = |path: String| self.get(&format!("{path}{query}"), wait_secs);
        let mut res = probe(format!("/proxies/{name}/delay"))?;
        if res.0 == 404 {
            let provider = self.provider_for(node)?;
            res = probe(format!("/providers/proxies/{provider}/{name}/healthcheck"))?;
        }
        let ms = decode::<Delay>(res)?.delay;
        ensure!(ms > 0, "节点不可达");
        Ok(ms)
    }

    pub(crate) fn group_delay(
        &self,
        group: &str,
        url: &str,
        timeout_ms: u32,
    ) -> Result<BTreeMap<String, u64>> {
        let name = segment(group)?;
        let query = delay_query(url, timeout_ms);
        let wait_secs = (u64::from(timeout_ms.clamp(1000, 15000)) / 1000 + 5).max(8);
        decode(self.get(&format!("/group/{name}/delay{query}"), wait_secs)?)
    }

    pub(crate) fn proxy_providers(&self) -> Result<Vec<ProviderInfo>> {
        #[derive(Deserialize)]
        struct Resp {
            #[serde(default)]
            providers: BTreeMap<String, Entry>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Entry {
            #[serde(default)]
            vehicle_type: String,
            #[serde(default)]
            updated_at: String,
            #[serde(default)]
            proxies: Vec<IgnoredAny>,
        }
        let resp: Resp = decode(self.get("/providers/proxies", 4)?)?;
        Ok(resp
            .providers
            .into_iter()
            .filter(|(name, e)| name != "default" && !e.vehicle_type.eq_ignore_ascii_case("Compatible"))
            .map(|(name, e)| ProviderInfo {
                name,
                vehicle: e.vehicle_type,
                behavior: String::new(),
                count: e.proxies.len(),
                updated_at: e.updated_at,
            })
            .collect())
    }

    pub(crate) fn rule_providers(&self) -> Result<Vec<ProviderInfo>> {
        #[derive(Deserialize)]
        struct Resp {
            #[serde(default)]
            providers: BTreeMap<String, Entry>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Entry {
            #[serde(default)]
            vehicle_type: String,
            #[serde(default)]
            behavior: String,
            #[serde(default)]
            rule_count: usize,
            #[serde(default)]
            updated_at: String,
        }
        let resp: Resp = decode(self.get("/providers/rules", 4)?)?;
        Ok(resp
            .providers
            .into_iter()
            .map(|(name, e)| ProviderInfo {
                name,
                vehicle: e.vehicle_type,
                behavior: e.behavior,
                count: e.rule_count,
                updated_at: e.updated_at,
            })
            .collect())
    }

    pub(crate) fn update_proxy_provider(&self, name: &str) -> Result<()> {
        checked(crate::loopback::request(
            self.port,
            &self.secret,
            "PUT",
            &format!("/providers/proxies/{}", segment(name)?),
            None,
            MAX_RESPONSE,
            Duration::from_secs(20),
        )?)?;
        Ok(())
    }

    pub(crate) fn update_rule_provider(&self, name: &str) -> Result<()> {
        checked(crate::loopback::request(
            self.port,
            &self.secret,
            "PUT",
            &format!("/providers/rules/{}", segment(name)?),
            None,
            MAX_RESPONSE,
            Duration::from_secs(20),
        )?)?;
        Ok(())
    }

    pub(crate) fn warning_stream(
        &self,
        cancel: &std::sync::Arc<crate::loopback::inspection::Cancel>,
    ) -> Result<crate::loopback::inspection::Stream> {
        self.activity_scope()?;
        crate::loopback::inspection::open(self.port, &self.secret, cancel)
    }
}
