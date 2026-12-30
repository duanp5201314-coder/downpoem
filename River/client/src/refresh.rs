//! Opt-in subscription settings. Never copy proxy routing, an exception for
//! invalid certificates, authentication headers, or a scheduled job.
use anyhow::{anyhow, ensure, Result};
use reqwest::{header::HeaderValue, redirect::Policy, Url};
use serde::{Deserialize, Serialize};
use serde_yaml::Value;

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Hints {
    agent: Option<String>,
    minutes: Option<u32>,
    enabled: bool,
}

const DEFAULT: &str = concat!("Mihomo/1.19 River/", env!("CARGO_PKG_VERSION"));

fn header(s: &str) -> Result<HeaderValue> {
    ensure!(
        (1..=256).contains(&s.len())
            && s.trim() == s
            && s.as_bytes().iter().all(|c| matches!(c, b' '..=b'~')),
        "订阅 User-Agent 必须为 1 至 256 字节的可打印 ASCII 文本"
    );
    let mut value = HeaderValue::from_str(s).map_err(|_| anyhow!("订阅 User-Agent 格式无效"))?;
    value.set_sensitive(true);
    Ok(value)
}

fn allowed(origin: &Url, target: &Url) -> bool {
    origin.scheme() == "https"
        && target.scheme() == "https"
        && origin.origin() == target.origin()
        && target.username().is_empty()
        && target.password().is_none()
}

pub(crate) fn request_settings(custom: Option<&str>) -> Result<(HeaderValue, Policy)> {
    match custom {
        Some(agent) => Ok((
            header(agent)?,
            Policy::custom(|attempt| {
                if attempt.previous().len() <= 4
                    && attempt
                        .previous()
                        .first()
                        .is_some_and(|from| allowed(from, attempt.url()))
                {
                    attempt.follow()
                } else {
                    attempt.stop()
                }
            }),
        )),
        None => Ok((HeaderValue::from_static(DEFAULT), Policy::limited(4))),
    }
}

impl Hints {
    // The second return value marks a setting that requires manual review.
    pub(crate) fn inspect(value: &Value) -> (Self, bool) {
        if value.is_null() {
            return (Self::default(), false);
        }
        if !value.is_mapping() {
            return (Self::default(), true);
        }
        let mut review = false;
        for key in ["with_proxy", "self_proxy", "danger_accept_invalid_certs"] {
            if value
                .get(key)
                .is_some_and(|x| !x.is_null() && x.as_bool() != Some(false))
            {
                review = true;
            }
        }
        let agent = match value.get("user_agent") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.is_empty() => None,
            Some(Value::String(s)) if header(s).is_ok() => Some(s.to_owned()),
            _ => {
                review = true;
                None
            }
        };
        let use_interval = match value.get("allow_auto_update") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(b)) => *b,
            _ => {
                review = true;
                false
            }
        };
        let minutes = if use_interval {
            match value.get("update_interval") {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(0) => None,
                    Some(n @ 15..=10080) => Some(n as u32),
                    _ => {
                        review = true;
                        None
                    }
                },
            }
        } else {
            None
        };
        (
            Self {
                enabled: agent.is_some(),
                agent,
                minutes,
            },
            review,
        )
    }
    pub(crate) fn verify(&self, has_url: bool) -> Result<()> {
        ensure!(
            (has_url || self.is_empty())
                && (!self.enabled || self.agent.is_some())
                && self.minutes.is_none_or(|n| (15..=10080).contains(&n)),
            "订阅更新参数无效"
        );
        if let Some(agent) = &self.agent {
            header(agent)?;
        }
        Ok(())
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.agent.is_none() && !self.enabled && self.minutes.is_none()
    }
    pub(crate) fn has_agent(&self) -> bool {
        self.agent.is_some()
    }
    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }
    pub(crate) fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled && self.agent.is_some();
    }
    pub(crate) fn for_download(&self) -> Option<String> {
        self.enabled.then(|| self.agent.clone()).flatten()
    }
    pub(crate) fn minutes(&self) -> Option<u32> {
        self.minutes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bound_header_redirects_and_intervals() {
        let valid = Url::parse("https://example.invalid/p").unwrap();
        for (next, wanted) in [
            ("https://example.invalid:443/next", true),
            ("https://example.invalid:444/next", false),
            ("https://other.invalid/next", false),
            ("http://example.invalid/next", false),
            ("https://a@example.invalid/next", false),
        ] {
            assert_eq!(allowed(&valid, &Url::parse(next).unwrap()), wanted);
        }
        assert!(header("A\r\nX: 1").is_err());
        assert!(header(&"a".repeat(256)).is_ok());
        assert!(header(&"a".repeat(257)).is_err());
        let data: Value = serde_yaml::from_str("{user_agent: Demo, update_interval: 90}").unwrap();
        let (mut h, review) = Hints::inspect(&data);
        assert!(!review && h.enabled() && h.minutes() == Some(90));
        assert_eq!(h.for_download().as_deref(), Some("Demo"));
        h.set_enabled(false);
        assert!(h.has_agent() && h.for_download().is_none());
        assert!(h.verify(false).is_err());
    }
}
