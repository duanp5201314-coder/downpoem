// Bounded HTTP/1.1 for River's local controller. Updates are always single-use.
// Only read-only polling and rules of a verified session can share one connection.
// No DNS, proxy, redirects, decompression or background worker.
#[path = "poll_http.rs"]
pub(crate) mod poll_http;
use anyhow::{anyhow, ensure, Result};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    time::{Duration, Instant},
};

const MAX_HEAD: usize = 32 * 1024;
const MAX_BODY: usize = 32 * 1024 * 1024;
const BAD_FRAME: &str = "内核响应格式无效";
const TOO_LARGE: &str = "内核响应过大";
const BAD_INPUT: &str = "内核控制参数无效";
const TIMEOUT: &str = "内核请求超时";

fn transport_error(e: io::Error) -> anyhow::Error {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => anyhow!(TIMEOUT),
        _ => anyhow!("无法连接本地内核"),
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|t| !t.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

// Refresh the kernel's blocking timeout before every socket operation so that
// a peer sending occasional bytes cannot keep a request open indefinitely.
struct Timed {
    socket: TcpStream,
    deadline: Instant,
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket
            .set_read_timeout(Some(remaining(self.deadline)?))?;
        self.socket.read(buf)
    }
}

impl Timed {
    fn send(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            self.socket
                .set_write_timeout(Some(remaining(self.deadline)?))?;
            match self.socket.write(data)? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                n => data = &data[n..],
            }
        }
        Ok(())
    }
}

fn header(port: u16, secret: &str, method: &str, path: &str, len: Option<usize>) -> Result<String> {
    make_header(port, secret, method, path, len, false)
}
fn make_header(
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    len: Option<usize>,
    persist: bool,
) -> Result<String> {
    let connection = if persist { "keep-alive" } else { "close" };
    ensure!(
        port != 0
            && !secret.is_empty()
            && secret.len() <= 1024
            && secret.bytes().all(|c| c.is_ascii_graphic())
            && matches!(method, "GET" | "PATCH" | "PUT")
            && path.starts_with('/')
            && !path.starts_with("//")
            && path.len() <= 64 * 1024
            && path
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'#')),
        BAD_INPUT
    );
    let mut h = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\n\
         Connection: {connection}\r\nAccept-Encoding: identity\r\n"
    );
    if let Some(n) = len {
        h.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {n}\r\n"
        ));
    }
    h.push_str("\r\n");
    Ok(h)
}

pub(crate) fn request(
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    limit: usize,
    timeout: Duration,
) -> Result<(u16, Vec<u8>)> {
    let mut bytes = Vec::new();
    let code = request_to(port, secret, method, path, body, limit, timeout, &mut bytes)?;
    Ok((code, bytes))
}

pub(crate) fn request_to(
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    limit: usize,
    timeout: Duration,
    target: &mut Vec<u8>,
) -> Result<u16> {
    ensure!(target.is_empty(), BAD_INPUT);
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow!(BAD_INPUT))?;
    let head = header(port, secret, method, path, body.map(<[u8]>::len))?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let connect = remaining(deadline)
        .map_err(transport_error)?
        .min(Duration::from_millis(600));
    let socket = TcpStream::connect_timeout(&addr, connect).map_err(transport_error)?;
    let mut stream = Timed { socket, deadline };
    stream.send(head.as_bytes()).map_err(transport_error)?;
    if let Some(bytes) = body {
        stream.send(bytes).map_err(transport_error)?;
    }
    let result = response_to(
        &mut BufReader::with_capacity(4096, stream),
        limit.min(MAX_BODY),
        target,
    )?;
    remaining(deadline).map_err(transport_error)?;
    Ok(result)
}

fn connect_timed(port: u16, timeout: Duration) -> Result<(Timed, Instant)> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow!(BAD_INPUT))?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let connect = remaining(deadline)
        .map_err(transport_error)?
        .min(Duration::from_millis(500));
    let socket = TcpStream::connect_timeout(&addr, connect).map_err(transport_error)?;
    Ok((Timed { socket, deadline }, deadline))
}

fn parse_memory_line(line: &[u8]) -> Result<(u64, u64)> {
    #[derive(serde::Deserialize)]
    struct MemorySample {
        inuse: u64,
        #[serde(default)]
        oslimit: u64,
    }
    let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
    let sample: MemorySample =
        serde_json::from_slice(trimmed).map_err(|_| anyhow!("内核内存数据格式异常"))?;
    Ok((sample.inuse, sample.oslimit))
}

/// Reads a single newline-delimited JSON sample from Mihomo's streaming `/memory` endpoint.
pub(crate) fn read_memory_once(port: u16, secret: &str) -> Result<(u64, u64)> {
    let head = header(port, secret, "GET", "/memory", None)?;
    let (mut stream, deadline) = connect_timed(port, Duration::from_millis(1800))?;
    stream.send(head.as_bytes()).map_err(transport_error)?;
    let mut reader = BufReader::with_capacity(4096, stream);
    let mut body = streamed::Body::new(&mut reader, 8192)?;
    let mut line = Vec::with_capacity(128);
    let mut chunk = [0u8; 256];
    while line.len() < 4096 {
        let n = body.next(&mut chunk)?;
        if n == 0 {
            break;
        }
        if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
            line.extend_from_slice(&chunk[..pos]);
            break;
        }
        ensure!(line.len() + n <= 4096, TOO_LARGE);
        line.extend_from_slice(&chunk[..n]);
    }
    remaining(deadline).map_err(transport_error)?;
    ensure!(!line.is_empty(), BAD_FRAME);
    parse_memory_line(&line)
}

pub(crate) fn delete_all_connections(port: u16, secret: &str) -> Result<()> {
    ensure!(
        port != 0
            && !secret.is_empty()
            && secret.len() <= 1024
            && secret.bytes().all(|c| c.is_ascii_graphic()),
        BAD_INPUT
    );
    let head = format!(
        "DELETE /connections HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\n\
         Connection: close\r\nAccept-Encoding: identity\r\n\r\n"
    );
    let (mut stream, deadline) = connect_timed(port, Duration::from_millis(1500))?;
    stream.send(head.as_bytes()).map_err(transport_error)?;
    let mut body = Vec::new();
    let status = response_to(&mut BufReader::with_capacity(4096, stream), 4096, &mut body)?;
    crate::api::checked((status, ()))?;
    ensure!(matches!(status, 200 | 204), "内核未确认断开全部连接");
    remaining(deadline).map_err(transport_error)?;
    Ok(())
}

pub(crate) fn flush_cache_path(port: u16, secret: &str, path: &'static str) -> Result<()> {
    ensure!(
        port != 0
            && !secret.is_empty()
            && secret.len() <= 1024
            && secret.bytes().all(|c| c.is_ascii_graphic())
            && matches!(path, "/cache/fakeip/flush" | "/cache/dns/flush"),
        BAD_INPUT
    );
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\n\
         Content-Length: 0\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n"
    );
    let (mut stream, deadline) = connect_timed(port, Duration::from_millis(2000))?;
    stream.send(head.as_bytes()).map_err(transport_error)?;
    let mut body = Vec::new();
    let status = response_to(&mut BufReader::with_capacity(4096, stream), 4096, &mut body)?;
    crate::api::checked((status, ()))?;
    ensure!(matches!(status, 200 | 204), "内核未确认清理缓存");
    remaining(deadline).map_err(transport_error)?;
    Ok(())
}

fn classify_sanitized_log(line: &[u8]) -> Option<(String, String, String)> {
    if line.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    #[derive(serde::Deserialize)]
    struct Record {
        #[serde(rename = "type")]
        level: String,
        payload: String,
    }
    let Record { level, payload } = serde_json::from_slice(line).ok()?;
    let level = match level.as_str() {
        "warning" | "warn" => "警告",
        "error" => "错误",
        "fatal" => "严重",
        _ => return None,
    };
    let category = match payload.split_ascii_whitespace().next() {
        Some("[TCP]") => "TCP 连接",
        Some("[UDP]") => "UDP 连接",
        Some("[DNS]") => "DNS 解析",
        Some("[Provider]" | "[ProxyProvider]" | "[RuleProvider]") => "提供者",
        Some("[Rule]" | "[Rules]") => "规则",
        Some("[Sniffer]") => "流量识别",
        Some("[Config]") => "配置",
        Some("[TLS]") => "TLS 握手",
        _ => "其他",
    };
    let reason =
        if payload.ends_with("i/o timeout") || payload.ends_with("context deadline exceeded") {
            "请求超时"
        } else if payload.ends_with("no such host") {
            "找不到主机"
        } else if payload.ends_with("connection refused") {
            "连接被拒绝"
        } else if payload.ends_with("connection reset by peer") {
            "连接被重置"
        } else if payload.ends_with("network is unreachable") {
            "网络不可达"
        } else if payload.ends_with("TLS handshake timeout") {
            "握手超时"
        } else {
            "详情已隐藏"
        };
    Some((level.into(), category.into(), reason.into()))
}

/// Bounded, sanitized 2.5-second warning log sample used by v2 RiverTun diagnostics.
/// Never returns raw payload strings, hosts, IPs, or credentials.
pub(crate) fn sample_warning_logs_once(
    port: u16,
    secret: &str,
) -> Result<(Vec<(String, String, String)>, usize, bool, bool)> {
    struct Watch<'a, R> {
        inner: R,
        timed_out: &'a std::cell::Cell<bool>,
    }
    impl<R: Read> Read for Watch<'_, R> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let res = self.inner.read(out);
            if let Err(e) = &res {
                if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
                    self.timed_out.set(true);
                }
            }
            res
        }
    }
    let head = header(port, secret, "GET", "/logs?level=warning", None)?;
    let (mut stream, _) = connect_timed(port, Duration::from_millis(600))?;
    stream.send(head.as_bytes()).map_err(transport_error)?;
    let deadline = Instant::now() + Duration::from_millis(2500);
    stream.deadline = deadline;
    let timed_out = std::cell::Cell::new(false);
    let mut reader = BufReader::with_capacity(
        4096,
        Watch {
            inner: stream,
            timed_out: &timed_out,
        },
    );
    let mut events = Vec::new();
    let mut skipped = 0usize;
    let mut capped = false;
    let mut body = match streamed::Body::new(&mut reader, MAX_BODY) {
        Ok(b) => b,
        Err(_) if timed_out.get() => return Ok((events, skipped, capped, true)),
        Err(e) => return Err(e),
    };
    let mut chunk = [0u8; 4096];
    let mut line = Vec::with_capacity(256);
    let mut overlong = false;
    let mut pending_cr = false;
    let mut left = 64 * 1024usize;
    while Instant::now() < deadline {
        let n = chunk.len().min(left);
        let count = match body.next(&mut chunk[..n]) {
            Ok(0) => break,
            Ok(c) => c,
            Err(_) if timed_out.get() => break,
            Err(e) => return Err(e),
        };
        left -= count;
        for &byte in &chunk[..count] {
            match byte {
                b'\n' => {
                    pending_cr = false;
                    if overlong {
                        skipped += 1;
                    } else if !line.is_empty() {
                        if let Some(ev) = classify_sanitized_log(&line) {
                            events.push(ev);
                        } else {
                            skipped += 1;
                        }
                    }
                    if events.len() == 32 {
                        capped = true;
                        return Ok((events, skipped, capped, false));
                    }
                    line.clear();
                    overlong = false;
                }
                _ if overlong => {}
                _ => {
                    if pending_cr {
                        overlong = true;
                    } else if byte == b'\r' {
                        pending_cr = true;
                    } else if line.len() == 4096 {
                        overlong = true;
                    } else {
                        line.push(byte);
                    }
                }
            }
        }
        if left == 0 {
            capped = true;
            break;
        }
    }
    if overlong || pending_cr || !line.is_empty() {
        skipped += 1;
    }
    Ok((events, skipped, capped, false))
}

fn line<'a>(r: &mut impl BufRead, buf: &'a mut Vec<u8>, budget: &mut usize) -> Result<&'a str> {
    buf.clear();
    let n = r
        .take((*budget).min(MAX_HEAD) as u64)
        .read_until(b'\n', buf)
        .map_err(transport_error)?;
    ensure!(buf.ends_with(b"\r\n"), BAD_FRAME);
    *budget -= n;
    buf.truncate(n - 2);
    ensure!(
        buf.iter().all(|b| matches!(*b, b'\t' | b' '..=b'~')),
        BAD_FRAME
    );
    std::str::from_utf8(buf).map_err(|_| anyhow!(BAD_FRAME))
}

fn field(s: &str) -> Result<(&str, &str)> {
    let (k, v) = s.split_once(':').ok_or_else(|| anyhow!(BAD_FRAME))?;
    ensure!(
        !k.is_empty()
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(&b)),
        BAD_FRAME
    );
    Ok((k, v.trim()))
}

// None means a close-delimited body. Never allocate a peer-declared amount
// until bytes have arrived. A short fixed-size body is an error, not EOF.
fn append(
    r: &mut impl BufRead,
    data: &mut Vec<u8>,
    mut left: Option<usize>,
    limit: usize,
) -> Result<()> {
    ensure!(
        data.len() <= limit && left.unwrap_or(0) <= limit - data.len(),
        TOO_LARGE
    );
    while left != Some(0) {
        let bytes = r.fill_buf().map_err(transport_error)?;
        if bytes.is_empty() {
            ensure!(left.is_none(), BAD_FRAME);
            break;
        }
        let n = bytes.len().min(left.unwrap_or(usize::MAX));
        ensure!(n <= limit - data.len(), TOO_LARGE);
        // A short first read can otherwise cause the last growth to overshoot
        // the body limit. Grow only as bytes arrive, even for declared sizes.
        let needed = data.len() + n;
        if needed > data.capacity() {
            let target = data
                .capacity()
                .saturating_mul(2)
                .max(needed)
                .max(64)
                .min(limit);
            let bound = crate::api::traffic_pool::BOUND;
            let target = if needed <= bound {
                target.min(bound)
            } else {
                target
            };
            data.try_reserve_exact(target - data.len())
                .map_err(|_| anyhow!("服务内存不足"))?;
        }
        data.extend_from_slice(&bytes[..n]);
        r.consume(n);
        if let Some(count) = &mut left {
            *count -= n;
        }
    }
    Ok(())
}

#[cfg(test)]
fn response(r: &mut impl BufRead, limit: usize) -> Result<(u16, Vec<u8>)> {
    let mut v = Vec::new();
    let code = response_to(r, limit, &mut v)?;
    Ok((code, v))
}
fn response_to(r: &mut impl BufRead, limit: usize, data: &mut Vec<u8>) -> Result<u16> {
    frame(r, limit, data, false).map(|(code, _)| code)
}
#[path = "streamed.rs"]
mod streamed;
struct Head {
    code: u16,
    reuse: bool,
    chunked: bool,
    length: Option<usize>,
    buf: Vec<u8>,
    budget: usize,
}
fn head(r: &mut impl BufRead, poll: bool) -> Result<Head> {
    let mut buf = Vec::with_capacity(128);
    let mut budget = MAX_HEAD;
    let mut status = line(r, &mut buf, &mut budget)?.split(' ');
    let proto = status.next();
    ensure!(matches!(proto, Some("HTTP/1.1" | "HTTP/1.0")), BAD_FRAME);
    let mut reuse = poll && proto == Some("HTTP/1.1");
    let raw = status.next().ok_or_else(|| anyhow!(BAD_FRAME))?;
    ensure!(
        raw.len() == 3 && raw.bytes().all(|b| b.is_ascii_digit()),
        BAD_FRAME
    );
    let code = raw.parse::<u16>().map_err(|_| anyhow!(BAD_FRAME))?;
    // Keep 404 for the provider fallback, but never follow a redirect.
    ensure!(matches!(code, 200..=299 | 400..=599), BAD_FRAME);
    let mut length = None;
    let mut chunked = false;
    loop {
        let s = line(r, &mut buf, &mut budget)?;
        if s.is_empty() {
            break;
        }
        let (k, v) = field(s)?;
        if k.eq_ignore_ascii_case("content-length") {
            ensure!(
                !chunked && length.is_none() && v.bytes().all(|b| b.is_ascii_digit()),
                BAD_FRAME
            );
            length = Some(v.parse::<usize>().map_err(|_| anyhow!(BAD_FRAME))?);
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            ensure!(
                !chunked && length.is_none() && v.eq_ignore_ascii_case("chunked"),
                BAD_FRAME
            );
            chunked = true;
        } else if k.eq_ignore_ascii_case("content-encoding") {
            ensure!(v.eq_ignore_ascii_case("identity"), BAD_FRAME);
        } else if k.eq_ignore_ascii_case("connection") {
            reuse &= v.eq_ignore_ascii_case("keep-alive");
        } else if k.eq_ignore_ascii_case("upgrade") {
            reuse = false;
        }
    }
    Ok(Head {
        code,
        reuse,
        chunked,
        length,
        buf,
        budget,
    })
}
fn frame(
    r: &mut impl BufRead,
    limit: usize,
    data: &mut Vec<u8>,
    poll: bool,
) -> Result<(u16, bool)> {
    ensure!(data.is_empty(), BAD_INPUT);
    let Head {
        code,
        mut reuse,
        chunked,
        length,
        mut buf,
        mut budget,
    } = head(r, poll)?;
    if poll && code >= 400 {
        return Ok((code, false));
    }
    if code == 204 {
        ensure!(!chunked && length.unwrap_or(0) == 0, BAD_FRAME);
    } else if !chunked {
        append(r, data, length, length.unwrap_or(limit).min(limit))?;
    } else {
        // Independently cap framing overhead, including optional chunk extensions.
        let mut framing = 2 * 1024 * 1024;
        loop {
            let s = line(r, &mut buf, &mut framing)?;
            let hex = s.split(';').next().unwrap_or_default();
            ensure!(
                !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()),
                BAD_FRAME
            );
            let n = usize::from_str_radix(hex, 16).map_err(|_| anyhow!(BAD_FRAME))?;
            if n == 0 {
                break;
            }
            append(r, data, Some(n), limit)?;
            ensure!(line(r, &mut buf, &mut framing)?.is_empty(), BAD_FRAME);
        }
        loop {
            let s = line(r, &mut buf, &mut budget)?;
            if s.is_empty() {
                break;
            }
            let (k, _) = field(s)?;
            if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("upgrade") {
                reuse = false;
            }
            ensure!(
                !["content-length", "transfer-encoding", "content-encoding"]
                    .iter()
                    .any(|h| k.eq_ignore_ascii_case(h)),
                BAD_FRAME
            );
        }
    }
    Ok((code, reuse && code == 200 && (length.is_some() || chunked)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock(msg: &[u8], limit: usize) -> Result<(u16, Vec<u8>)> {
        response(&mut BufReader::with_capacity(1, msg), limit)
    }

    #[test]
    fn bounded_growth_even_for_fragmented_frames() {
        let data = "x".repeat(4097);
        for msg in [
            format!("HTTP/1.1 200 OK\r\nContent-Length: 4097\r\n\r\n{data}"),
            format!("HTTP/1.0 200 OK\r\n\r\n{data}"),
            format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n1000\r\n{}\r\n0\r\nX-Trailer: ok\r\n\r\n",&data[1..]),
        ] {
            let (_,body)=mock(msg.as_bytes(),4097).unwrap();
            assert_eq!(body,data.as_bytes());
            assert!(body.capacity() <= 4097);
            assert!(mock(msg.as_bytes(),4096).is_err());
        }
        let msg = format!("HTTP/1.1 200 OK\r\nContent-Length: 4097\r\n\r\n{data}");
        assert_eq!(mock(msg.as_bytes(), MAX_BODY).unwrap().1.capacity(), 4097);
    }
    #[test]
    fn body_reservation_never_trusts_declared_size_alone() {
        let mut buf = Vec::new();
        assert!(append(&mut &b"a"[..], &mut buf, Some(MAX_BODY), MAX_BODY).is_err());
        assert!(buf.capacity() <= 64);
        assert!(append(&mut &b""[..], &mut buf, Some(1), 0).is_err());
    }
    #[test]
    fn only_origin_form_and_visible_credentials() {
        let h = header(1234, "sample", "PUT", "/proxies/a%2Fb", Some(3)).unwrap();
        assert!(h.starts_with("PUT /proxies/a%2Fb HTTP/1.1\r\nHost: 127.0.0.1:1234\r\n"));
        assert!(h.contains("\r\nAuthorization: Bearer sample\r\n"));
        assert!(h.ends_with("Content-Length: 3\r\n\r\n"));
        for p in [
            "//host",
            "http://host",
            "/a#b",
            "/\t",
            "/a b",
            "/a\r\nX: x",
            "/\\host",
        ] {
            assert!(header(1, "sample", "GET", p, None).is_err());
        }
        assert!(header(0, "sample", "GET", "/", None).is_err());
        assert!(header(1, "sample", "GET\n", "/", None).is_err());
        assert!(header(1, "sample\r\nX: x", "GET", "/", None).is_err());
        assert!(remaining(Instant::now()).is_err());
    }

    #[test]
    fn fixed_size_close_and_empty() {
        let msg = b"HTTP/1.1 200 OK\r\ncOntEnt-lEngTh: 3\r\n\r\nabc";
        assert_eq!(mock(msg, 3).unwrap(), (200, b"abc".to_vec()));
        assert!(mock(msg, 2).is_err());
        assert!(mock(&msg[..msg.len() - 1], 3).is_err());
        let close = b"HTTP/1.0 404 Not Found\r\n\r\nabc";
        assert_eq!(mock(close, 3).unwrap(), (404, b"abc".to_vec()));
        assert!(mock(close, 2).is_err());
        assert_eq!(
            mock(b"HTTP/1.1 204 No Content\r\n\r\n", 0).unwrap(),
            (204, Vec::new())
        );
    }

    #[test]
    fn chunked_frames_and_trailers() {
        let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n";
        let msg = format!("{head}2;foo=1\r\nab\r\n1\r\nc\r\n0\r\nX-End: 1\r\n\r\n");
        assert_eq!(mock(msg.as_bytes(), 3).unwrap(), (200, b"abc".to_vec()));
        assert_eq!(
            response(&mut msg.as_bytes(), 3).unwrap(),
            (200, b"abc".to_vec())
        );
        assert!(mock(msg.as_bytes(), 2).is_err());
        for tail in [
            "+1\r\na\r\n0\r\n\r\n",
            "1\r\naX\r\n0\r\n\r\n",
            "0\r\n",
            "0\r\nContent-Length: 0\r\n\r\n",
            "2\r\na",
        ] {
            assert!(mock(format!("{head}{tail}").as_bytes(), 3).is_err());
        }
    }

    #[test]
    fn rejects_ambiguous_compressed_or_oversize_headers_without_echoing() {
        for bad in [
            "302 Found\r\nLocation: /private",
            "200 OK\r\nContent-Encoding: gzip",
            "200 OK\r\nTransfer-Encoding: gzip, chunked",
            "200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked",
            "200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1",
            "200 OK\r\nContent-Length: 1\r\nContent-Length: 1",
            "200 OK\r\n Content-Length: 1",
            "200 OK\r\nContent-Length: +1",
            "200 OK\nX: private",
        ] {
            let msg = format!("HTTP/1.1 {bad}\r\n\r\nprivate");
            let err = mock(msg.as_bytes(), 128).unwrap_err();
            assert!(!format!("{err:#}").contains("private"));
        }
        let msg = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "x".repeat(MAX_HEAD));
        assert!(mock(msg.as_bytes(), 128).is_err());
    }
}
#[cfg(test)]
mod pooled_body_tests {
    use super::*;
    use crate::api::traffic_pool::{self, Loan, BOUND};
    #[test]
    fn reuse_all_framings_preserving_limits_and_bytes() {
        traffic_pool::forget();
        for n in [
            192,
            4096,
            8300,
            16774,
            76000,
            140000,
            BOUND - 1,
            BOUND,
            BOUND + 1,
            4096,
        ] {
            let body = (0..n).map(|v| b'a' + (v % 26) as u8).collect::<Vec<_>>();
            for header in [
                format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n"),
                "HTTP/1.0 200 OK\r\n\r\n".to_string(),
                format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{n:x}\r\n"),
            ] {
                let mut msg = header.as_bytes().to_vec();
                msg.extend_from_slice(&body);
                if header.contains("chunked") {
                    msg.extend_from_slice(b"\r\n0\r\n\r\n");
                }
                let mut v = Loan::take();
                assert_eq!(
                    response_to(
                        &mut BufReader::with_capacity(127, &msg[..]),
                        MAX_BODY,
                        &mut v.buf
                    )
                    .unwrap(),
                    200
                );
                assert_eq!(&body, &v.buf);
                drop(v);
                let mut w = Loan::take();
                assert!(w.buf.is_empty());
                assert!(w.buf.capacity() <= BOUND);
                assert!(response_to(
                    &mut BufReader::with_capacity(4096, &msg[..]),
                    n - 1,
                    &mut w.buf
                )
                .is_err());
            }
        }
        traffic_pool::forget();
    }
    #[test]
    fn truncated_and_invalid_frames_are_not_reused() {
        traffic_pool::forget();
        let mut v = Loan::take();
        let mut oversized = b"HTTP/1.1 200 OK\r\nContent-Length: 12345\r\n\r\n".to_vec();
        oversized.extend_from_slice(&[77u8; 10000]);
        assert!(response_to(&mut &oversized[..], MAX_BODY, &mut v.buf).is_err());
        assert_eq!(v.buf.len(), 10000);
        assert!(response_to(&mut &b"HTTP/1.1 200 OK\r\n\r\nok"[..], MAX_BODY, &mut v.buf).is_err());
        drop(v);
        let mut w = Loan::take();
        assert!(w.buf.is_empty());
        assert_eq!(
            response_to(&mut &b"HTTP/1.1 200 OK\r\n\r\nok"[..], 2, &mut w.buf).unwrap(),
            200
        );
        assert_eq!(w.buf, b"ok");
        drop(w);
        traffic_pool::forget();
    }
}
