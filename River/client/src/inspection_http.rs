//! Desktop-only, one-shot requests. Neither operation borrows a polling
//! connection, follows redirects, retries, accepts a URL, or uses system proxy.
use super::{
    header, remaining, response_to, streamed::Body, transport_error, Timed, BAD_INPUT, MAX_BODY,
};
use anyhow::{anyhow, ensure, Result};
use serde::Deserialize;
use std::{
    cell::Cell,
    fmt,
    io::{self, BufRead, BufReader, Read},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

const SAMPLE_TIME: Duration = Duration::from_secs(3);
const LOG_BYTES: usize = 64 * 1024;
const LOG_LINE: usize = 4096;
const LOG_ROWS: usize = 32;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub(crate) struct ConnectionId(String);
impl ConnectionId {
    pub(crate) fn parse(value: String) -> Option<Self> {
        // Never normalize, trim or URL-decode. Only a single, non-empty path
        // component can be formed, with no dot segments or encoded delimiters.
        (value.len() <= 128
            && value.bytes().any(|b| b.is_ascii_alphanumeric())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)))
        .then_some(Self(value))
    }
}
impl fmt::Debug for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectionId(..)")
    }
}

fn connect(port: u16, deadline: Instant) -> Result<Timed> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let timeout = remaining(deadline)
        .map_err(transport_error)?
        .min(Duration::from_millis(400));
    let socket = TcpStream::connect_timeout(&addr, timeout).map_err(transport_error)?;
    Ok(Timed { socket, deadline })
}

fn disconnect_header(port: u16, secret: &str, id: &ConnectionId) -> Result<String> {
    ensure!(
        port != 0
            && !secret.is_empty()
            && secret.len() <= 1024
            && secret.bytes().all(|c| c.is_ascii_graphic()),
        BAD_INPUT
    );
    // There is deliberately no generic DELETE entry point. The collection
    // endpoint would affect every connection and can never be constructed here.
    Ok(format!(
        "DELETE /connections/{} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\n\
         Connection: close\r\nAccept-Encoding: identity\r\n\r\n", id.0
    ))
}

// Decide once immediately before writing. A request already released to the
// socket cannot be recalled or retried on an uncertain result.
fn send_once(allowed: impl FnOnce() -> bool, write: impl FnOnce() -> io::Result<()>) -> Result<()> {
    ensure!(allowed(), "请求已取消或快照已过期");
    write().map_err(transport_error)
}

fn disconnect_response(reader: &mut BufReader<impl Read>) -> Result<()> {
    let mut body = Vec::new();
    let status = response_to(reader, 4096, &mut body)?;
    crate::api::checked((status, ()))?;
    // Reject unexpected payload and already-buffered surplus. A framed
    // response is complete without waiting for FIN. Never reuse this socket.
    ensure!(
        matches!(status, 200 | 204) && body.is_empty() && reader.buffer().is_empty(),
        "内核未确认单条请求，请刷新快照"
    );
    Ok(())
}

pub(crate) fn disconnect_one(
    port: u16,
    secret: &str,
    id: &ConnectionId,
    allowed: impl FnOnce() -> bool,
) -> Result<()> {
    let head = disconnect_header(port, secret, id)?;
    let deadline = Instant::now() + Duration::from_millis(950);
    let mut stream = connect(port, deadline)?;
    send_once(allowed, || stream.send(head.as_bytes()))?;
    disconnect_response(&mut BufReader::with_capacity(4096, stream))?;
    remaining(deadline).map_err(transport_error)?;
    Ok(())
}

fn disconnect_all_header(port: u16, secret: &str) -> Result<String> {
    ensure!(
        port != 0
            && !secret.is_empty()
            && secret.len() <= 1024
            && secret.bytes().all(|c| c.is_ascii_graphic()),
        BAD_INPUT
    );
    Ok(format!(
        "DELETE /connections HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\n\
         Connection: close\r\nAccept-Encoding: identity\r\n\r\n"
    ))
}

pub(crate) fn disconnect_all(port: u16, secret: &str) -> Result<()> {
    let head = disconnect_all_header(port, secret)?;
    let deadline = Instant::now() + Duration::from_millis(1200);
    let mut stream = connect(port, deadline)?;
    stream.send(head.as_bytes()).map_err(transport_error)?;
    let mut body = Vec::new();
    let status = response_to(&mut BufReader::with_capacity(4096, stream), 4096, &mut body)?;
    crate::api::checked((status, ()))?;
    ensure!(matches!(status, 200 | 204), "内核未确认断开全部连接");
    remaining(deadline).map_err(transport_error)?;
    Ok(())
}

fn post_cache_header(port: u16, secret: &str, path: &'static str) -> Result<String> {
    ensure!(
        port != 0
            && !secret.is_empty()
            && secret.len() <= 1024
            && secret.bytes().all(|c| c.is_ascii_graphic())
            && matches!(path, "/cache/fakeip/flush" | "/cache/dns/flush"),
        BAD_INPUT
    );
    Ok(format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\n\
         Content-Length: 0\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n"
    ))
}

fn post_cache_flush(port: u16, secret: &str, path: &'static str) -> Result<()> {
    let head = post_cache_header(port, secret, path)?;
    let deadline = Instant::now() + Duration::from_millis(2000);
    let mut stream = connect(port, deadline)?;
    stream.send(head.as_bytes()).map_err(transport_error)?;
    let mut body = Vec::new();
    let status = response_to(&mut BufReader::with_capacity(4096, stream), 4096, &mut body)?;
    crate::api::checked((status, ()))?;
    ensure!(matches!(status, 200 | 204), "内核未确认清理缓存");
    remaining(deadline).map_err(transport_error)?;
    Ok(())
}

pub(crate) fn flush_fakeip(port: u16, secret: &str) -> Result<()> {
    post_cache_flush(port, secret, "/cache/fakeip/flush")
}

pub(crate) fn flush_dns(port: u16, secret: &str) -> Result<()> {
    post_cache_flush(port, secret, "/cache/dns/flush")
}

/// Cancellation affects only this transient, read-only sampling socket.
/// The core controller and its normal polling connection are never retained.
#[derive(Default)]
pub(crate) struct Cancel {
    stopped: AtomicBool,
    reader: Mutex<Option<TcpStream>>,
}
impl Cancel {
    pub(crate) fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.close_reader();
    }
    fn close_reader(&self) {
        if let Some(socket) = self.reader.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
    pub(crate) fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }
    fn register(self: &Arc<Self>, socket: &TcpStream) -> Result<Registration> {
        let mut reader = self.reader.lock().unwrap_or_else(|e| e.into_inner());
        ensure!(!self.stopped(), "已取消采样");
        ensure!(reader.is_none(), "采样已在进行");
        *reader = Some(socket.try_clone().map_err(transport_error)?);
        Ok(Registration(self.clone()))
    }
}

struct Registration(Arc<Cancel>);
impl Drop for Registration {
    fn drop(&mut self) {
        self.0.close_reader();
    }
}

pub(crate) struct Stream {
    stream: Timed,
    _registration: Registration,
}

/// Called synchronously by the engine owner. The reader thread receives no
/// port, secret, controller clone, engine handle or ability to reconnect.
pub(crate) fn open(port: u16, secret: &str, cancel: &Arc<Cancel>) -> Result<Stream> {
    let head = header(port, secret, "GET", "/logs?level=warning", None)?;
    ensure!(!cancel.stopped(), "已取消采样");
    let mut stream = connect(port, Instant::now() + Duration::from_millis(550))?;
    let registration = cancel.register(&stream.socket)?;
    send_once(|| !cancel.stopped(), || stream.send(head.as_bytes()))?;
    stream.deadline = Instant::now() + SAMPLE_TIME;
    Ok(Stream {
        stream,
        _registration: registration,
    })
}

/// Preserve the difference between a real deadline and malformed HTTP without
/// using string matching on localized transport errors.
struct Watch<'a, R> {
    stream: R,
    timed_out: &'a Cell<bool>,
}
impl<R: Read> Read for Watch<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let result = self.stream.read(out);
        if let Err(error) = &result {
            if matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) {
                self.timed_out.set(true);
            }
        }
        result
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LogEntry {
    pub(crate) level: &'static str,
    pub(crate) category: &'static str,
    pub(crate) reason: &'static str,
}

#[derive(Debug, Default)]
pub(crate) struct Sample {
    pub(crate) events: Vec<LogEntry>,
    pub(crate) skipped: usize,
    pub(crate) capped: bool,
    pub(crate) no_headers: bool,
}

fn classify(line: &[u8]) -> Option<LogEntry> {
    if line.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    #[derive(Deserialize)]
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
    // Never return arbitrary payload text, including in errors. These fixed
    // labels summarize recognizable suffixes without exposing user data.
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
    Some(LogEntry {
        level,
        category,
        reason,
    })
}

fn collect(
    input: &mut impl BufRead,
    timed_out: &Cell<bool>,
    deadline: Instant,
    cancel: &Cancel,
) -> Result<Sample> {
    ensure!(!cancel.stopped(), "已取消采样");
    let mut sample = Sample::default();
    let mut body = match Body::new(input, MAX_BODY) {
        Ok(body) => body,
        Err(_) if timed_out.get() => {
            sample.no_headers = true;
            return Ok(sample);
        }
        Err(e) => return Err(e),
    };
    let mut chunk = [0u8; 4096];
    let mut line = Vec::with_capacity(256);
    let mut overlong = false;
    // A CR immediately before LF is part of the delimiter and does not
    // consume the last byte of the JSON budget, even across HTTP chunks.
    let mut pending_cr = false;
    let mut left = LOG_BYTES;
    while !cancel.stopped() && Instant::now() < deadline {
        let n = chunk.len().min(left);
        let count = match body.next(&mut chunk[..n]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) if timed_out.get() => break,
            Err(e) => return Err(e),
        };
        left -= count;
        for &byte in &chunk[..count] {
            match byte {
                b'\n' => {
                    pending_cr = false;
                    if overlong {
                        sample.skipped += 1;
                    } else if !line.is_empty() {
                        if let Some(event) = classify(&line) {
                            sample.events.push(event);
                        } else {
                            sample.skipped += 1;
                        }
                    }
                    if sample.events.len() == LOG_ROWS {
                        sample.capped = true;
                        return Ok(sample);
                    }
                    line.clear();
                    overlong = false;
                }
                _ if overlong => {}
                _ => {
                    if pending_cr {
                        // A raw CR is allowed only as part of the delimiter.
                        overlong = true;
                    } else if byte == b'\r' {
                        pending_cr = true;
                    } else if line.len() == LOG_LINE {
                        overlong = true;
                    } else {
                        line.push(byte);
                    }
                }
            }
        }
        if left == 0 {
            sample.capped = true;
            break;
        }
    }
    if overlong || pending_cr || !line.is_empty() {
        sample.skipped += 1;
    }
    Ok(sample)
}

fn sample_from(stream: impl Read, deadline: Instant, cancel: &Cancel) -> Result<Sample> {
    let timed_out = Cell::new(false);
    let socket = Watch {
        stream,
        timed_out: &timed_out,
    };
    collect(
        &mut BufReader::with_capacity(4096, socket),
        &timed_out,
        deadline,
        cancel,
    )
    .map_err(|_| anyhow!("未能读取内核日志"))
}

impl Stream {
    pub(crate) fn sample(self, cancel: &Cancel) -> Result<Sample> {
        let deadline = self.stream.deadline;
        sample_from(self.stream, deadline, cancel)
    }
}

/// Packaged self-check. Pure data only: no socket, service, credential,
/// configuration, external process or request dispatcher is used.
pub(crate) fn offline_check() -> Result<()> {
    let id = ConnectionId::parse("ABC-0001".into()).ok_or_else(|| anyhow!("id"))?;
    let wire = disconnect_header(1, "synthetic", &id)?;
    ensure!(
        wire == concat!(
            "DELETE /connections/ABC-0001 HTTP/1.1\r\n",
            "Host: 127.0.0.1:1\r\nAuthorization: Bearer synthetic\r\n",
            "Connection: close\r\nAccept-Encoding: identity\r\n\r\n"
        )
    );
    ensure!(!format!("{id:?}").contains("ABC-0001"));
    ensure!(disconnect_header(1, "invalid\r\n", &id).is_err());
    ensure!(disconnect_header(0, "synthetic", &id).is_err());
    ensure!(disconnect_header(1, "", &id).is_err());
    let all_wire = disconnect_all_header(1, "synthetic")?;
    ensure!(
        all_wire == concat!(
            "DELETE /connections HTTP/1.1\r\n",
            "Host: 127.0.0.1:1\r\nAuthorization: Bearer synthetic\r\n",
            "Connection: close\r\nAccept-Encoding: identity\r\n\r\n"
        )
    );
    ensure!(disconnect_all_header(0, "synthetic").is_err());
    ensure!(disconnect_all_header(1, "invalid\r\n").is_err());
    ensure!(post_cache_header(1, "synthetic", "/cache/fakeip/flush")?.starts_with("POST /cache/fakeip/flush HTTP/1.1\r\n"));
    ensure!(post_cache_header(1, "synthetic", "/cache/dns/flush")?.starts_with("POST /cache/dns/flush HTTP/1.1\r\n"));
    ensure!(post_cache_header(1, "synthetic", "/other").is_err());
    ensure!(ConnectionId::parse("x".repeat(128)).is_some());
    for invalid in [
        "",
        ".",
        "..",
        "-",
        " ",
        "a/b",
        "a\\b",
        "a%2Fb",
        "a%252Fb",
        "a\r\nX-Header",
        "a\u{0}",
        "a?b",
        "a#b",
        "a\nb",
        &"a".repeat(129),
    ] {
        ensure!(ConnectionId::parse(invalid.into()).is_none());
    }
    let mut writes = 0;
    let mut write = || {
        writes += 1;
        Ok(())
    };
    let cancelled = Cancel::default();
    cancelled.stop();
    ensure!(send_once(|| !cancelled.stopped(), &mut write).is_err());
    ensure!(send_once(|| false, &mut write).is_err());
    send_once(|| true, &mut write)?;
    ensure!(writes == 1);
    let failed = send_once(
        || true,
        || {
            writes += 1;
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "private-marker"))
        },
    );
    ensure!(failed.is_err() && writes == 2 && !format!("{failed:?}").contains("private-marker"));
    for valid in [
        "HTTP/1.1 204 No Content\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    ] {
        disconnect_response(&mut BufReader::with_capacity(1, valid.as_bytes()))?;
    }
    for invalid in [
        "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 204 No Content\r\n\r\nx",
        "HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\nx",
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nx",
        "HTTP/1.1 500 Failure\r\nContent-Length: 14\r\n\r\nprivate-marker",
        "HTTP/1.1 401 Denied\r\nContent-Length: 0\r\n\r\n",
    ] {
        let result = disconnect_response(&mut BufReader::with_capacity(4096, invalid.as_bytes()));
        ensure!(result.is_err() && !format!("{result:?}").contains("private-marker"));
    }
    let read = |bytes: &[u8]| {
        collect(
            &mut BufReader::with_capacity(1, bytes),
            &Cell::new(false),
            Instant::now() + Duration::from_secs(3),
            &Cancel::default(),
        )
    };
    let one = "{\"type\":\"warning\",\"payload\":\"[TCP] 私密标记: i/o timeout\"}\r\n";
    let two = "{\"type\":\"error\",\"payload\":\"[DNS] 内部: no such host\"}\n";
    let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for piece in format!("{one}{two}").as_bytes().chunks(5) {
        chunked.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        chunked.extend_from_slice(piece);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let sample = read(&chunked)?;
    ensure!(sample.events.len() == 2 && sample.skipped == 0);
    ensure!(sample.events[0].category == "TCP 连接" && sample.events[0].reason == "请求超时");
    ensure!(sample.events[1].category == "DNS 解析" && sample.events[1].level == "错误");
    ensure!(!format!("{sample:?}").contains("私密标记"));
    check_streams(one, two, &sample.events)?;
    let data = format!(
        "{}\n{{}}\n[\"warning\",\"hidden\"]\n{one}truncated",
        "Z".repeat(LOG_LINE + 1)
    );
    let fixed = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{data}",
        data.len()
    );
    let sample = read(fixed.as_bytes())?;
    ensure!(sample.events.len() == 1 && sample.skipped == 4);
    // No terminal chunk: hitting the count cap must never wait for EOF.
    let stream = one.repeat(LOG_ROWS);
    let live = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{stream}",
        stream.len()
    );
    let sample = read(live.as_bytes())?;
    ensure!(sample.capped && sample.events.len() == LOG_ROWS);
    let large = format!("HTTP/1.1 200 OK\r\n\r\n{}", "x".repeat(LOG_BYTES + 1));
    ensure!(read(large.as_bytes())?.capped);
    for malformed in [
        "HTTP/1.1 401 Unauthorized\r\n\r\n",
        "HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nx",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nx",
    ] {
        ensure!(read(malformed.as_bytes()).is_err());
    }
    Ok(())
}

fn check_streams(one: &str, two: &str, reference: &[LogEntry]) -> Result<()> {
    // A synthetic transport error is deterministic and uses the same timeout
    // classification as the real reader, without any clock or socket waits.
    struct End(io::ErrorKind);
    impl Read for End {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(self.0, "private-marker"))
        }
    }
    let cancel = Cancel::default();
    let open_ack = &b"HTTP/1.1 204 No Content\r\n\r\n"[..];
    disconnect_response(&mut BufReader::new(
        open_ack.chain(End(io::ErrorKind::TimedOut)),
    ))?;
    let deadline = || Instant::now() + SAMPLE_TIME;
    let prefix = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let body = format!("{one}{two}");
    let bytes = body.as_bytes();
    let fixed = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        bytes.len()
    );
    // Split the transport at every byte, including headers, CRLF and UTF-8.
    for cut in 0..=fixed.len() {
        let (a, b) = fixed.as_bytes().split_at(cut);
        let sample = sample_from(a.chain(b), deadline(), &cancel)?;
        ensure!(sample.events.as_slice() == reference && sample.skipped == 0);
    }
    // Vary HTTP chunk boundaries independently of the socket read size.
    for cut in 1..bytes.len() {
        let mut wire = prefix.to_vec();
        for piece in [&bytes[..cut], &bytes[cut..]] {
            wire.extend_from_slice(format!("{:x};x=1\r\n", piece.len()).as_bytes());
            wire.extend_from_slice(piece);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\nX-Sample: synthetic\r\n\r\n");
        let sample = sample_from(&wire[..], deadline(), &cancel)?;
        ensure!(sample.events.as_slice() == reference && sample.skipped == 0);
    }
    let line = one.trim_end();
    for ending in ["\n", "\r\n"] {
        let padded = format!("{}{}", " ".repeat(LOG_LINE - line.len()), line);
        let data = format!("{padded}{ending} {padded}{ending}{two}");
        let input = format!("HTTP/1.1 200 OK\r\n\r\n{data}");
        let cut = input.len() - two.len() - padded.len() - ending.len() - 2;
        let (a, b) = input.as_bytes().split_at(cut);
        let sample = sample_from(a.chain(b), deadline(), &cancel)?;
        ensure!(sample.events.as_slice() == reference && sample.skipped == 1);
    }
    let timed = |data: &[u8], kind| sample_from(data.chain(End(kind)), deadline(), &cancel);
    for kind in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock] {
        for start in [&b""[..], &prefix[..prefix.len() - 1]] {
            let sample = timed(start, kind)?;
            ensure!(sample.no_headers && sample.events.is_empty());
        }
        let quiet = timed(prefix, kind)?;
        ensure!(!quiet.no_headers && quiet.events.is_empty() && quiet.skipped == 0);
        let mut partial = prefix.to_vec();
        partial.extend_from_slice(format!("{:x}\r\n{one}{{", one.len() + 1).as_bytes());
        let sample = timed(&partial, kind)?;
        ensure!(sample.events.as_slice() == &reference[..1] && sample.skipped == 1);
        ensure!(sample_from(&partial[..], deadline(), &cancel).is_err());
    }
    let failure = timed(prefix, io::ErrorKind::ConnectionReset);
    ensure!(failure.is_err() && !format!("{failure:?}").contains("private-marker"));
    let private = concat!(
        "HTTP/1.1 200 OK\r\n\r\n",
        "{\"type\":\"warn\",\"payload\":\"[TCP] private-marker\\n\\u001b[DNS] no such host\"}\n",
        "{\"type\":\"error\",\"type\":\"warning\",\"payload\":\"private-marker\"}\n",
        "{\"type\":\"private-marker\",\"payload\":\"x\"}\n",
        "{\"type\":\"warning\",\"payload\":\"private-marker\u{1b}\"}\n",
        "{\"type\":\"warning\",\"payload\":{\"nested\":\"private-marker\"}}\n"
    );
    let mut hostile = private.as_bytes().to_vec();
    hostile.extend_from_slice(b"\xff\n");
    let sample = sample_from(&hostile[..], deadline(), &cancel)?;
    ensure!(sample.events.len() == 1 && sample.skipped == 5);
    ensure!(sample.events[0].category == "TCP 连接" && sample.events[0].reason == "找不到主机");
    ensure!(!format!("{sample:?}").contains("private-marker"));
    cancel.stop();
    ensure!(sample_from(fixed.as_bytes(), deadline(), &cancel).is_err());
    Ok(())
}
