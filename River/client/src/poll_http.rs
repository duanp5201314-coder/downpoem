//! One bounded, idle connection owned by this blocking service session.
//! A new request is always sent. Never retry writes or cache a reply or token.
use super::{make_header, remaining, transport_error, Timed, BAD_FRAME, BAD_INPUT, MAX_BODY};
use anyhow::{anyhow, ensure, Result};
use std::{
    cell::Cell,
    io::{self, BufReader},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

/// The identity is allocated once per verified engine. Clones identify the same
/// endpoint. The cached Arc prevents ABA if an engine is dropped and recreated.
#[derive(Clone, Default)]
pub(crate) struct Scope(Arc<()>);
struct Idle {
    owner: Arc<()>,
    port: u16,
    stamp: Instant,
    socket: TcpStream,
}
thread_local! {
    static READY: Cell<Option<Idle>> = const { Cell::new(None) };
}
pub(crate) fn forget() {
    let _ = READY.try_with(|s| s.set(None));
}
const MAX_AGE: Duration = Duration::from_millis(2900);

impl Scope {
    /// A snapshot must refer to the exact engine that created it, even if a
    /// later local process happens to reuse the controller port.
    pub(crate) fn same_session(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    fn take(&self, port: u16) -> Result<Option<TcpStream>> {
        let Some(s) = READY.with(Cell::take) else {
            return Ok(None);
        };
        if !Arc::ptr_eq(&self.0, &s.owner) || port != s.port || s.stamp.elapsed() >= MAX_AGE {
            return Ok(None);
        }
        // There is no pipelining. Closing a socket before any bytes have
        // been sent is safe. Reject unsolicited bytes, never treat them
        // as the response to this call.
        if s.socket.set_nonblocking(true).is_err() {
            return Ok(None);
        }
        match s.socket.peek(&mut [0u8; 1]) {
            Ok(0) => Ok(None),
            Ok(_) => Err(anyhow!(BAD_FRAME)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                s.socket.set_nonblocking(false).map_err(transport_error)?;
                Ok(Some(s.socket))
            }
            Err(_) => Ok(None),
        }
    }
    /// Only the explicit read-only endpoints are eligible.
    #[cfg(test)]
    pub(crate) fn read(
        &self,
        port: u16,
        secret: &str,
        path: &str,
        limit: usize,
        timeout: Duration,
        data: &mut Vec<u8>,
    ) -> Result<u16> {
        ensure!(
            data.is_empty() && matches!(path, "/connections" | "/proxies"),
            BAD_INPUT
        );
        self.exchange(port, secret, path, limit, timeout, |r, n| {
            super::frame(r, n, data, true)
        })
    }
    pub(crate) fn projected<T: serde::de::DeserializeOwned>(
        &self,
        port: u16,
        secret: &str,
        path: &str,
        limit: usize,
        timeout: Duration,
    ) -> Result<T> {
        ensure!(
            matches!(path, "/connections" | "/proxies" | "/rules"),
            BAD_INPUT
        );
        self.exchange(port, secret, path, limit, timeout, |r, n| {
            super::streamed::typed(r, n)
        })
    }
    fn exchange<T>(
        &self,
        port: u16,
        secret: &str,
        path: &str,
        limit: usize,
        timeout: Duration,
        decode: impl FnOnce(&mut BufReader<Timed>, usize) -> Result<(T, bool)>,
    ) -> Result<T> {
        let until = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| anyhow!(BAD_INPUT))?;
        let header = make_header(port, secret, "GET", path, None, true)?;
        let socket = if let Some(sock) = self.take(port)? {
            sock
        } else {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let timeout = remaining(until)
                .map_err(transport_error)?
                .min(Duration::from_millis(600));
            TcpStream::connect_timeout(&addr, timeout).map_err(transport_error)?
        };
        let mut stream = Timed {
            socket,
            deadline: until,
        };
        stream.send(header.as_bytes()).map_err(transport_error)?;
        let mut reader = BufReader::with_capacity(4096, stream);
        let (code, reuse) = decode(&mut reader, limit.min(MAX_BODY))?;
        remaining(until).map_err(transport_error)?;
        if reuse {
            ensure!(reader.buffer().is_empty(), BAD_FRAME);
            let socket = reader.into_inner().socket;
            READY.with(|s| {
                s.set(Some(Idle {
                    owner: self.0.clone(),
                    port,
                    stamp: Instant::now(),
                    socket,
                }))
            });
        }
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, Read, Write},
        net::TcpListener,
        sync::mpsc,
        thread,
    };
    type Bound = (TcpListener, u16);
    fn listener() -> Bound {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        (l, port)
    }
    fn accept(l: &TcpListener) -> TcpStream {
        l.set_nonblocking(true).unwrap();
        let start = Instant::now();
        loop {
            match l.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    return s;
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        && start.elapsed() < Duration::from_secs(3) =>
                {
                    thread::sleep(Duration::from_millis(2))
                }
                _ => panic!("missing test client"),
            }
        }
    }
    fn check(s: &TcpStream, path: &str, token: &str) {
        let mut r = BufReader::new(s);
        let mut out = String::new();
        while !out.ends_with("\r\n\r\n") {
            assert!(r.read_line(&mut out).unwrap() > 0);
            assert!(out.len() < 8192);
        }
        assert!(out.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
        assert!(out.contains(&format!("Authorization: Bearer {token}\r\n")));
        assert!(out.contains("Connection: keep-alive\r\n"));
    }
    fn call(scope: &Scope, p: u16, s: &str, path: &str) -> Result<(u16, Vec<u8>)> {
        let mut out = vec![];
        let code = scope.read(p, s, path, 65536, Duration::from_secs(2), &mut out)?;
        Ok((code, out))
    }
    fn cached() -> bool {
        READY.with(|s| {
            let val = s.take();
            let hit = val.is_some();
            s.set(val);
            hit
        })
    }
    #[test]
    fn projected_json_uses_all_three_read_paths_but_not_mutations() {
        use serde_json::Value;
        let (listener, port) = listener();
        let server = thread::spawn(move || {
            let mut s = accept(&listener);
            for (i, path) in ["/connections", "/proxies", "/rules"]
                .into_iter()
                .enumerate()
            {
                check(&s, path, "test-key");
                let msg = format!(r#"{{"n":{i}}}"#);
                if i == 1 {
                    write!(s,"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{msg}\r\n0\r\nX-OK: 1\r\n\r\n",msg.len()).unwrap();
                } else {
                    write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{msg}",
                        msg.len()
                    )
                    .unwrap();
                }
            }
        });
        let scope = Scope::default();
        let get = |path: &str| {
            scope.projected::<Value>(port, "test-key", path, 128, Duration::from_secs(2))
        };
        assert!(get("/configs").is_err());
        assert!(get("/connections/1").is_err());
        for (i, path) in ["/connections", "/proxies", "/rules"]
            .into_iter()
            .enumerate()
        {
            assert_eq!(get(path).unwrap()["n"], i);
        }
        forget();
        server.join().unwrap();
    }
    #[test]
    fn age_socket_and_reject_appended_reply() {
        use serde_json::Value;
        let (listener, port) = listener();
        let server = thread::spawn(move || {
            let mut s = accept(&listener);
            check(&s, "/rules", "test-key");
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap();
            assert_eq!(s.read(&mut [0; 1]).unwrap(), 0);
            let mut s = accept(&listener);
            check(&s, "/proxies", "test-key");
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n{}{}")
                .unwrap();
        });
        let scope = Scope::default();
        scope
            .projected::<Value>(port, "test-key", "/rules", 32, Duration::from_secs(2))
            .unwrap();
        READY.with(|s| {
            let mut old = s.take().unwrap();
            old.stamp = Instant::now() - MAX_AGE;
            s.set(Some(old));
        });
        assert!(scope
            .projected::<Value>(port, "test-key", "/proxies", 32, Duration::from_secs(2))
            .is_err());
        assert!(!cached());
        server.join().unwrap();
    }
    #[test]
    fn distinct_fresh_replies_on_one_socket() {
        forget();
        let (l, p) = listener();
        let srv = thread::spawn(move || {
            let mut s = accept(&l);
            check(&s, "/connections", "sample");
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
                .unwrap();
            check(&s, "/proxies", "sample");
            s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ntwo\r\n0\r\nX-Test: a\r\n\r\n").unwrap();
            check(&s, "/connections", "sample");
            s.write_all(b"HTTP/1.1 200 OK\r\ncONNection: keep-alive, Close\r\nContent-Length: 5\r\n\r\nthree").unwrap();
        });
        let k = Scope::default();
        assert_eq!(call(&k, p, "sample", "/connections").unwrap().1, b"one");
        assert!(cached());
        assert_eq!(call(&k, p, "sample", "/proxies").unwrap().1, b"two");
        assert!(cached());
        assert_eq!(call(&k, p, "sample", "/connections").unwrap().1, b"three");
        assert!(!cached());
        srv.join().unwrap()
    }
    #[test]
    fn close_delimited_legacy_and_errors_never_retained() {
        for (reply, code) in [
            ("HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}", 200),
            ("HTTP/1.1 200 OK\r\n\r\n{}", 200),
            (
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: 67108864\r\n\r\n",
                401,
            ),
            ("HTTP/1.1 204 No Content\r\n\r\n", 204),
            (
                "HTTP/1.1 200 OK\r\nConnection: upgrade\r\nContent-Length: 2\r\n\r\n{}",
                200,
            ),
        ] {
            forget();
            let (l, p) = listener();
            let srv = thread::spawn(move || {
                let mut s = accept(&l);
                check(&s, "/connections", "sample");
                s.write_all(reply.as_bytes()).unwrap();
            });
            let k = Scope::default();
            assert_eq!(call(&k, p, "sample", "/connections").unwrap().0, code);
            assert!(!cached());
            srv.join().unwrap();
        }
    }
    #[test]
    fn scope_change_and_idle_discard_close_existing_socket() {
        forget();
        let (l, p) = listener();
        let srv = thread::spawn(move || {
            for token in ["sample", "other"] {
                let mut s = accept(&l);
                check(&s, "/connections", token);
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .unwrap();
                assert_eq!(s.read(&mut [0; 1]).unwrap(), 0);
            }
        });
        for token in ["sample", "other"] {
            let k = Scope::default();
            assert_eq!(call(&k, p, token, "/connections").unwrap().1, b"{}");
            assert!(cached());
        }
        crate::api::traffic_pool::forget();
        assert!(!cached());
        srv.join().unwrap();
    }
    #[test]
    fn never_replay_after_partial_response() {
        forget();
        let (l, p) = listener();
        let srv = thread::spawn(move || {
            let mut s = accept(&l);
            check(&s, "/connections", "sample");
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap();
            check(&s, "/connections", "sample");
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{")
                .unwrap();
            drop(s);
            thread::sleep(Duration::from_millis(45));
            assert_eq!(l.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        });
        let k = Scope::default();
        call(&k, p, "sample", "/connections").unwrap();
        assert!(call(&k, p, "sample", "/connections").is_err());
        assert!(!cached());
        srv.join().unwrap();
    }
    #[test]
    fn restrict_read_paths_before_io() {
        forget();
        let k = Scope::default();
        for path in [
            "/connections/42",
            "/proxies?bad",
            "/delay",
            "/rules",
            "/configs",
        ] {
            assert!(call(&k, 1, "mock", path)
                .unwrap_err()
                .to_string()
                .contains(BAD_INPUT));
        }
        assert!(k
            .read(1, "mock", "/connections", 1024, Duration::ZERO, &mut vec![])
            .is_err());
        assert!(k
            .read(
                1,
                "mock",
                "/connections",
                1024,
                Duration::from_secs(1),
                &mut vec![7]
            )
            .is_err());
    }
    #[test]
    fn peer_close_before_next_call_reopens_without_replay() {
        forget();
        let (l, p) = listener();
        let (done, ack) = mpsc::channel();
        let srv = thread::spawn(move || {
            for _ in 0..2 {
                let mut s = accept(&l);
                check(&s, "/connections", "sample");
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .unwrap();
                s.shutdown(std::net::Shutdown::Both).unwrap();
                drop(s);
                done.send(()).unwrap();
            }
        });
        let k = Scope::default();
        for _ in 0..2 {
            call(&k, p, "sample", "/connections").unwrap();
            ack.recv_timeout(Duration::from_secs(2)).unwrap();
            thread::sleep(Duration::from_millis(25));
        }
        forget();
        srv.join().unwrap();
    }
}
