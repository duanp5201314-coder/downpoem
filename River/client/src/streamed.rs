//! Decode completed HTTP entity bytes lazily. One budget spans all chunks,
//! another spans headers plus trailers. No response bytes cross messages.
use super::{field, head, line, transport_error, Head, BAD_FRAME, TOO_LARGE};
use anyhow::{anyhow, ensure, Result};
use serde::de::DeserializeOwned;
use std::io::{self, BufRead, BufReader, Read};

pub(super) struct Body<'a, R: BufRead> {
    r: &'a mut R,
    h: Head,
    budget: usize,
    framing: usize,
    chunk: usize,
    crlf: bool,
    eof: bool,
}
impl<'a, R: BufRead> Body<'a, R> {
    pub(super) fn new(r: &'a mut R, limit: usize) -> Result<Self> {
        let h = head(r, true)?;
        crate::api::checked((h.code, ()))?;
        ensure!(h.code == 200, BAD_FRAME);
        ensure!(h.length.unwrap_or(0) <= limit, TOO_LARGE);
        Ok(Self {
            r,
            h,
            budget: limit,
            framing: 2 * 1024 * 1024,
            chunk: 0,
            crlf: false,
            eof: false,
        })
    }
    fn boundary(&mut self) -> Result<()> {
        if self.crlf {
            ensure!(
                line(self.r, &mut self.h.buf, &mut self.framing)?.is_empty(),
                BAD_FRAME
            );
        }
        let s = line(self.r, &mut self.h.buf, &mut self.framing)?;
        let hex = s.split(';').next().unwrap_or_default();
        ensure!(
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()),
            BAD_FRAME
        );
        self.chunk = usize::from_str_radix(hex, 16).map_err(|_| anyhow!(BAD_FRAME))?;
        ensure!(self.chunk <= self.budget, TOO_LARGE);
        self.crlf = true;
        if self.chunk == 0 {
            loop {
                let s = line(self.r, &mut self.h.buf, &mut self.h.budget)?;
                if s.is_empty() {
                    break;
                }
                let (k, _) = field(s)?;
                if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("upgrade") {
                    self.h.reuse = false;
                }
                ensure!(
                    !["content-length", "transfer-encoding", "content-encoding"]
                        .iter()
                        .any(|v| k.eq_ignore_ascii_case(v)),
                    BAD_FRAME
                );
            }
            self.eof = true;
        }
        Ok(())
    }
    pub(super) fn next(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.eof || out.is_empty() {
            return Ok(0);
        }
        if self.h.chunked && self.chunk == 0 {
            self.boundary()?;
            if self.eof {
                return Ok(0);
            }
        }
        if self.h.length == Some(0) {
            self.eof = true;
            return Ok(0);
        }
        let bytes = self.r.fill_buf().map_err(transport_error)?;
        if bytes.is_empty() {
            ensure!(!self.h.chunked && self.h.length.is_none(), BAD_FRAME);
            self.eof = true;
            return Ok(0);
        }
        let left = if self.h.chunked {
            self.chunk
        } else {
            self.h.length.unwrap_or(usize::MAX)
        };
        let n = left.min(bytes.len()).min(out.len());
        ensure!(n <= self.budget, TOO_LARGE);
        out[..n].copy_from_slice(&bytes[..n]);
        self.r.consume(n);
        self.budget -= n;
        if self.h.chunked {
            self.chunk -= n;
        }
        if let Some(length) = &mut self.h.length {
            *length -= n;
        }
        Ok(n)
    }
    fn reusable(&self) -> bool {
        self.eof && self.h.reuse && (self.h.chunked || self.h.length.is_some())
    }
}
impl<R: BufRead> Read for Body<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.next(out)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
    }
}
pub(super) fn typed<T: DeserializeOwned>(r: &mut impl BufRead, limit: usize) -> Result<(T, bool)> {
    let mut body = Body::new(r, limit)?;
    // When one read already contains a fixed size response, avoid a second
    // buffer. The outer exchange still checks for surplus bytes and expiry.
    if let Some(n) = body.h.length.filter(|&n| n > 0) {
        let bytes = body.r.fill_buf().map_err(transport_error)?;
        if n <= bytes.len() {
            let value = serde_json::from_slice(&bytes[..n])
                .map_err(|_| anyhow!("内核返回的数据格式异常"))?;
            body.r.consume(n);
            body.h.length = Some(0);
            body.eof = true;
            return Ok((value, body.reusable()));
        }
    }
    let v = serde_json::from_reader(BufReader::with_capacity(4096, &mut body))
        .map_err(|_| anyhow!("内核返回的数据格式异常"))?;
    ensure!(body.eof, BAD_FRAME);
    Ok((v, body.reusable()))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Traffic;
    const DOC: &str =
        r#"{"uploadTotal":9007199254740993,"downloadTotal":2,"connections":[{"x":"河😀\\\""},{}]}"#;
    fn chunked(data: &[u8]) -> Vec<u8> {
        let mut frame = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for b in data {
            frame.extend(b"1;x=y\r\n");
            frame.push(*b);
            frame.extend(b"\r\n");
        }
        frame.extend(b"0\r\nX: ok\r\n\r\n");
        frame
    }
    fn test(frame: &[u8], limit: usize, cap: usize) -> Result<(Traffic, bool)> {
        typed(&mut BufReader::with_capacity(cap, frame), limit)
    }
    #[test]
    fn across_chunks_preserves_64_bit_counts_and_rejects_every_prefix() {
        let bytes = chunked(DOC.as_bytes());
        for cap in [1, 4096] {
            let (v, keep) = test(&bytes, DOC.len(), cap).unwrap();
            assert!(keep);
            assert_eq!((v.up, v.down, v.connections), (9007199254740993, 2, 2));
            assert!(test(&bytes, DOC.len() - 1, cap).is_err());
            for i in 0..bytes.len() {
                assert!(test(&bytes[..i], DOC.len(), cap).is_err(), "{i}");
            }
        }
        let bad = String::from_utf8(chunked(b"{\"uploadTotal\":1,\"downloadTotal\":2}")).unwrap();
        for what in [
            "Content-Length: 8",
            "Content-Encoding: gzip",
            "Transfer-Encoding: chunked",
            "B@d: 2",
        ] {
            assert!(test(bad.replace("X: ok", what).as_bytes(), 1 << 20, 2).is_err());
        }
    }
    #[test]
    fn never_accept_truncation_ambiguous_framing_or_extra_value() {
        let length = DOC.len();
        for (status, extra) in [
            (401, ""),
            (302, ""),
            (200, "Transfer-Encoding: chunked\r\n"),
            (200, "Content-Length: 4\r\n"),
        ] {
            let bytes =
                format!("HTTP/1.1 {status} OK\r\n{extra}Content-Length: {length}\r\n\r\n{DOC}");
            assert!(test(bytes.as_bytes(), length, 3).is_err());
        }
        let frame =
            |n: usize, s: &str| format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n{s}");
        assert!(test(frame(length + 1, DOC).as_bytes(), length + 1, 2).is_err());
        assert!(test(
            frame(length + 2, &format!("{DOC}{{}}")).as_bytes(),
            length + 2,
            2
        )
        .is_err());
        assert!(test(frame(length, DOC).as_bytes(), length, 1).unwrap().1);
        assert!(
            !test(
                format!("HTTP/1.1 200 OK\r\n\r\n{DOC}").as_bytes(),
                length,
                1
            )
            .unwrap()
            .1
        );
    }
}
