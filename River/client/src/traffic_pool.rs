//! One request per blocking service thread. Keep only an empty, cleared buffer
//! between foreground queries. No decoded values or connection data are cached.
use std::cell::Cell;
pub(crate) const BOUND: usize = 192 * 1024;
thread_local! {
    static EMPTY:Cell<Vec<u8>>=const{Cell::new(Vec::new())};
    static DIRTY:Cell<bool>=const{Cell::new(false)};
}
pub(crate) struct Loan {
    pub buf: Vec<u8>,
    start: usize,
}
impl Loan {
    pub fn take() -> Self {
        let buf = EMPTY.with(Cell::take);
        debug_assert!(buf.is_empty());
        let start = buf.capacity();
        Self { buf, start }
    }
}
impl Drop for Loan {
    fn drop(&mut self) {
        let cap = self.buf.capacity();
        let small = self.buf.len() <= 2048;
        let returnable = cap <= BOUND && (!small || cap <= 8192);
        // Clear every initialized byte before it becomes reusable. On parse or
        // transfer error Drop runs as well. Retain no parsed data, even briefly.
        self.buf.fill(0);
        self.buf.clear();
        if returnable {
            let data = std::mem::take(&mut self.buf);
            let _ = EMPTY.try_with(|stash| stash.set(data));
        }
        if cap > 8192 && (cap != self.start || !returnable) {
            let _ = DIRTY.try_with(|flag| flag.set(true));
        }
    }
}
pub(crate) fn grew() -> bool {
    DIRTY.with(Cell::take)
}
pub(crate) fn forget() {
    crate::loopback::poll_http::forget();
    EMPTY.with(|stash| stash.set(Vec::new()));
    DIRTY.with(|flag| flag.set(false));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reuse_only_an_empty_bounded_buffer() {
        forget();
        let mut loan = Loan::take();
        loan.buf.resize(60000, 0x57);
        let n = loan.buf.capacity();
        drop(loan);
        assert!(grew());
        assert!(!grew());
        let mut reused = Loan::take();
        assert!(reused.buf.is_empty());
        assert_eq!(reused.buf.capacity(), n);
        reused.buf.resize(40000, 0x62);
        drop(reused);
        assert!(!grew());
        forget();
        assert_eq!(Loan::take().buf.capacity(), 0);
    }
    #[test]
    fn never_retain_oversize_or_idle_buffer() {
        forget();
        let mut loan = Loan::take();
        loan.buf.resize(BOUND + 1, 0x61);
        drop(loan);
        assert!(grew());
        let mut next = Loan::take();
        assert_eq!(next.buf.capacity(), 0);
        next.buf.resize(64000, 0x44);
        drop(next);
        let mut idle = Loan::take();
        assert_eq!(idle.buf.capacity(), 64000);
        idle.buf.extend_from_slice(b"{}");
        drop(idle);
        assert!(grew());
        assert!(Loan::take().buf.capacity() == 0);
    }
    #[test]
    fn distinct_threads_never_share_a_loan() {
        forget();
        let mut active = Loan::take();
        active.buf.resize(12000, 0x6e);
        drop(active);
        std::thread::spawn(|| assert_eq!(Loan::take().buf.capacity(), 0))
            .join()
            .unwrap();
        assert!(Loan::take().buf.capacity() >= 12000);
        forget();
    }
}
