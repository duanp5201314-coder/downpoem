//! Only the desktop target can issue a manual, single-connection request or
//! take a short log sample. Services retain the original HTTP allowlist.
include!("loopback.rs");

#[path = "inspection_http.rs"]
pub(crate) mod inspection;
