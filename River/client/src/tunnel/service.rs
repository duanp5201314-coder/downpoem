//! Intentionally no GUI, installer, authorization update or service-control client.
use crate::{
    api::{Api, Group, Rule},
    engine::Engine,
    signal::Signal,
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    ptr::{null, null_mut},
    time::Instant,
};
use windows_sys::Win32::System::{Services::*, Threading::INFINITE};
#[path = "grant.rs"]
mod access;
mod host;
mod pipe;
pub(crate) use host::dispatch;
use pipe::Channel;
include!("protocol.rs");
