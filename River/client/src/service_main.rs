#![windows_subsystem = "windows"]
// Some shared helper methods are only used by the desktop or by its tests.
#![allow(dead_code)]
mod api;
mod engine;
mod core_pin;
mod load_policy;
mod local_file;
mod loopback;
mod portable_config;
mod signal;
mod yaml_guard;
#[path = "tunnel/service.rs"]
mod tunnel;

fn main() {
    if !load_policy::system_libraries_only() {
        std::process::exit(1);
    }
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--tun-service"))
        || args.next().is_some()
        || tunnel::dispatch().is_err()
    {
        std::process::exit(1);
    }
}
