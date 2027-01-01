//! Explicit cargo test only. This private same-process pipe has no RiverTun
//! or Verge name. Never call Peer::connect, Mode::open, or any live controller.
use super::*;
use std::{
    fs::File,
    io::{Read, Write},
};
use windows_sys::Win32::{
    Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX},
    System::Pipes::{
        CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    },
};

fn pair() -> Result<(File, Exchange)> {
    let name = format!(
        r"\\.\pipe\RiverFix6-OfflineFixture-{}",
        crate::engine::random_secret()?
    );
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let sid = crate::tunnel::current_user_sid()?;
    let security = crate::tunnel::Security::new(&format!("D:P(A;;GA;;;{sid})"))?;
    let attributes = security.attributes();
    // Refuse a pre-existing instance. A client may open after CreateNamedPipe
    // and before ConnectNamedPipe; both ends belong to this test executable.
    let raw = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_REJECT_REMOTE_CLIENTS | PIPE_TYPE_BYTE,
            1,
            65536,
            65536,
            0,
            &attributes,
        )
    };
    ensure!(raw != INVALID_HANDLE_VALUE, "isolated server unavailable");
    let server = unsafe { File::from_raw_handle(raw) };
    let pipe = Mode::open_local(&name)?.ok_or_else(|| anyhow!("missing fixture"))?;
    ensure!(server_pid(&pipe)? == std::process::id());
    let mut client = 0u32;
    ensure!(
        unsafe { GetNamedPipeClientProcessId(server.as_raw_handle(), &mut client) } != 0
            && client == std::process::id()
    );
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    ensure!(!event.is_null());
    Ok((
        server,
        Exchange {
            pipe,
            event: unsafe { OwnedHandle::from_raw_handle(event) },
            deadline: Instant::now() + Duration::from_secs(3),
        },
    ))
}

#[test]
fn isolated_local_transport() -> Result<()> {
    let (mut server, io) = pair()?;
    let pid = server_pid(&io.pipe)?;
    let process = query_process(pid)?;
    let raw = process.as_raw_handle();
    let mut server_session = 0;
    let mut our_session = 0;
    ensure!(
        unsafe { GetNamedPipeServerSessionId(io.pipe.as_raw_handle(), &mut server_session) } != 0
    );
    ensure!(unsafe { ProcessIdToSessionId(std::process::id(), &mut our_session) } != 0);
    ensure!(server_session == our_session);
    verify_user(raw)?;
    // Even this same-user, same-process, correct-session fixture is not a
    // valid Verge image. Exercise both fail-closed image gates.
    ensure!(Mode::Sidecar.verify_image(raw, &io.pipe).is_err());
    ensure!(Mode::Service.verify_image(raw, &io.pipe).is_err());
    let mut peer = Peer {
        process,
        pid,
        created: creation_time(raw)?,
        mode: Mode::Sidecar,
        key: String::new(),
        first: None,
    };
    peer.check_live()?;
    peer.created ^= 1;
    ensure!(peer.check_live().is_err());

    let request = b"fixture-ping";
    ensure!(io.perform(Operation::Write(request))? == Some(request.len()));
    let mut actual = [0u8; 12];
    server.read_exact(&mut actual)?;
    ensure!(&actual == request);
    let payload = vec![b'x'; 19_000];
    server.write_all(&payload)?;
    drop(server);
    let reply = receive(|buf| io.perform(Operation::Read(buf)))?;
    ensure!(reply == payload);
    Ok(())
}

#[test]
fn isolated_pending_cancel() -> Result<()> {
    let (_silent_server, mut io) = pair()?;
    let mut scratch = [0u8; 8];
    io.deadline = Instant::now() + Duration::from_millis(120);
    let err = io.perform(Operation::Read(&mut scratch)).unwrap_err();
    ensure!(err.to_string() == TIMEOUT && scratch == [0u8; 8]);
    // A second call must be refused before submitting an expired operation.
    ensure!(
        io.perform(Operation::Write(b"never"))
            .unwrap_err()
            .to_string()
            == TIMEOUT
    );
    Ok(())
}
