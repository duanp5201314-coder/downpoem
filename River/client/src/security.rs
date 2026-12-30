use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::{
    Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

pub(crate) fn standard_user() -> bool {
    let mut raw = std::ptr::null_mut();
    // SAFETY: open a query-only handle for this process and take ownership once.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return false;
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 1 };
    let mut returned = 0;
    let size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
    // SAFETY: the length describes the single TOKEN_ELEVATION buffer.
    let status = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size,
            &mut returned,
        )
    };
    status != 0 && returned == size && elevation.TokenIsElevated == 0
}
