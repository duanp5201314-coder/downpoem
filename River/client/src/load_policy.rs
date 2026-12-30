//! The linker limits initial import resolution. The runtime policy covers later loads.
pub(crate) fn system_libraries_only() -> bool {
    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    // SAFETY: the flag is a valid documented per-process search policy.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) != 0 }
}
