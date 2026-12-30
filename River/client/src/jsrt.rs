//! 专供独立脚本子进程使用。只执行同步脚本，不注册宿主对象或 WinRT 投影。
//! 进程生存期及超时由父进程管理。

use std::ffi::c_void;
use std::ptr::null_mut;

use anyhow::{anyhow, bail, ensure, Result};
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

const RUNTIME_LIMIT: usize = 96 * 1024 * 1024;
const OUTPUT_LIMIT: usize = 16 * 1024 * 1024;

// Windows SDK chakrart.h (Chakra.dll), not the legacy jscript9.dll ABI.
const DISABLE_BACKGROUND_WORK: u32 = 0x01;
const DISABLE_NATIVE_CODE_GENERATION: u32 = 0x08;
const DISABLE_EVAL: u32 = 0x10;
const DISABLE_FATAL_ON_OOM: u32 = 0x80;
const DISABLE_EXECUTABLE_PAGE_ALLOCATION: u32 = 0x100;
const ATTRIBUTES: u32 = DISABLE_BACKGROUND_WORK
    | DISABLE_NATIVE_CODE_GENERATION
    | DISABLE_EVAL
    | DISABLE_FATAL_ON_OOM
    | DISABLE_EXECUTABLE_PAGE_ALLOCATION;

type Handle = *mut c_void;
type Status = u32;
type BackgroundWork = unsafe extern "system" fn(Handle);
type ThreadService = unsafe extern "system" fn(BackgroundWork, Handle) -> bool;
type CreateRuntime = unsafe extern "system" fn(u32, Option<ThreadService>, *mut Handle) -> Status;
type SetLimit = unsafe extern "system" fn(Handle, usize) -> Status;
type CreateContext = unsafe extern "system" fn(Handle, *mut Handle) -> Status;
type GetHandle = unsafe extern "system" fn(*mut Handle) -> Status;
type SetContext = unsafe extern "system" fn(Handle) -> Status;
type DisposeRuntime = unsafe extern "system" fn(Handle) -> Status;
type RunScript = unsafe extern "system" fn(*const u16, usize, *const u16, *mut Handle) -> Status;
type StringToPointer = unsafe extern "system" fn(Handle, *mut *const u16, *mut usize) -> Status;

struct Library(HMODULE);

impl Drop for Library {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Exactly one reference acquired by LoadLibraryExW.
            unsafe { FreeLibrary(self.0) };
        }
    }
}

struct Runtime {
    library: Library,
    handle: Handle,
    current: bool,
    set_context: SetContext,
    dispose: DisposeRuntime,
}

impl Drop for Runtime {
    fn drop(&mut self) {
        // SAFETY: The runtime stays on this thread and owns its DLL reference.
        // If teardown fails, keep the DLL mapped until the child exits.
        unsafe {
            if (self.current && (self.set_context)(null_mut()) != 0)
                || (self.dispose)(self.handle) != 0
            {
                self.library.0 = null_mut();
            }
        }
    }
}

fn check(status: Status) -> Result<()> {
    match status {
        0 => Ok(()),
        0x20001 => bail!("脚本运行内存不足"),
        0x30002 => bail!("脚本语法错误"),
        0x30004 => bail!("脚本不允许动态执行代码"),
        _ => bail!("脚本执行失败"),
    }
}

/// Evaluate the entire program. Its completion value must already be a string.
pub fn evaluate(program: &str) -> Result<String> {
    ensure!(!program.as_bytes().contains(&0), "脚本包含无效空字符");
    let source: Vec<u16> = program.encode_utf16().chain([0]).collect();

    // SAFETY: Both names are static, NUL-terminated UTF-16. All symbols use
    // the SDK declarations above. No function pointer escapes this call.
    unsafe {
        let module = LoadLibraryExW(
            windows_sys::w!("Chakra.dll"),
            null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        ensure!(!module.is_null(), "系统脚本引擎不可用");
        let library = Library(module);
        macro_rules! symbol {
            ($name:literal, $signature:ty) => {{
                let proc = GetProcAddress(module, concat!($name, "\0").as_ptr())
                    .ok_or_else(|| anyhow!("系统脚本引擎缺少必要接口"))?;
                std::mem::transmute::<unsafe extern "system" fn() -> isize, $signature>(proc)
            }};
        }
        let create = symbol!("JsCreateRuntime", CreateRuntime);
        let dispose = symbol!("JsDisposeRuntime", DisposeRuntime);
        let set_limit = symbol!("JsSetRuntimeMemoryLimit", SetLimit);
        let create_context = symbol!("JsCreateContext", CreateContext);
        let get_context = symbol!("JsGetCurrentContext", GetHandle);
        let set_context = symbol!("JsSetCurrentContext", SetContext);
        let run = symbol!("JsRunScript", RunScript);
        let get_string = symbol!("JsStringToPointer", StringToPointer);
        let clear_exception = symbol!("JsGetAndClearException", GetHandle);

        let mut context = null_mut();
        check(get_context(&mut context))?;
        ensure!(context.is_null(), "当前线程已有活动脚本");
        let mut handle = null_mut();
        check(create(ATTRIBUTES, None, &mut handle))?;
        let mut runtime = Runtime {
            library,
            handle,
            current: false,
            set_context,
            dispose,
        };
        check(set_limit(handle, RUNTIME_LIMIT))?;
        check(create_context(handle, &mut context))?;
        check(set_context(context))?;
        runtime.current = true;

        let mut value = null_mut();
        let status = run(source.as_ptr(), 0, windows_sys::w!("script.js"), &mut value);
        if status != 0 {
            // Never stringify exceptions: they are untrusted and may contain secrets.
            let mut discarded = null_mut();
            let _ = clear_exception(&mut discarded);
            check(status)?;
        }

        // JsStringToPointer rejects non-strings without calling value.toString().
        let mut ptr = std::ptr::null();
        let mut len = 0;
        ensure!(
            !value.is_null() && get_string(value, &mut ptr, &mut len) == 0,
            "脚本必须返回字符串"
        );
        ensure!(len <= OUTPUT_LIMIT, "脚本输出超过 16 MiB");
        if len == 0 {
            return Ok(String::new());
        }
        ensure!(!ptr.is_null(), "脚本返回值无效");
        // No intervening engine calls or background GC. Copy by length before
        // dropping the runtime, preserving any embedded NUL in the result.
        decode_output(std::slice::from_raw_parts(ptr, len), OUTPUT_LIMIT)
    }
}

fn decode_output(units: &[u16], limit: usize) -> Result<String> {
    let mut output = String::with_capacity(units.len().min(limit));
    for scalar in char::decode_utf16(units.iter().copied()) {
        let ch = scalar.map_err(|_| anyhow!("脚本输出包含无效 Unicode 字符"))?;
        ensure!(output.len() + ch.len_utf8() <= limit, "脚本输出超过 16 MiB");
        output.push(ch);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicode_and_explicit_string_length() {
        assert_eq!(
            evaluate(r#"var s = '江🌊'; s + '\0尾'"#).unwrap(),
            "江🌊\0尾"
        );
        assert_eq!(evaluate("''").unwrap(), "");
        assert!(evaluate(r#"'\uD800'"#).is_err());
        assert!(evaluate("'ok'\0throw 1").is_err());
    }

    #[test]
    fn output_limit_counts_utf8_bytes() {
        let data: Vec<_> = "水🌊".encode_utf16().collect();
        assert_eq!(decode_output(&data, 7).unwrap(), "水🌊");
        assert!(decode_output(&data, 6).is_err());
    }

    #[test]
    fn failures_are_private_and_context_is_disposed() {
        for program in [
            "throw new Error('synthetic-secret')",
            "var = 'synthetic-secret'",
            "({toString: function(){return 'synthetic-secret';}})",
            "void 0",
            "42",
        ] {
            let error = evaluate(program).unwrap_err().to_string();
            assert!(!error.contains("synthetic-secret"));
        }
        assert_eq!(evaluate("var privateValue = 1; 'ok'").unwrap(), "ok");
        assert_eq!(evaluate("typeof privateValue").unwrap(), "undefined");
    }

    #[test]
    fn no_dynamic_code_or_host_bindings() {
        assert!(evaluate("eval(\"'ok'\")").is_err());
        assert!(evaluate("Function(\"return 'ok'\")()").is_err());
        let globals = evaluate(
            "[typeof Windows, typeof WScript, typeof ActiveXObject, typeof fetch, \
             typeof XMLHttpRequest, typeof require, typeof process].join(',')",
        )
        .unwrap();
        assert_eq!(globals, ["undefined"; 7].join(","));
    }
}
