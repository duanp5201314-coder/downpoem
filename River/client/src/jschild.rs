//! One short-lived, pipe-only JS worker per invocation. No persistent interpreter.
use anyhow::{anyhow, bail, ensure, Result};
use serde::de::IgnoredAny;
use serde_yaml::Value;
use std::{
    io::{self, Read, Write},
    mem::{size_of, zeroed},
    os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    process::{Child, Command, Stdio},
    ptr::{null, null_mut},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
    Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
    Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE},
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
        Threading::{GetCurrentProcess, OpenProcessToken, WaitForSingleObject, CREATE_NO_WINDOW},
    },
};

const DEADLINE: Duration = Duration::from_millis(3500);
const JOB_BYTES: usize = 256 * 1024 * 1024;
const REQUEST_BYTES: usize = 24 * 1024 * 1024;
const RESULT_BYTES: usize = 16 * 1024 * 1024;
const MAX_STRUCTURE: usize = 500_000;
const TIMEOUT: &str = "脚本执行超时";
const FAILED: &str = "脚本执行失败，请检查 main 函数、返回值和资源用量";
const PIPE_ERROR: &str = "脚本进程通信失败";

fn require_unelevated() -> Result<()> {
    let mut raw = null_mut();
    // SAFETY: query only the current process and own the handle on success.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) };
    ensure!(ok != 0, "无法确认脚本进程权限");
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned = 0;
    let size = size_of::<TOKEN_ELEVATION>() as u32;
    // SAFETY: the writable buffer and its size match the requested information class.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size,
            &mut returned,
        )
    };
    ensure!(ok != 0 && returned == size, "无法确认脚本进程权限");
    ensure!(elevation.TokenIsElevated == 0, "管理员模式下禁止执行脚本");
    Ok(())
}

fn restricted_job(kill_on_close: bool) -> Result<OwnedHandle> {
    // SAFETY: unnamed and non-inheritable. Only this invocation owns the job.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    ensure!(!raw.is_null(), "无法创建脚本作业");
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    // SAFETY: this Win32 POD structure has a valid all-zero initial state.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    if kill_on_close {
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    }
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.JobMemoryLimit = JOB_BYTES;
    // SAFETY: the handle and the typed input buffer remain live throughout this call.
    let ok = unsafe {
        SetInformationJobObject(
            raw,
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    ensure!(ok != 0, "无法限制脚本作业资源");
    Ok(job)
}

// Reject YAML values that JSON/JavaScript would silently alter before main runs.
fn representable(value: &Value, depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    match value {
        Value::Mapping(map) => map
            .iter()
            .all(|(k, v)| matches!(k, Value::String(_)) && representable(v, depth - 1)),
        Value::Sequence(seq) => seq.iter().all(|v| representable(v, depth - 1)),
        Value::Number(n) => n
            .as_f64()
            .is_some_and(|f| f.abs() <= 9_007_199_254_740_991.0),
        Value::Tagged(_) => false,
        _ => true,
    }
}

// Check the limit as JSON escapes are emitted, before allocating a large packet.
#[derive(Default)]
struct Packet(Vec<u8>);

impl Write for Packet {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > REQUEST_BYTES - self.0.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn request(script: &str, name: &str, doc: &Value) -> Result<Vec<u8>> {
    ensure!(
        doc.is_mapping() && representable(doc, 120),
        "脚本配置无法安全转换为 JSON"
    );
    let mut packet = Packet::default();
    serde_json::to_writer(&mut packet, &(script, name, doc))
        .map_err(|_| anyhow!("脚本输入过大或无法编码"))?;
    Ok(packet.0)
}

fn read_limited(reader: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!(PIPE_ERROR))?;
    ensure!(bytes.len() <= limit, "脚本数据超出限额");
    Ok(bytes)
}

// A small wire representation (e.g. repeated zeroes) can grow many times
// larger as YAML values. Each container opening accounts for its first child
// and each comma for another. Ignore punctuation inside JSON strings.
fn within_structure_limit(bytes: &[u8], mut budget: usize) -> bool {
    let mut quoted = false;
    let mut iter = bytes.iter();
    while let Some(&byte) = iter.next() {
        match byte {
            b'\\' if quoted => {
                iter.next();
            }
            b'"' => quoted = !quoted,
            b'[' | b'{' | b',' if !quoted => {
                if budget == 0 {
                    return false;
                }
                budget -= 1;
            }
            _ => (),
        }
    }
    true
}

fn response(bytes: &[u8]) -> Result<Value> {
    ensure!(
        within_structure_limit(bytes, MAX_STRUCTURE),
        "脚本结果中的配置项过多"
    );
    let result: Value = serde_json::from_slice(bytes).map_err(|_| anyhow!(FAILED))?;
    ensure!(result.is_mapping(), "脚本必须返回配置对象");
    ensure!(
        representable(&result, 120),
        "脚本结果的数值或嵌套层数超出范围"
    );
    Ok(result)
}

fn timed_out(child: &mut Child) -> anyhow::Error {
    let _ = child.kill();
    // SAFETY: wait briefly for termination on our own handle. Job closure
    // remains a fallback and the total wait budget stays below four seconds.
    unsafe { WaitForSingleObject(child.as_raw_handle(), 200) };
    anyhow!(TIMEOUT)
}

pub fn apply(script: &str, name: &str, doc: &Value) -> Result<Value> {
    let exe = std::env::current_exe().map_err(|_| anyhow!("无法定位脚本进程"))?;
    #[cfg(test)]
    let exe = {
        ensure!(
            exe.file_name() == Some(std::ffi::OsStr::new("river-tests.exe")),
            "应在隔离测试目录中运行"
        );
        exe.with_file_name("River.exe")
    };
    apply_in(&exe, script, name, doc)
}

fn apply_in(exe: &std::path::Path, script: &str, name: &str, doc: &Value) -> Result<Value> {
    let deadline = Instant::now() + DEADLINE;
    require_unelevated()?;
    let packet = request(script, name, doc)?;
    let job = restricted_job(true)?;
    ensure!(Instant::now() < deadline, TIMEOUT);
    let mut child = Command::new(exe)
        .arg("--river-js-stdio")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| anyhow!("无法启动脚本进程"))?;

    // The worker waits for EOF on stdin. No script bytes leave this process
    // until assignment succeeds. Every subsequent exit path closes the job.
    let assigned = unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) };
    if assigned == 0 {
        let _ = child.kill();
        bail!("无法将脚本进程加入受限作业");
    }
    let mut input = child.stdin.take().ok_or_else(|| anyhow!(PIPE_ERROR))?;
    let output = child.stdout.take().ok_or_else(|| anyhow!(PIPE_ERROR))?;
    let (tx, rx) = mpsc::channel::<Result<Option<Value>>>();
    let writer = tx.clone();
    // Never wait on a blocking pipe or join a blocked thread on the caller.
    // Closing the job on error also closes the child's ends of both pipes.
    thread::Builder::new()
        .spawn(move || {
            let sent = input.write_all(&packet);
            drop(input);
            let _ = writer.send(sent.map(|_| None).map_err(|_| anyhow!(PIPE_ERROR)));
        })
        .map_err(|_| anyhow!(PIPE_ERROR))?;
    thread::Builder::new()
        .spawn(move || {
            let result = read_limited(output, RESULT_BYTES).and_then(|b| response(&b));
            let _ = tx.send(result.map(Some));
        })
        .map_err(|_| anyhow!(PIPE_ERROR))?;

    let mut reply = None;
    for _ in 0..2 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let msg = rx.recv_timeout(remaining).map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => timed_out(&mut child),
            mpsc::RecvTimeoutError::Disconnected => anyhow!(PIPE_ERROR),
        })?;
        if Instant::now() >= deadline {
            return Err(timed_out(&mut child));
        }
        if let Some(value) = msg? {
            reply = Some(value);
        }
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    // SAFETY: wait on the newly created process handle only, never on a PID.
    match unsafe { WaitForSingleObject(child.as_raw_handle(), remaining.as_millis() as u32) } {
        WAIT_OBJECT_0 => (),
        WAIT_TIMEOUT => return Err(timed_out(&mut child)),
        _ => bail!(PIPE_ERROR),
    }
    let status = child.try_wait().map_err(|_| anyhow!(PIPE_ERROR))?;
    if Instant::now() >= deadline {
        return Err(timed_out(&mut child));
    }
    ensure!(status.is_some_and(|s| s.success()), FAILED);
    reply.ok_or_else(|| anyhow!(FAILED))
}

include!("script_compat.rs");

fn program(packet: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(packet).map_err(|_| anyhow!(PIPE_ERROR))?;
    let (source, _, _): (String, IgnoredAny, IgnoredAny) =
        serde_json::from_str(text).map_err(|_| anyhow!(PIPE_ERROR))?;
    ensure!(!source.contains('\0'), FAILED);
    // Only the user's script is executable source. JSON.parse preserves keys
    // such as "__proto__" as data. Escape JS line separators for legacy JsRT.
    let mut quoted = serde_json::to_string(text).map_err(|_| anyhow!(PIPE_ERROR))?;
    if quoted.contains(['\u{2028}', '\u{2029}']) {
        quoted = quoted
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029");
    }
    // The script's lexical scope is separate from the caller's variables.
    let mut js = String::with_capacity(source.len() + quoted.len() + SCRIPT_COMPAT.len() + 1024);
    js.push_str(SCRIPT_COMPAT);
    js.push_str(
        r#"(function (load, packet) {
    var stringify = JSON.stringify, isArray = Array.isArray, boxed = Number;
    // A non-finite number normally becomes null in JSON. Also reject
    // integers the runtime could have silently rounded, in either direction.
    function checked(key, value) {
        if (value && typeof value === "object" && value instanceof boxed) value = +value;
        if (typeof value === "number" &&
            !(value >= -9007199254740991 && value <= 9007199254740991)) throw 0;
        return value;
    }
    var args = JSON.parse(packet, checked), config = args[2];
    if (typeof args[1] !== "string" || !config ||
        typeof config !== "object" || isArray(config)) throw 0;
    function noop() {}
    var invoke = load({log:noop, info:noop, warn:noop, error:noop, debug:noop, trace:noop,
        dir:noop, dirxml:noop, table:noop, assert:noop, clear:noop, count:noop,
        countReset:noop, group:noop, groupCollapsed:noop, groupEnd:noop,
        time:noop, timeLog:noop, timeEnd:noop, timeStamp:noop});
    var result = invoke(config, args[1]);
    if (typeof result === "undefined") result = config;
    if (!result || typeof result !== "object" || isArray(result) ||
        typeof result.then === "function") throw 0;
    return stringify(result, checked);
})(function (console) {
    return (function () {
"#,
    );
    js.push_str(source.trim_start_matches('\u{feff}'));
    js.push_str("\n;return main;\n})();\n}, ");
    js.push_str(&quoted);
    js.push_str(");");
    Ok(js)
}

fn evaluate(packet: Vec<u8>) -> Result<String> {
    let js = program(&packet)?;
    drop(packet);
    let result = crate::jsrt::evaluate(&js).map_err(|_| anyhow!(FAILED))?;
    ensure!(
        result.len() <= RESULT_BYTES
            && result.trim_start().starts_with('{')
            && within_structure_limit(result.as_bytes(), MAX_STRUCTURE),
        FAILED
    );
    Ok(result)
}

pub fn run() -> Result<()> {
    require_unelevated()?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    // SAFETY: these are borrowed standard handles, queried without modification.
    let pipes = unsafe {
        GetFileType(stdin.as_raw_handle()) == FILE_TYPE_PIPE
            && GetFileType(stdout.as_raw_handle()) == FILE_TYPE_PIPE
    };
    ensure!(pipes, PIPE_ERROR);
    // The parent normally enforces the tighter deadline. Also bound direct
    // pipe invocations and a stalled parent, even before a packet arrives.
    thread::Builder::new()
        .name("River JS deadline".into())
        .spawn(|| {
            thread::sleep(DEADLINE + Duration::from_millis(250));
            std::process::exit(3);
        })
        .map_err(|_| anyhow!(FAILED))?;
    let packet = read_limited(stdin.lock(), REQUEST_BYTES)?;
    // Only nest the process job once input has closed. This lets the parent
    // finish assigning its own kill-on-close job before it sends any bytes.
    let job = restricted_job(false)?;
    let assigned = unsafe { AssignProcessToJobObject(job.as_raw_handle(), GetCurrentProcess()) };
    ensure!(assigned != 0, FAILED);
    let result = evaluate(packet)?;
    let mut out = stdout.lock();
    out.write_all(result.as_bytes())
        .and_then(|_| out.flush())
        .map_err(|_| anyhow!(PIPE_ERROR))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the staged, non-elevated River.exe alongside this test harness"]
    fn bounded_worker_round_trip() -> Result<()> {
        let exe = std::env::current_exe()?.with_file_name("River.exe");
        let doc: Value = serde_yaml::from_str("rules: ['MATCH,REJECT']")?;
        let answer = apply_in(&exe, "function main(c,n){ c.label=n; }", "演示🌊", &doc)?;
        assert_eq!(answer["label"], "演示🌊");
        let bad = apply_in(
            &exe,
            "function main(){throw new Error('synthetic-marker')}",
            "demo",
            &doc,
        )
        .unwrap_err();
        assert!(!format!("{bad:#}").contains("synthetic-marker"));
        let start = Instant::now();
        let fail = apply_in(&exe, "function main(){while(true){}}", "demo", &doc).unwrap_err();
        assert_eq!(fail.to_string(), TIMEOUT);
        assert!(start.elapsed() < Duration::from_secs(6));
        assert_eq!(
            apply_in(&exe, "function main(c){return c}", "demo", &doc)?,
            doc
        );
        Ok(())
    }

    fn transform(source: &str, name: &str, doc: &Value) -> Result<Value> {
        let packet = request(source, name, doc)?;
        response(evaluate(packet)?.as_bytes())
    }

    #[test]
    fn arguments_stay_data_and_undefined_keeps_mutations() {
        let name = "中文'); throw 123; //\n\u{2028}\u{2029}\\\0";
        let mut doc = Value::Mapping(Default::default());
        doc["__proto__"] = Value::String("literal".into());
        doc["text"] = Value::String(name.into());
        let result = transform(
            "function main(c, n) { console.log(n); c.name = n; c.ok = c.text === n; } //",
            name,
            &doc,
        )
        .unwrap();
        assert_eq!(result["name"].as_str(), Some(name));
        assert_eq!(result["__proto__"].as_str(), Some("literal"));
        assert_eq!(result["ok"].as_bool(), Some(true));
    }

    #[test]
    fn common_console_extensions_stay_silent_and_local() {
        let script="function main(c){console.time('x');console.table(c);console.dir(c);console.group();console.assert(false,c);console.groupEnd();console.timeEnd('x');c.saved=true;return c;}";
        let value = transform(script, "demo", &serde_yaml::from_str("test: OK").unwrap()).unwrap();
        assert_eq!(value["saved"], true);
    }
    #[test]
    fn plain_data_helpers_preserve_entries_and_skip_array_holes() {
        let script = r#"function main(c) {
            var obj = Object.fromEntries([['__proto__', 9], ['key', 1], ['key', 2]]);
            c.own = Object.hasOwn(obj, '__proto__') && obj.__proto__ === 9 &&
                Object.getPrototypeOf(obj) === Object.prototype;
            c.values = Object.values(Object.fromEntries(Object.entries(obj)));
            c.list = [,1,[,2,[3]]].flat(Infinity).flatMap(function (x) { return [,x,x+1]; });
            c.last = c.list.at(-1);
            c.includes = [NaN].includes(NaN) && Array(1).includes(undefined);
            c.enumerable = Object.prototype.propertyIsEnumerable.call(Array.prototype, 'flat');
        }"#;
        let value = transform(script, "demo", &Value::Mapping(Default::default())).unwrap();
        assert_eq!(value["own"], true);
        assert_eq!(
            value["values"],
            serde_yaml::from_str::<Value>("[9,2]").unwrap()
        );
        assert_eq!(
            value["list"],
            serde_yaml::from_str::<Value>("[1,2,2,3,3,4]").unwrap()
        );
        assert_eq!(value["last"].as_i64(), Some(4));
        assert_eq!(value["includes"], true);
        assert_eq!(value["enumerable"], false);
    }
    #[test]
    fn string_helpers_use_literal_search_and_utf16_positions() {
        let script = r#"function main(c) {
            c.literal = 'a.a'.replaceAll('.', '$$').padStart(4, '0').padEnd(5, '!');
            c.empty = 'ab'.replaceAll('', function (m, i) { return i; });
            c.regex = 'a1b2'.replaceAll(/([a-z])(\d)/g, '$2$1');
            c.tail = '🌊'.at(-1).charCodeAt(0);
            c.trim = '\u3000 水 \ufeff'.trimStart().trimEnd();
        }"#;
        let doc = Value::Mapping(Default::default());
        let value = transform(script, "demo", &doc).unwrap();
        assert_eq!(value["literal"], "0a$a!");
        assert_eq!(value["empty"], "0a1b2");
        assert_eq!(value["regex"], "1a2b");
        assert_eq!(value["tail"].as_i64(), Some(0xdf0a));
        assert_eq!(value["trim"], "水");
        for invalid in [
            "function main(c) { 'a'.replaceAll(/a/, 'b'); }",
            "function main(c) { Object.fromEntries([1]); }",
            "function main(c) { [].flatMap(null); }",
        ] {
            assert!(transform(invalid, "demo", &doc).is_err());
        }
    }
    #[test]
    fn grouped_nodes_and_array_edits_leave_input_unmodified() {
        let script = r#"function main(c) {
            var items = ['A', 'B', 'A'], split = Object.groupBy(items, function (name) {
                return name === 'A' ? '__proto__' : 'constructor';
            });
            c.safe = Object.getPrototypeOf(split) === null;
            c.groups = [split.__proto__, split.constructor];
            c.last = items.findLast(function (name) { return name !== 'A'; });
            c.index = items.findLastIndex(function (name) { return name === 'A'; });
            c.newList = items.with(-1, 'C').toReversed();
            c.original = items;
        }"#;
        let result = transform(script, "demo", &Value::Mapping(Default::default())).unwrap();
        let expected: Value = serde_yaml::from_str(
            "{safe: true, groups: [[A, A], [B]], last: B, index: 2, newList: [C, B, A], original: [A, B, A]}",
        )
        .unwrap();
        assert_eq!(result, expected);
    }
    #[test]
    fn reject_lossy_numbers_and_bad_public_packet_shapes() {
        for code in [
            "function main(c){ c.bad = NaN; }",
            "function main(c){ c.bad = [Infinity]; }",
            "function main(c){ c.bad = new Number(Infinity); }",
            "function main(c){ c.bad = -9007199254740992; }",
            "function main(c){ c.bad = [1].with(1, 2); }",
        ] {
            assert!(transform(code, "demo", &Value::Mapping(Default::default())).is_err());
        }
        for raw in [
            r#"["function main(){return {}}",7,{}]"#,
            r#"["function main(){return {}}","n",[]]"#,
            r#"["function main(){return {}}","n",{"n":9007199254740993}]"#,
        ] {
            assert!(evaluate(raw.as_bytes().to_vec()).is_err());
        }
        assert!(response(br#"{"n":9007199254740992.0}"#).is_err());
        assert!(response(br#"{"n":9007199254740991,"p":0.25}"#).is_ok());
    }
    #[test]
    fn returns_new_object_and_suppresses_script_errors() {
        let doc = Value::Mapping(Default::default());
        let result = transform("function main(c,n){return {name:n}}", "demo", &doc).unwrap();
        assert_eq!(result["name"].as_str(), Some("demo"));
        for source in [
            "function main(){ throw 'synthetic-private'; }",
            "function main(){return []}",
            "function main(){return null}",
            "function main(){return 42}",
            "function main(c){c.cycle = c}",
            "function other(){}",
        ] {
            let err = transform(source, "synthetic-private", &doc).unwrap_err();
            assert!(!format!("{err:#}").contains("synthetic-private"));
        }
    }

    #[test]
    fn pipe_boundaries_and_mapping_contract() {
        assert_eq!(read_limited(&b"{}"[..], 2).unwrap(), b"{}");
        assert!(read_limited(&b"{}!"[..], 2).is_err());
        let punctuation = br#"{"key":"\",{[\\","list":[0,1]}"#;
        assert!(within_structure_limit(punctuation, 4));
        assert!(!within_structure_limit(punctuation, 3));
        for bytes in ["[]", "null", "{}", "{}{}", "{\"synthetic-private\":"] {
            assert_eq!(response(bytes.as_bytes()).is_ok(), bytes == "{}");
        }
        assert!(request("", "", &Value::Null).is_err());
        let mut doc = Value::Mapping(Default::default());
        doc["wide"] = Value::from(9_007_199_254_740_993_u64);
        assert!(request("", "", &doc).is_err());
    }
}
