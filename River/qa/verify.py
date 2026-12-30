"""Verify a local River 0.1.7 production package with synthetic offline cases only.

Use python -I -B verify.py --build <build> --out <new-local-folder> [--candidate <unpacked>]
"""
from __future__ import annotations

import argparse
import ctypes as c
from ctypes import wintypes as wt
import json
import os
from pathlib import Path
import re
import struct
import sys

if not __debug__ or not sys.flags.isolated or not sys.flags.dont_write_bytecode:
    raise SystemExit("Use python -I -B without -O.")
if os.name != "nt" or sys.version_info < (3, 10):
    raise SystemExit("Requires Windows and Python 3.10+.")

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from gate import Runner, FLAGS, local_directory, plain_file, sha
from fixtures import original, js, additions, faults

RUNTIME = {
    "runtime/mihomo.exe": "c71bde2f994cdaf7b59d540f129cca6979a17d3c6041152809a7ae0b75bcf478",
    "runtime/resources/ASN.mmdb": "c9d3c3f57a9dc394e754094f5ff8d596857066efd4a5a862afe817bc97b98f66",
    "runtime/resources/Country.mmdb": "83d74f5ddede7aa8a842e4025318f5428e06db969593a9210b92c80b17c09c1d",
    "runtime/resources/geoip.dat": "0c4d0fa776ca4b35daa40b49ab5d8dde48295c488a51643575936a94d6b56d63",
    "runtime/resources/geosite.dat": "8013bf08212e9cef6ce714457f6cf8b3608a026f4b5b2bd16b0722ce091d2268",
}
SUCCESS = "River 0.1.7 · Mihomo + 4 GEO OK"


def read_json(path):
    def no_duplicates(pairs):
        mapping = dict(pairs)
        assert len(mapping) == len(pairs)
        return mapping
    return json.loads(plain_file(path).read_text("utf-8-sig"), object_pairs_hook=no_duplicates)


def file_version(path):
    # Read a version resource as data. Never load the image as executable code.
    dll = c.WinDLL("version.dll", use_last_error=True)
    size = dll.GetFileVersionInfoSizeW
    size.argtypes = [wt.LPCWSTR, c.POINTER(wt.DWORD)]
    size.restype = wt.DWORD
    read = dll.GetFileVersionInfoW
    read.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID]
    read.restype = wt.BOOL
    query = dll.VerQueryValueW
    query.argtypes = [wt.LPCVOID, wt.LPCWSTR, c.POINTER(c.c_void_p), c.POINTER(wt.UINT)]
    query.restype = wt.BOOL
    count = size(str(path), None)
    assert 0 < count <= 2**20
    blob = c.create_string_buffer(count)
    assert read(str(path), 0, count, blob)
    fixed, size = c.c_void_p(), wt.UINT()
    assert query(blob, "\\", c.byref(fixed), c.byref(size)) and size.value >= 52
    signature, _, high, low = struct.unpack("<4I", c.string_at(fixed, 16))
    assert signature == 0xfeef04bd
    return high >> 16, high & 65535, low >> 16, low & 65535


def verify_tree(src, build):
    # A build can be tested against an archived, exact source tree with --source.
    inputs = read_json(build / "source.json")
    assert isinstance(inputs, list) and inputs
    root = local_directory(src / "src")
    rust = {}
    for folder, dirs, files in os.walk(root, followlinks=False):
        location = Path(folder)
        for d in dirs:
            local_directory(location / d)
        for f in files:
            if not f.endswith(".rs"):
                continue
            path = plain_file(location / f)
            assert f != "detached_mrs.rs" and "detached_mrs" not in path.read_text("utf8")
            rust[path.relative_to(src)] = sha(path)
    assert len(inputs) == len(rust) and {Path(row["file"]): row["sha256"] for row in inputs} == rust
    project = read_json(build / "project.json")
    expected = {Path(f): sha(plain_file(src / f)) for f in
                ("Cargo.toml", "Cargo.lock", "build.rs", "river.manifest")}
    for folder, dirs, files in os.walk(local_directory(src / "vendor"), followlinks=False):
        location = Path(folder)
        for d in dirs:
            local_directory(location / d)
        for f in files:
            dep = plain_file(location / f)
            expected[dep.relative_to(src)] = sha(dep)
    assert Path("vendor/ab_glyph/Cargo.toml") in expected
    assert len(project) == len(expected)
    assert {Path(row["file"]): row["sha256"] for row in project} == expected
    package = plain_file(src / "Cargo.toml").read_text("utf-8-sig").split("[package]", 1)[1].split("\n[", 1)[0]
    assert re.search(r'(?m)^version\s*=\s*"0\.1\.7"\s*$', package)
    main = (root / "main.rs").read_text("utf8")
    order = ("fn main()", "system_libraries_only()", "security::standard_user()", "--river-js-stdio",
             '"--check-extension-safety"', '"--check-activity"', "meter::diagnostic(", "render_check::cli(", "independence::cli(", "migration::save_cli(",
             "tunnel::bootstrap()", "trial_key(", "fn run()", "platform::single_instance(")
    positions = [main.index(term) for term in order]
    assert positions == sorted(positions), "entry point routing"
    activity = main[main.index('"--check-activity"'):main.index("meter::diagnostic(")]
    assert "args.len() == 1" in activity and "std::process::exit(2)" in activity
    assert all(name + "::offline_check()" in activity for name in ("activity", "meter", "frame_stats"))
    # R12 diagnostics must reject extra arguments before either adapter read.
    meter = (root / "meter.rs").read_text("utf8").split("fn diagnostic(", 1)[1].split("\n}", 1)[0]
    assert re.findall(r'"(--[\w-]+)"', meter) == ["--measure-tun-read", "--read-tun-counters"]
    measure, single = meter.split('"--read-tun-counters"', 1)
    assert 'if args.first().is_some_and(|v| v == "--measure-tun-read")' in measure
    assert 'if !args.first().is_some_and(|v| v == ' in measure and "return None;" in single
    for section, call in ((measure, "measure_reads()"), (single, "read()")):
        assert section.index("args.len() != 1") < section.index("return Some(2);") < section.index(call)
    assert single.index("return None;") < single.index("args.len() != 1")
    render_source = (root / "render_check.rs").read_text("utf8")
    render = render_source.split("fn cli(", 1)[1].split("fn ", 1)[0]
    assert "--check-render" in render and "return None" in render
    assert not any(f'"{flag}"' in render for flag in FLAGS)
    assert '"memory_readable"' in render_source and '"envelope_rows"' in render_source
    for call in ("crate::manual_update::offline_check()", "crate::independence::panel::verify_panel()"):
        assert re.search(r"if\s+pages\s*\{\s*" + re.escape(call) + r"\s*\?;", render_source)
    assert "std::process::exit(2)" in main[main.index("trial_key("):main.index("fn run()")]
    commands = (root / "independence.rs").read_text("utf8") + (root / "migration.rs").read_text("utf8")
    assert all(f'"{flag}"' in commands for flag in FLAGS)
    assert 'mod jsrt;' not in main and 'mod jschild;' not in main and 'jschild::run' not in main
    for name in ("tunnel.rs","tunnel/access.rs","pages.rs"):
        source=(root/name).read_text("utf8")
        assert not any(word in source for word in ("ShellExecute", "CreateServiceW", "runas", "request_install("))
    assert "Engine::start(exe, dir, yaml, port, true)" not in (root/"tunnel.rs").read_text("utf8")
    for step in ("check", "desktop"):
        raw = plain_file(build / (step + ".log")).read_bytes()
        text = raw.decode("utf-16" if raw.startswith(b"\xff\xfe") else "utf-8-sig", errors="replace")
        assert "Finished" in text and not re.search(r"(?m)^error(?:\[|:)", text), "build log"
    return len(rust)


def check_render_frame(frame, mode, *, timing):
    """Validate R12 output before reducing frames to metrics or short probe tuples."""
    for key in ("h", "w", "first_row", "rows", "envelope_rows", "bands", "pws", "private_bytes",
                "layout_cycles", "raster_cycles", "elapsed_us", "raster_us",
                "cache_bytes", "full_buffer", "band_buffer"):
        assert type(frame[key]) is int and 0 <= frame[key] < 2**64, key
    assert frame["memory_readable"] is True and frame["pws"] > 0 and frame["private_bytes"] > 0
    assert frame["raster_us"] <= frame["elapsed_us"] and frame["cache_bytes"] <= 384 * 1024
    # Counter failures cause the R12 command to fail. Equal readings are recorded
    # by short functional probes, but timing runs require positive cycle deltas.
    if timing:
        assert frame["layout_cycles"] > 0 and frame["raster_cycles"] > 0
    n, span, top = frame["rows"], frame["envelope_rows"], frame["first_row"]
    assert n <= span <= frame["h"] - top and (n > 0 or span == 0)
    assert frame["hit"] is (n == 0) and type(frame["force"]) is bool
    if frame["force"] or mode in ("full", "strips"):
        assert n == frame["h"]
    if mode == "full" or not n:
        assert frame["bands"] == 0
    else:
        assert 1 <= frame["bands"] <= min(16, n)
    assert (frame["full_buffer"] > 0) == (mode in ("full", "compare"))
    assert (frame["band_buffer"] > 0) == (mode != "full")


def preflight(build, candidate, src):
    digests = read_json(build / "artifacts.json")
    assert set(digests) == {*RUNTIME, "River.exe"}
    assert all(re.fullmatch(r"[a-f0-9]{64}", digest) for digest in digests.values())
    assert all(digests[rel] == digest for rel, digest in RUNTIME.items())
    assert digests["River.exe"] not in RUNTIME.values()
    # Only a single production EXE may be present at the application root.
    assert {p.name for p in candidate.glob("*.exe")} == {"River.exe"}
    assert not any(p.suffix.casefold() in (".dll", ".com") for p in candidate.iterdir())
    runtime = local_directory(candidate / "runtime")
    assert {p.name for p in runtime.iterdir()} == {"mihomo.exe", "resources"}
    assets = local_directory(runtime / "resources")
    assert {p.relative_to(candidate).as_posix() for p in assets.iterdir()} == set(RUNTIME) - {"runtime/mihomo.exe"}
    for rel in ("River.exe", *RUNTIME):
        path = candidate / rel
        local_directory(path.parent)
        assert sha(plain_file(path)) == digests[rel]
    app = candidate / "River.exe"
    assert file_version(app)[:3] == (0, 1, 7)
    image = app.read_bytes()
    pe, = struct.unpack_from("<I", image, 0x3c)
    assert image[:2] == b"MZ" and image[pe:pe+4] == b"PE\0\0"
    assert struct.unpack_from("<H", image, pe + 4)[0] == 0x8664
    assert struct.unpack_from("<H", image, pe + 24)[0] == 0x20b
    assert struct.unpack_from("<H", image, pe + 24 + 68)[0] == 2, "GUI image required"
    from hardening import inspect_image
    inspect_image(image, desktop=True)
    assert not list(candidate.glob("payload-*.bin"))
    assert not list(build.glob("payload-*.bin"))
    sources = verify_tree(src, build)
    return app, digests, sources


def regression(runner, app):
    baseline = read_json(HERE / "fixtures" / "original.json")
    assert len(baseline) == len({name for name, code in baseline}) == 216
    assert baseline[-2:] == [["scripts", 0], ["geo", 0]] and ["prefs_system", 3] in baseline
    adapted = {"prefs_system": 0, "backup_complete": 3, "backup_relative": 3}
    expected = [(name, adapted.get(name, code)) for name, code in baseline[:-2]]
    # Exclude the original Mihomo -t operation. Static GEO verification is
    # deliberately reported separately and does not count as a core test.
    def dispatch(name, exe, args, code=0):
        i = len(runner.codes)
        assert i < len(expected) and expected[i] == (name, code), "unexpected case or exit expectation"
        out = runner.run(name, exe, args, code)
        if name == "runtime":
            assert out.strip() == SUCCESS
        if name in ("prefs_system", "prefs_systemPort"):
            assert "跟随系统" in out
        return out

    original.exercise(runner.root, app, dispatch, sha)
    assert [(record["name"], record["code"]) for record in runner.codes] == expected
    runner.script_cases(app, js.fixtures(), watchdog=True)
    assert len(runner.scripts) == 16
    return dict(original=216, reproduced=len(expected) + 1, cli=len(expected), script_suite=1,
                script_cases=len(runner.scripts), excluded=["geo (Mihomo -t)"],
                adapted=["prefs_system", "prefs_systemPort", "backup_complete", "backup_relative", "script suite expects refusal without execution"])


def main(args):
    if c.windll.shell32.IsUserAnAdmin() or "RIVER_TEST_INSTALLED_SERVICE" in os.environ:
        raise RuntimeError("ordinary user only")
    build = local_directory(args.build)
    candidate = local_directory(args.candidate) if args.candidate else build
    src = local_directory(args.source or HERE.parent / "client")
    out = local_directory(args.out, new=True)
    assert not out.is_relative_to(candidate) and not out.is_relative_to(src)
    runner = None
    where = "preflight"
    try:
        app, digests, source_count = preflight(build, candidate, src)
        if args.static_only:
            print(f"STATIC OK 0.1.7, {source_count} sources, pinned runtime, no service payload, hardened portable. No launches.")
            return 0
        where = "isolation"
        out.mkdir(exist_ok=False)
        assert local_directory(out) == out
        runner = Runner(out, app, digests["River.exe"])
        old = regression(runner, app)
        print("Historical offline groups passed:", old["reproduced"], flush=True)
        starts = len(runner.codes), len(runner.scripts)
        additions.exercise(out, app, runner.run)
        runner.script_cases(app, additions.scripts())
        extra = dict(cli=len(runner.codes) - starts[0], script_cases=len(runner.scripts) - starts[1])
        assert extra == {"script_cases": 5, "cli": 79}
        print("New checks passed:", extra, flush=True)
        relocation = faults.exercise(runner, candidate, digests)
        assert relocation["historical"] == 51 and relocation["added"] == 4
        runner.finish()
        assert digests == read_json(build / "artifacts.json")
        assert all(sha(plain_file(candidate / rel)) == digests[rel] for rel in ["River.exe", *RUNTIME])
        assert len(runner.codes) == old["cli"] + extra["cli"] + relocation["historical"] + relocation["added"]
        report = dict(
            version="0.1.7", extracted=bool(args.candidate), app=digests["River.exe"],
            runtime=RUNTIME, service_payload=None, source_files=source_count,
            baseline=old, additional=extra, relocation=relocation,
            desktop_tests="type-check only", service_execution="none by this runner",
            mihomo_execution="none by this runner", gui="not requested", tun="not requested",
            ordinary_user=True, empty_environment=True, encrypted_fixtures="synthetic user-mode DPAPI",
            production_invocations=len(runner.codes) + len(runner.scripts),
            commands=runner.codes, scripts=runner.scripts,
        )
        target = out / "checks.json"
        with target.open("x", encoding="utf8") as file:
            json.dump(report, file, ensure_ascii=False, indent=2)
        assert read_json(target) == report
        print("Relocation checks passed:", relocation["historical"], "+", relocation["added"])
        print("PASS", report["production_invocations"], "offline River invocations, no core invoked by runner.")
        return 0
    except Exception as e:
        detail = ""
        if runner is not None:
            where = runner.current
            if runner.last_result and runner.last_result[0] == where:
                _, actual, wanted = runner.last_result
                detail = f"exit={actual}" + ("" if wanted is None else f" expected={wanted}")
        # Diagnostics never replay application output, environment, file paths,
        # subprocess command lines or raw arguments, including on timeout.
        frames = []
        tb = e.__traceback__
        while tb is not None:
            frame = Path(tb.tb_frame.f_code.co_filename)
            if frame.is_relative_to(HERE):
                frames.append(f"{frame.name}@{tb.tb_lineno}")
            tb = tb.tb_next
        print("FAILED", where, type(e).__name__, detail, " ".join(frames), file=sys.stderr)
        return 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", required=True, help="build.ps1 client output directory")
    parser.add_argument("--out", required=True, help="new folder with a plain, existing parent")
    parser.add_argument("--source", help="matching client source, defaults to ../client")
    parser.add_argument("--candidate", help="unpacked program folder to check instead of build")
    parser.add_argument("--static-only", action="store_true", help="inspect package, do not launch anything")
    try:
        status = main(parser.parse_args())
    except Exception as issue:
        print("FAILED startup", type(issue).__name__, file=sys.stderr)
        status = 1
    sys.exit(status)
