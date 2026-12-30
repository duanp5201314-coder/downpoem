"""Small, synthetic checks supplementary to qa/verify.py. Uses its production gate.

    python -I -B sprint/qa/complement.py --build builds/<tag> --out <fresh>
"""
from __future__ import annotations

from collections import Counter
import argparse
import ctypes as C
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess as sp
import sys

if not __debug__ or not sys.flags.dont_write_bytecode or not sys.flags.isolated:
    raise SystemExit("Use python -I -B without -O.")
if os.name != "nt" or sys.version_info < (3, 10):
    raise SystemExit("Windows and Python 3.10+ required.")

HERE = Path(__file__).resolve().parent
QA = HERE.parents[1] / "qa" if HERE.parent.name == "sprint" else HERE
sys.path[:0] = [str(QA), str(HERE)]
from gate import Runner, FLAGS, SECRET_MARKERS, local_directory, plain_file, sha
from verify import preflight, read_json, RUNTIME, check_render_frame
import extra_inputs as fixtures

# Each entry fixes the command and expected exit independently of the code that
# builds the inputs. Unknown or duplicated cases fail before launching an EXE.
def plan():
    groups = (
        ("prefs", "--check-preferences", 0, "partialMerge nullWithPort aliasPort"),
        ("prefs", "--check-preferences", 2, "emptyWithPort systemBoolPort"),
        ("source", "--check-library", 0, "legacyName currentExplicit inactive"),
        ("source", "--check-library", 3, "priorName currentName oldExplicit active"),
        ("mrs", "--check-offline", 0, "remoteList remoteYaml"),
        ("mrs", "--check-offline", 2, "localList localYaml remoteEmpty remoteSeven commentsOnly"),
        ("mrs", "--prepare-offline", 2, "localTruncated"),
        ("library", "--check-library-offline", 2, "lastInvalidCheck"),
        ("library", "--prepare-library-offline", 2, "lastInvalidSave lastLocked"),
        ("library", "--check-library-offline", 0, "nonContiguous"),
        ("library", "--prepare-library-offline", 0, "retry"),
        ("library", "--check-backup", 0, "detached"),
        ("library", "--check-backup", 2, "readLocked"),
    )
    required = {}
    for group, flag, expected, labels in groups:
        assert flag in FLAGS
        for label in labels.split():
            key = group + "." + label
            assert key not in required
            required[key] = (flag, expected)
    assert len(required) == 27
    return required


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf8")


def digest(value):
    return sha256(canonical(value)).hexdigest()


# This is the closed set of modes already exercised by qa/frame_replay.py.
# Only stdin data is supplied. No sample files, paths, URLs or adapter access.
MODES = ("compare", "bands", "strips", "full")
SERIES = [[0, 0, 0], [1, 1, 0], [3000001, 1, 3], [6000002, 1, 3]]
INVALID = {
    "badInitialTime": (b"[[1,0,0],[2,0,0]]", b"counter sequence"),
    "txRetreat": (b"[[0,2,1],[1,2,0]]", b"counter sequence"),
    "missingCounter": (b"[[0,0],[1,1,0]]", b"series format"),
    "extraCounter": (b"[[0,0,0],[1,2,3,4]]", b"series format"),
    "fraction": (b"[[0,0,0],[1.5,1,2]]", b"series format"),
    "negative": (b"[[0,0,0],[1,1,-1]]", b"series format"),
    "trailing": (b"[[0,0,0],[1,1,1]]null", b"series format"),
}


def validate_render(data, mode):
    assert data["app"] == "0.1.7" and data["render"] == mode and data["offline"] is True
    assert data["gdi"] == (mode == "compare") and data["damage_check"] is None
    assert data["series"] == len(SERIES) and data["watch_changes"] == 1 and data["rule_loads"] == 0
    assert len(data["frames"]) == len(SERIES) + 1
    compact = []
    for i, f in enumerate(data["frames"]):
        assert f["frame"] == i and (f["w"], f["h"], f["scale"]) == (1020, 712, 1)
        assert f["force"] == (i == 0)
        check_render_frame(f, mode, timing=False)
        top, height, hit, bands = f["first_row"], f["rows"], f["hit"], f["bands"]
        compact.append([top, height, hit, bands])
    return compact


def series_cases(gate, app):
    # Runner.run is for file diagnostics only. Keep these stdin checks separate,
    # with the same preflight, hash, working folder and environment as that gate.
    frames = {}
    records = []
    specs = [(k, "bands", v, reason) for k, (v, reason) in INVALID.items()]
    specs.extend((mode, mode, canonical(SERIES), None) for mode in MODES)
    for label, mode, packet, reason in specs:
        key = "render." + label
        gate.current = key
        gate.last_result = None
        assert mode in MODES and type(packet) is bytes and 0 < len(packet) < 256
        assert gate.apps == {app} and app.name == "River.exe"
        assert sha(plain_file(app)) == gate.digest and local_directory(gate.root) == gate.root
        expected = 2 if reason is not None else 0
        result = sp.run(
            [app, "--check-render", mode, "--series"], executable=app, shell=False,
            cwd=gate.root, env=gate.env, creationflags=sp.CREATE_NO_WINDOW,
            input=packet, stdout=sp.PIPE, stderr=sp.PIPE, timeout=30,
        )
        gate.last_result = (key, result.returncode, expected)
        assert not any(tag in result.stdout or tag in result.stderr for tag in SECRET_MARKERS)
        for path in (gate.root, app):
            assert str(path).casefold() not in (result.stdout + result.stderr).decode("utf8").casefold()
        assert result.returncode == expected
        zeros = None
        if reason is not None:
            assert not result.stdout and reason in result.stderr
        else:
            assert not result.stderr
            data = json.loads(result.stdout)
            frames[mode] = validate_render(data, mode)
            # The historical field counts equal consecutive readings. An
            # unavailable cycle counter fails the R12 command before output.
            zeros = sum(f["layout_cycles"] == 0 or f["raster_cycles"] == 0 for f in data["frames"])
        records.append(dict(name=key, flag="--check-render", mode=mode, expected=expected,
                            code=result.returncode, input_sha256=sha256(packet).hexdigest(),
                            frames_with_unconfirmed_cycles=zeros,
                            validation=reason.decode("ascii") if reason else "frame checks"))
    assert len(records) == 11 and len(frames) == 4
    assert frames["compare"] == frames["bands"]
    assert all(v[:3] == w[:3] for v, w in zip(frames["full"], frames["strips"], strict=True))
    return records, frames


def static_routes(src):
    # The frontend diagnostics must exit before service bootstrapping.
    main = plain_file(src / "src/main.rs").read_text("utf8")
    assert main.index("render_check::cli(") < main.index("tunnel::bootstrap()")
    render = plain_file(src / "src/render_check.rs").read_text("utf8")
    for literal in ("--check-render", "--series", *MODES):
        assert '"' + literal + '"' in render
    assert "Worker::disconnected()" in plain_file(src / "src/app.rs").read_text("utf8")
    assert "read_series()" in render and "replay_interface(" in render


def audit(report):
    required = plan()
    assert len(report["commands"]) == len(required)
    assert {v["name"]: (v["flag"], v["code"]) for v in report["commands"]} == required
    assert all(v["ok"] and v["expected"] == v["code"] for v in report["commands"])
    assert len(report["render"]) == 11
    render_expected = {"render." + k: 2 for k in INVALID}
    render_expected.update({"render." + k: 0 for k in MODES})
    assert {v["name"]: v["code"] for v in report["render"]} == render_expected
    assert all(v["expected"] == v["code"] for v in report["render"])
    rows = report["commands"] + report["render"]
    assert len(rows) == report["invocations"] == 38
    assert Counter(v["code"] for v in rows) == {0: 15, 2: 19, 3: 4}
    counts = Counter(v["name"].split(".")[0] for v in rows)
    assert counts == {"prefs": 5, "source": 7, "mrs": 8, "library": 7, "render": 11}
    assert report["groups"] == counts
    assert report["frames"]["compare"] == report["frames"]["bands"]
    assert report["input_snapshot_before"] == report["input_snapshot_after"]


def main(argv):
    if C.windll.shell32.IsUserAnAdmin() or "RIVER_TEST_INSTALLED_SERVICE" in os.environ:
        raise RuntimeError("ordinary user only")
    build = local_directory(argv.build)
    candidate = local_directory(argv.candidate) if argv.candidate else build
    source = local_directory(argv.source or QA.parent / "client")
    out = local_directory(argv.out, new=True)
    for fixed in (candidate, build, source, QA, HERE):
        assert not out.is_relative_to(fixed)
    app, hashes, n_sources = preflight(build, candidate, source)
    static_routes(source)
    out.mkdir(exist_ok=False)
    gate = Runner(local_directory(out), app, hashes["River.exe"])
    try:
        expected = plan()
        def case(name, args, code):
            assert expected.get(name) == (args[0], code)
            # Binary samples intentionally stop at extension, size or header.
            # Refuse even an accidental valid compressed input here.
            for arg in args[1:]:
                f = Path(arg)
                if f.suffix.lower() == ".mrs":
                    assert f.is_relative_to(out) and plain_file(f).stat().st_size < 8
            message = gate.run(name, app, args, code)
            gate.codes[-1]["expected"] = code
            return message

        assert fixtures.prefs(out, case) == 5
        assert fixtures.sources(out, case, app) == 7
        assert fixtures.providers(out, case) == 8
        assert fixtures.whole(out, case, app) == 7
        assert len(gate.codes) == len(expected)
        assert not gate.scripts
        before = digest(fixtures.snapshot(out))
        records, frames = series_cases(gate, app)
        gate.finish()
        after = digest(fixtures.snapshot(out))
        assert set(p.name for p in out.iterdir()) == {"p", "s", "m", "b", "new", "empty-environment"}
        assert read_json(build / "artifacts.json") == hashes
        assert all(sha(plain_file(candidate / rel)) == hashes[rel] for rel in ("River.exe", *RUNTIME))
        commands = [{k: v[k] for k in ("name", "flag", "expected", "code", "ok")} for v in gate.codes]
        report = dict(
            format="river-complement-1", version="0.1.7", extracted=bool(argv.candidate),
            app=hashes["River.exe"], payload=None, source_files=n_sources,
            source_manifest=sha(build / "source.json"), plan_sha256=digest(expected),
            script_hashes={p.name: sha(p) for p in [Path(__file__), HERE / "extra_inputs.py",
                                                  QA / "verify.py", QA / "gate.py"]},
            input_snapshot_before=before, input_snapshot_after=after,
            groups=dict(Counter(v["name"].split(".")[0] for v in commands + records)),
            commands=commands, render=records, frames=frames, invocations=len(commands) + len(records),
            scope="Synthetic diagnostics, DPAPI fixtures, and offscreen rendering. No live TUN assertions.",
            samples=SERIES, frame_columns=["first_row", "rows", "hit", "bands"],
            converter="No valid binary MRS input supplied. Text and YAML replacements only.",
        )
        audit(report)
        target = out / "checks.json"
        with target.open("x", encoding="utf8") as fp:
            json.dump(report, fp, ensure_ascii=False, indent=2)
        reread = read_json(target)
        assert report == reread
        audit(reread)
        print("PASS 38 supplementary calls, including 11 synthetic render cases.")
        return 0
    except Exception as exc:
        fields = ["FAILED", gate.current, type(exc).__name__]
        if gate.last_result is not None and gate.current == gate.last_result[0]:
            fields += ["exit", str(gate.last_result[1]), "expected", str(gate.last_result[2])]
        failure(fields, exc)
        return 1


def failure(fields, exc):
    # Never echo commands, paths, fixture bodies, output or the environment.
    trace = exc.__traceback__
    while trace:
        file = Path(trace.tb_frame.f_code.co_filename)
        if file.is_relative_to(HERE) or file.is_relative_to(QA):
            fields.append(f"{file.name}@{trace.tb_lineno}")
        trace = trace.tb_next
    print(*fields, file=sys.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--candidate")
    parser.add_argument("--source")
    try:
        status = main(parser.parse_args())
    except Exception as exc:
        failure(["FAILED", "preflight", type(exc).__name__], exc)
        status = 1
    sys.exit(status)
