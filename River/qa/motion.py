"""Collect the optional R13 production motion diagnostic only.

Run with python -I -B motion.py --build <build> --out <fresh directory>
[--candidate <unpacked application>] [--rounds 2|4].
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys

if not __debug__ or not sys.flags.isolated or not sys.flags.dont_write_bytecode:
    raise SystemExit("Use python -I -B without -O.")
if os.name != "nt" or sys.version_info < (3, 10):
    raise SystemExit("Windows and Python 3.10+ required.")

HERE = Path(__file__).resolve().parent
QA = HERE.parents[2] / "qa" if HERE.name == "r13" and HERE.parent.name == "qa" else HERE
sys.path[:0] = [str(HERE), str(QA)]
from motion_stats import audit
from gate import environment, local_directory, plain_file, sha
from verify import preflight, read_json, RUNTIME


MODES = ("full", "strips", "bands")
NEGATIVE = (
    ("--check-render", "--motion"),
    ("--check-render", "--motion", "bands"),
    ("--check-render", "invalid", "--motion"),
    ("--check-render", "bands", "--motion", "extra"),
    ("--check-render", "bands", "--motion", "--series"),
)
ALLOWED = tuple(("--check-render", m, "--motion") for m in ("compare", *MODES))


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("duplicate key")
    return data


def _reject(_):
    raise ValueError("non-finite number")


def _write(path, data):
    with path.open("x", encoding="ascii", newline="\n") as fp:
        json.dump(data, fp, allow_nan=False, ensure_ascii=True, separators=(",", ":"))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--build", required=True)
    parser.add_argument("--candidate")
    parser.add_argument("--source")
    parser.add_argument("--out", required=True)
    parser.add_argument("--rounds", type=int, choices=(2, 4), default=4)
    args = parser.parse_args()
    assert not ctypes.windll.shell32.IsUserAnAdmin(), "ordinary user only"
    assert "RIVER_TEST_INSTALLED_SERVICE" not in os.environ, "service test mode forbidden"
    build = local_directory(args.build)
    candidate = local_directory(args.candidate) if args.candidate is not None else build
    if args.candidate is not None:
        assert args.candidate and not candidate.samefile(build), "candidate must be an independent extraction"
    src = local_directory(args.source or QA.parent / "client")
    dest = local_directory(args.out, new=True)
    assert not any(dest.is_relative_to(p) for p in (src, build, candidate, HERE, QA))
    app, pins, source_count = preflight(build, candidate, src)
    manifest = sha(plain_file(build / "source.json"))
    code = plain_file(src / "src" / "render_check.rs").read_text(encoding="utf8")
    cli = code.split("fn cli(", 1)[1].split("fn ", 1)[0]
    assert all(f'"{flag}"' in cli for flag in ("--check-render", "--motion"))
    assert "motion::run(mode)" in cli and "_ => return Some(2)" in cli
    assert all(f'"{mode}"' in cli for mode in ("compare", *MODES))
    dest.mkdir()
    env = environment(dest)
    private = dest / "empty-environment"
    folders = set(private.iterdir())

    def invoke(command):
        assert command in ALLOWED or command in NEGATIVE
        assert app.name == "River.exe" and sha(plain_file(app)) == pins["River.exe"]
        assert local_directory(dest) == dest
        r = subprocess.run(
            [str(app), *command], executable=str(app), cwd=dest, shell=False, env=env,
            creationflags=subprocess.CREATE_NO_WINDOW, timeout=45, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert set(dest.iterdir()) == {private} and set(local_directory(private).iterdir()) == folders
        assert all(not any(local_directory(folder).iterdir()) for folder in folders)
        if command in NEGATIVE:
            assert r.returncode == 2 and not r.stdout and not r.stderr
            return dict(args=list(command), code=r.returncode, stdout_bytes=len(r.stdout),
                        stderr_bytes=len(r.stderr))
        assert r.returncode == 0 and not r.stderr and 0 < len(r.stdout) <= 1024 * 1024
        report = json.loads(r.stdout.decode("utf8"), object_pairs_hook=_unique, parse_constant=_reject)
        assert report["render"] == command[1] and report["motion"] is True and report["offline"] is True
        return report

    negatives = [invoke(command) for command in NEGATIVE]
    proof = invoke(("--check-render", "compare", "--motion"))
    records = []
    for block in range(1, args.rounds + 1):
        for mode in MODES if block in (1, 4) else MODES[::-1]:
            report = invoke(("--check-render", mode, "--motion"))
            records.append(dict(block=block, mode=mode, report=report))
        print("Verified command block", block, flush=True)
    assert read_json(build / "artifacts.json") == pins
    assert all(sha(plain_file(candidate / name)) == pins[name] for name in ("River.exe", *RUNTIME))
    assert sha(plain_file(build / "source.json")) == manifest
    doc = dict(format="river-motion-1", app=pins["River.exe"], extracted=bool(args.candidate),
               source_manifest=manifest, source_files=source_count, rounds=args.rounds,
               negative=negatives, compare=proof, records=records)
    reduced = audit(doc)
    _write(dest / "motion.json", doc)
    _write(dest / "reduced.json", reduced)
    assert audit(read_json(dest / "motion.json")) == read_json(dest / "reduced.json")
    print("PASS. Motion blocks", args.rounds, "reference pixels", reduced["compared_pixels"])


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Do not echo application output, command lines, local paths or the user environment.
        print("Motion collection failed.", type(error).__name__, file=sys.stderr)
        raise SystemExit(1) from None
