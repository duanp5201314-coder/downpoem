"""Verified desktop release only. Fixed local diagnostics with synthetic data."""
import argparse, ctypes, json, os, subprocess, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from gate import environment, local_directory, plain_file, sha, SECRET_MARKERS
from hardening import inspect_image
from verify import preflight
from extra_inputs import seal

def exercise(args):
    assert os.name == "nt" and __debug__ and not ctypes.windll.shell32.IsUserAnAdmin()
    assert "RIVER_TEST_INSTALLED_SERVICE" not in os.environ
    build = local_directory(args.build)
    candidate = local_directory(args.candidate or args.build)
    src = local_directory(args.source or HERE.parent / "client")
    out = local_directory(args.out, new=True)
    assert not any(out.is_relative_to(p) for p in (candidate, build, src, HERE))
    app, digests, count = preflight(build, candidate, src)
    desktop = inspect_image(app.read_bytes(), desktop=True)
    # Only a local, data-only check is permitted: no service or pipe access.
    access = (src / "src/tunnel/access.rs").read_text("utf8")
    local_check = access.split("pub fn self_check()", 1)[1].split("\n}", 1)[0]
    assert "let g = prepare()?" in local_check and "verified_core(" in local_check
    selected = access[access.index("fn prepare()"):access.index("pub struct Sc")]
    assert "profiles::data_dir()" in selected and "library.effective_yaml()?" in selected
    retired = (src / "src/tunnel.rs").read_text("utf8").split("enum PortableCommand",1)[1].split("#[cfg(test)]",1)[0]
    for flag in ("--install-tun", "--authorize-tun", "--tun-service"):
        assert flag in retired
    assert "Some(PortableCommand::Reject)" in retired and "Some(2)" in retired
    assert not any(x in selected+local_check+retired for x in ("StartServiceW", "Channel::", "Sc::", "Session::", "dispatch()", "install("))
    out.mkdir()
    env = environment(local_directory(out))
    home = local_directory(env["LOCALAPPDATA"])
    tmp = local_directory(env["TEMP"])
    assert home.is_relative_to(out) and tmp.is_relative_to(out)
    assert not any(home.iterdir()) and not any(tmp.iterdir())
    checks = []
    def run(name, argv, code, expected="", *, storage=False):
        assert argv[0] in ("--check-core-policy", "--check-extension-safety", "--check-private-storage",
                            "--check-tun", "--river-js-stdio", "--check-runtime", "--check-tun-state")
        assert len(argv) == 1 or (len(argv) == 2 and argv[1] in ("extra", "--river-js-stdio"))
        assert sha(plain_file(app)) == digests["River.exe"]
        assert str(home) == env["LOCALAPPDATA"]
        cwd = tmp if storage else out
        childenv = dict(env, TMP=str(tmp)) if storage else env
        p = subprocess.run([app, *argv], executable=app, cwd=cwd, env=childenv, shell=False,
                           stdin=subprocess.DEVNULL, capture_output=True,
                           creationflags=subprocess.CREATE_NO_WINDOW, timeout=20)
        assert p.returncode == code, (name, p.returncode, code)
        assert not any(s in p.stdout+p.stderr for s in SECRET_MARKERS)
        text = (p.stdout+p.stderr).decode("utf8").strip()
        assert not any(v in text for v in (str(out), "PRIVATE_", "private.invalid", "https://", "fixture-"))
        if expected:
            assert expected in text, name
        else:
            assert not text, name
        if not code:
            assert not p.stderr
        if code == 1:
            assert not p.stdout
        checks.append(dict(case=name, expected=code, actual=p.returncode))
    for label, flag, ok in (
        ("core", "--check-core-policy", "core policy OK"),
        ("extension", "--check-extension-safety", "extension safety OK"),
        ("state", "--check-tun-state", "offline TUN state OK"),
    ):
        run(label, [flag], 0, ok)
        run(label+"-extra", [flag, "extra"], 2)
    for i, opts in enumerate((["--river-js-stdio"], ["--river-js-stdio", "extra"],
                              ["--check-runtime", "--river-js-stdio"])):
        run(f"script-disabled-{i}", opts, 1, "此版本已停用 JavaScript 扩展。")
    run("runtime", ["--check-runtime"], 0, "Mihomo + 4 GEO OK")
    run("storage-not-isolated", ["--check-private-storage"], 2)
    run("storage-extra", ["--check-private-storage", "extra"], 2, storage=True)
    assert not any(tmp.iterdir()) and not any(home.iterdir())
    run("storage-new-replace", ["--check-private-storage"], 0, "private storage OK", storage=True)
    base = local_directory(tmp / "River-storage-check")
    assert {f.name for f in base.iterdir()} == {"core", "synthetic.dat", "library-017.dat", "library-017.dat.next"}
    data = plain_file(base / "synthetic.dat")
    assert data.read_bytes() == b"fixture-2"
    stamp = data.stat().st_mtime_ns
    library = plain_file(base / "library-017.dat")
    sibling = plain_file(base / "library-017.dat.next")
    assert sibling.read_bytes() == b"preserve" and library.stat().st_size > 128
    saved = sha(library)
    assert b'"port":17891' not in library.read_bytes()
    run("storage-already-exists", ["--check-private-storage"], 2, storage=True)
    assert data.read_bytes() == b"fixture-2" and data.stat().st_mtime_ns == stamp
    assert saved == sha(library) and sibling.read_bytes() == b"preserve"
    run("local-check-extra", ["--check-tun", "extra"], 2, "请单独使用 --check-runtime、--check-tun")
    assert not any(home.iterdir())
    run("local-check-empty", ["--check-tun"], 0, "未核对服务内核")
    created = local_directory(home / "RiverMihomo")
    assert not any(created.iterdir())
    # This command reads only our newly created synthetic library. It does not
    # ask the installed service whether the bytes or port are authorized.
    text = "rules: ['MATCH,DIRECT']\n"
    for label, ext, code in [
        ("yaml", {}, 0),
        ("merge", dict(merge="mode: rule", rendered=text), 0),
        ("disabled", dict(script="PRIVATE_OLD", rendered=text), 1),
        ("linked", dict(linked=[dict(kind="script", source="PRIVATE_OLD")], rendered=text), 1),
    ]:
        isolated = out / label
        assert not isolated.exists()
        isolated.mkdir()
        env = environment(isolated)
        home = local_directory(env["LOCALAPPDATA"])
        assert home.is_relative_to(out) and not any(home.iterdir())
        folder = home / "RiverMihomo"
        folder.mkdir()
        f = folder / "library-017.dat"
        f.write_bytes(seal(dict(profiles=[dict(name="PRIVATE_DEMO", yaml=text, enhancement=ext, updated=1)],
                                selected=1, port=17890, use_bundle=True, exe="", dark=False, hide_on_close=True)))
        before = sha(f)
        run("local-check-"+label, ["--check-tun"], code,
            "未核对服务内核" if code == 0 else "未更改服务或授权")
        assert before == sha(f) and list(folder.iterdir()) == [f]
    assert sha(app) == digests["River.exe"]
    report = dict(sha256=digests["River.exe"], source_files=count, extracted=bool(args.candidate),
                  pe=desktop, checks=checks, live=False, core_launched=False, service_contacted=False)
    with (out/"security.json").open("x",encoding="utf8") as file:
        json.dump(report,file,indent=2)
    print("PASS",len(checks),"security diagnostics. No live configuration, core, service, or UI.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for opt in ("build", "candidate", "source", "out"):
        parser.add_argument("--"+opt,required=opt in ("build","out"))
    exercise(parser.parse_args())
