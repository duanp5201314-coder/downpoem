"""Exercise real snapshot loading with synthetic Windows DPAPI libraries only."""
import argparse
import ctypes
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from fixtures.check_backup import protect
from gate import Runner, local_directory, plain_file, sha
from verify import preflight


def cases(app):
    old = "library.dat"
    desktop = r"C:\never-print\River-0.1.7-Desktop3-Windows-x64\runtime\mihomo.exe"
    for i, filename in enumerate((old, "library-016.dat", "library-017.dat")):
        yield f"manual{i}", filename, desktop, False, "自选"
        yield f"portable{i}", filename, r"D:\never-print\任意 目录\runtime\mihomo.exe", True, "随包"
        yield f"unmarked{i}", filename, desktop, None, "随包" if i == 0 else "自选"
        yield f"fixedHere{i}", filename, str(app.parent / "runtime/mihomo.exe"), False, "固定"
        yield f"savedSubscription{i}", filename, desktop.replace("Desktop3", "Full.7-Fix6"), True, "随包"
        yield f"savedSubscriptionFix7{i}", filename, desktop.replace("Desktop3", "Full.7-Fix7"), True, "随包"
    for key, path in [
        ("short", desktop.replace("-Windows-x64", "")),
        ("mixed", desktop.upper().replace("\\", "/")),
        ("extended", "\\\\?\\" + desktop),
        ("full", desktop.replace("Desktop3", "Full.1")),
        ("candidate", desktop.replace("Desktop3", "Full.2")),
        ("updater", desktop.replace("Desktop3", "Full.3")),
        ("seamless", desktop.replace("Desktop3", "Full.4")),
        ("recovery", desktop.replace("Desktop3", "Full.5")),
        ("login", desktop.replace("Desktop3", "Full.6")),
        ("fix2", desktop.replace("Desktop3", "Full.7")),
        ("fix3", desktop.replace("Desktop3", "Full.7-Fix3")),
        ("fix4", desktop.replace("Desktop3", "Full.7-Fix4")),
        ("fix5", desktop.replace("Desktop3", "Full.7-Fix5")),
        ("fix6", desktop.replace("Desktop3", "Full.7-Fix6")),
        ("fix7", desktop.replace("Desktop3", "Full.7-Fix7")),
        ("full8", desktop.replace("Desktop3", "Full.8")),
        ("inner", r"D:\never-print\River-v0.1.7-x64\runtime\mihomo.exe"),
    ]:
        yield key, old, path, None, "随包"
    for key, path in [
        ("copy", desktop.replace("-Windows-x64", "-copy")),
        ("relative", desktop[3:]),
        ("otherFile", desktop.replace("mihomo.exe", "other.exe")),
        ("nested", desktop.replace("runtime", r"bin\runtime")),
        ("traversal", desktop.replace("never-print", r"never-print\..\other")),
        ("share", r"\\never-print.invalid\share" + desktop[2:]),
        ("innerShare", r"\\never-print.invalid\share\River-v0.1.7-x64\runtime\mihomo.exe"),
        ("innerTraversal", r"D:\never-print\..\River-v0.1.7-x64\runtime\mihomo.exe"),
        ("unknown", desktop.replace("Desktop3", "Desktop30")),
        ("full8custom", desktop.replace("Desktop3", "Full.8-Custom")),
    ]:
        yield key, old, path, None, "自选"


def isolated_copy(candidate, root, digests):
    # --check-library verifies the bundled core and four GEO files without starting them.
    # Copy only preflighted files. Keep all synthetic libraries outside both packages.
    folder = root / "River-0.1.7-Full.8-Windows-x64"
    folder.mkdir()
    for name, digest in digests.items():
        source = plain_file(candidate / name)
        dest = folder / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        local_directory(dest.parent)
        with source.open("rb") as src, dest.open("xb") as dst:
            shutil.copyfileobj(src, dst)
        assert sha(plain_file(dest)) == digest and dest.stat().st_nlink == 1, name
    return folder / "River.exe"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--candidate")
    args = parser.parse_args()
    assert os.name == "nt" and not ctypes.windll.shell32.IsUserAnAdmin()
    assert "RIVER_TEST_INSTALLED_SERVICE" not in os.environ
    build = local_directory(args.build)
    candidate = local_directory(args.candidate) if args.candidate else build
    src = local_directory(HERE.parent / "client")
    root = local_directory(args.out, new=True)
    assert not root.is_relative_to(candidate) and not root.is_relative_to(src)
    original, digests, _ = preflight(build, candidate, src)
    root.mkdir()
    assert local_directory(root) == root
    app = isolated_copy(candidate, root, digests)
    runner = Runner(root, original, digests["River.exe"])
    runner.permit_copy(app)
    for key, filename, exe, choice, expected in cases(app):
        folder = root / key
        folder.mkdir()
        data = dict(port=15436, exe=exe, profiles=[], selected=0, dark=True, hide_on_close=True)
        if key.startswith("savedSubscription"):
            # This invalid hostname is data only. --check-library is read-only.
            yaml = "mode: rule\nproxies: [{name: Sample, type: http, server: 127.0.0.1, port: 33031}]\n" \
                   "proxy-groups: [{type: select, name: Choose, proxies: [Sample, DIRECT]}]\nrules: [\"MATCH,Choose\"]\n"
            data.update(selected=2, check_river_updates=False, profiles=[
                dict(name="never-print-first", url=None, yaml=yaml, updated=123),
                dict(name="never-print-selected", url="https://never-print.invalid/subscription",
                     yaml=yaml, updated=456)])
        if choice is not None:
            data["use_bundle"] = choice
        snapshot = folder / filename
        with snapshot.open("xb") as output:
            output.write(protect(data).removeprefix(b"RiverBackup\x01\r\n"))
        before = sha(snapshot)
        result = runner.run(key, app, ["--check-library", snapshot], 0 if expected == "随包" else 3)
        if key.startswith("savedSubscription"):
            assert "当前使用已保存配置" in result and "配置 2" in result and "可更新 1" in result
            assert "never-print" not in result and "33031" not in result
        if expected == "固定":
            assert "内核自选" in result and "自选路径目前与随附内核相同" in result, key
        else:
            assert "内核" + expected in result and "自选路径目前与随附内核相同" not in result, key
        assert list(folder.iterdir()) == [snapshot] and sha(plain_file(snapshot)) == before
    runner.finish()
    for name, digest in digests.items():
        assert sha(plain_file(candidate / name)) == sha(plain_file(app.parent / name)) == digest, name
    print("PASS", len(runner.codes), "read-only core upgrade cases")


if __name__ == "__main__":
    main()
