"""Exercise real snapshot loading with synthetic Windows DPAPI libraries only."""
import argparse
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
    ]:
        yield key, old, path, None, "自选"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--candidate")
    args = parser.parse_args()
    build = local_directory(args.build)
    candidate = local_directory(args.candidate) if args.candidate else build
    app, digests, _ = preflight(build, candidate, local_directory(HERE.parent / "client"))
    root = local_directory(args.out, new=True)
    root.mkdir()
    runner = Runner(root, app, digests["River.exe"])
    for key, filename, exe, choice, expected in cases(app):
        folder = root / key
        folder.mkdir()
        data = dict(port=15436, exe=exe, profiles=[], selected=0, dark=True, hide_on_close=True)
        if choice is not None:
            data["use_bundle"] = choice
        snapshot = folder / filename
        snapshot.write_bytes(protect(data).removeprefix(b"RiverBackup\x01\r\n"))
        before = sha(snapshot)
        result = runner.run(key, app, ["--check-library", snapshot], 0 if expected == "随包" else 3)
        if expected == "固定":
            assert "内核自选" in result and "自选路径目前与随附内核相同" in result, key
        else:
            assert "内核" + expected in result and "自选路径目前与随附内核相同" not in result, key
        assert list(folder.iterdir()) == [snapshot] and sha(plain_file(snapshot)) == before
    runner.finish()
    print("PASS", len(runner.codes), "read-only core upgrade cases")


if __name__ == "__main__":
    main()
