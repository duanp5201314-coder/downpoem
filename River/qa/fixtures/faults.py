"""Fresh relocation in stages, per-asset lockout, damaged GEO and source-free recovery."""
from pathlib import Path
import shutil

from gate import sha, plain_file
from .check_backup import protect
from .prepare_backup import deny_reads, read_generated

FLAGS = ("--prepare-migration", "--prepare-offline", "--prepare-library")
ASSETS = ("runtime/mihomo.exe", "runtime/resources/ASN.mmdb", "runtime/resources/Country.mmdb",
          "runtime/resources/geoip.dat", "runtime/resources/geosite.dat")
FREEZE = "--prepare-library-offline"
CHECK = "--check-library-offline"


def duplicate(source, folder, rel, digests):
    dst = folder / rel
    assert rel in ("River.exe", *ASSETS)
    assert sha(plain_file(source / rel)) == digests[rel]
    dst.parent.mkdir(parents=True, exist_ok=True)
    with dst.open("xb") as target, (source / rel).open("rb") as src:
        shutil.copyfileobj(src, target, 1024 * 1024)
    assert sha(plain_file(dst)) == digests[rel]
    return dst


def exercise(runner, src, digests):
    root = runner.root / "搬移与故障"
    root.mkdir()
    target = root / "新 目录" / "主程序"
    corrupted = root / "损坏的地理数据"
    app = duplicate(src, target, "River.exe", digests)
    app_bad = duplicate(src, corrupted, "River.exe", digests)
    runner.permit_copy(app)
    runner.permit_copy(app_bad)
    duplicate(src, corrupted, ASSETS[0], digests)
    bad = corrupted / ASSETS[1]
    bad.parent.mkdir()
    with bad.open("xb") as dst:
        dst.write(b"not a geographic database")
    for rel in ASSETS[2:]:
        duplicate(src, corrupted, rel, digests)
    assert sha(bad) != digests[ASSETS[1]]

    cwd = root / "另一个工作目录"
    cwd.mkdir()
    sources = root / "合成副本"
    (sources / "profiles").mkdir(parents=True)
    yaml = sources / "profiles" / "A.yaml"
    index = sources / "profiles.yaml"
    db = sources / "library.dat"
    body = "proxies: [{name: server, type: http, server: 127.0.0.1, port: 33032}]\nrules: [\"MATCH,REJECT\"]\n"
    yaml.write_text(body, encoding="utf8")
    index.write_text("items: [{uid: A, type: local, file: A.yaml, name: A}]\n", encoding="utf8")
    snapshot = dict(port=15431, exe=r"C:\never-print\not-installed\never-print.exe",
                    profiles=[dict(name="never-print", yaml=body, updated=1)], selected=1,
                    dark=True, hide_on_close=True)
    db.write_bytes(protect(snapshot).removeprefix(b"RiverBackup\x01\r\n"))
    inputs = {p: sha(p) for p in (yaml, index, db)}
    output = root / "归档"
    output.mkdir()
    start = len(runner.codes)
    cases = []

    def call(key, exe, args, code):
        cases.append((key, args[0], code))
        return runner.run(f"relocate.{key}.{args[0][2:]}", exe, args, code, cwd=cwd)

    def blocked(category, exe, expect):
        msg = call(category, exe, ["--check-runtime"], 2)
        assert expect in msg, "diagnostic missing"
        for i, (flag, source) in enumerate(zip(FLAGS, inputs_in_order, strict=True)):
            call(category, exe, [flag, source, output / f"blocked{i}.riverbak"], 4)
            assert not any(output.iterdir())

    inputs_in_order = (index, yaml, db)
    for i, rel in enumerate(ASSETS):
        blocked("absent" + str(i), app, Path(rel).name if i else "内核")
        duplicate(src, target, rel, digests)
    for i, rel in enumerate(ASSETS):
        with deny_reads([target / rel]):
            blocked("locked" + str(i), app, Path(rel).name if i else "内核")
    blocked("invalidGeo", app_bad, "ASN.mmdb")
    assert "River 0.1.7 · Mihomo + 4 GEO OK" in call("complete", app, ["--check-runtime"], 0)
    backups = [output / f"valid{i}.riverbak" for i in range(3)]
    for flag, source, file in zip(FLAGS, inputs_in_order, backups, strict=True):
        assert "已加密并回读 1" in call("complete", app, [flag, source, file], 0)
    with deny_reads(inputs):
        for i, file in enumerate(backups):
            msg = call("lockedSources" + str(i), app, ["--check-backup", file], 0)
            assert "可恢复 1" in msg and "TUN 格式通过 1" in msg and "远程提供者 0" in msg
            item, = read_generated(file.read_bytes())
            assert not item.get("url") and "127.0.0.1" in item["yaml"] and "exe" not in item

    expected = []
    for category in ("absent", "locked"):
        for i in range(5):
            expected += [(category + str(i), "--check-runtime", 2)]
            expected += [(category + str(i), flag, 4) for flag in FLAGS]
    expected += [("invalidGeo", "--check-runtime", 2)] + [("invalidGeo", flag, 4) for flag in FLAGS]
    expected += [("complete", "--check-runtime", 0)] + [("complete", flag, 0) for flag in FLAGS]
    expected += [("lockedSources" + str(i), "--check-backup", 0) for i in range(3)]
    assert cases == expected and len(runner.codes) - start == len(cases) == 51

    # New in 0.1.7. Keep these outside the historical 51-case count.
    generated = {p: sha(p) for p in backups}
    for exe, tag, held in [(app_bad, "invalidGeo", []), (app, "locked", [target / ASSETS[0]])]:
        with deny_reads(held):
            runner.run(f"freezeFault.{tag}.check", exe, [CHECK, db], 4, cwd=cwd)
            runner.run(f"freezeFault.{tag}.save", exe, [FREEZE, db, output / "failed.riverbak"], 4, cwd=cwd)
            assert generated == {p: sha(p) for p in output.iterdir()}
    assert not any(cwd.iterdir())
    assert inputs == {p: sha(p) for p in sources.rglob("*") if p.is_file()}
    assert {"River.exe", *ASSETS} == {p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_file()}
    assert all(sha(target / k) == digests[k] for k in ("River.exe", *ASSETS))
    return dict(historical=len(cases), added=len(runner.codes) - start - len(cases),
                moved=True, new_archives=3, inputs_unchanged=True, blocked_outputs=0)
