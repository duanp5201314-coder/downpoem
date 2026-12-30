"""New synthetic provider, library and preference cases. No launch site here."""
from __future__ import annotations

import json
from pathlib import Path
from fixtures.check_backup import protect
from fixtures.prepare_backup import deny_reads, read_generated
from gate import plain_file, sha

LIB = "--check-library"
CHECK = "--check-library-offline"
SAVE = "--prepare-library-offline"
SINGLE = "--check-offline"
PREFS = "--check-preferences"


def write(folder: Path, name: str, data: bytes | str) -> Path:
    f = folder / name
    f.parent.mkdir(parents=True, exist_ok=True)
    with f.open("xb") as out:
        out.write(data if isinstance(data, bytes) else data.encode("utf-8"))
    return plain_file(f)


def snapshot(folder):
    return {str(f.relative_to(folder)): sha(plain_file(f)) for f in folder.rglob("*") if f.is_file()}


def prefs(root, case):
    # Test two fields together. Missing, explicit-null, empty and a YAML merge
    # of a setting must remain distinct. All files use the same genuine suffix.
    src = root / "p"
    files = {}
    for label, data, expected in (
        ("partialMerge", "<<: {theme_mode: system}\nverge_mixed_port: 18881", 0),
        ("nullWithPort", "theme_mode: null\nverge_mixed_port: 18881", 0),
        ("emptyWithPort", 'theme_mode: ""\nverge_mixed_port: 18881', 2),
        ("systemBoolPort", "theme_mode: system\nverge_mixed_port: true", 2),
        ("aliasPort", "sample: &n 18881\nverge_mixed_port: *n\ntheme_mode: dark", 0),
    ):
        body = data + "\nenable_auto_launch: true\nenable_tun_mode: true\nsecret: never-print\n"
        files[label] = (write(src, label + "/verge.yml", body), expected)
    before = snapshot(src)
    for label, (file, expected) in files.items():
        out = case("prefs." + label, [PREFS, file], expected)
        if expected == 0:
            assert ("外观 可用" if label == "aliasPort" else "外观 跳过") in out
            assert "混合端口 可用" in out and "跟随系统" not in out
        else:
            assert "可选偏好" not in out and "未读取偏好" in out
    assert snapshot(src) == before
    return len(files)


def seal(data):
    # Windows user-mode DPAPI. The only plaintext here was created above/below.
    return protect(data).removeprefix(b"RiverBackup\x01\r\n")


def local(name, doc, **kwargs):
    return dict(name=name, yaml=doc, updated=111, **kwargs)


def library(core, items, **opts):
    return dict(port=18126, profiles=items, selected=1, exe=str(core), dark=False,
                hide_on_close=True, **opts)


def profile(kind, *, remote_nodes=False, file=False):
    # Paths and marker strings never refer to existing application directories.
    rule = dict(format="mrs", behavior=kind, path="never-print.mrs")
    if file:
        rule.update(type="file")
    else:
        rule.update(type="http", url="https://never-print.invalid/r",
                    header={"X-Test": ["never-print"]}, interval=60)
    cfg = {"rule-providers": {"r": rule}, "rules": ["RULE-SET,r,REJECT", "MATCH,DIRECT"]}
    if remote_nodes:
        cfg["proxy-providers"] = {"n": dict(type="http", url="https://never-print.invalid/n")}
        cfg["proxy-groups"] = [{"name": "Pick", "type": "select", "use": ["n"]}]
    return json.dumps(cfg, separators=(",", ":"))


LOCAL = 'rules: ["MATCH,DIRECT"]\n'
THROW = "throw new Error('never-print')"


def sources(root, case, app):
    folder = root / "s"
    core = app.parent / "runtime" / "mihomo.exe"
    here = str(core)
    raw = library(here, [local("source", LOCAL)])
    # These files intentionally contain exactly the same ciphertext. Only the
    # legacy name infers the bundle when the source preference is absent.
    common = seal(raw)
    grouped = [write(folder, name, common)
               for name in ("library.dat", "library-016.dat", "library-017.dat")]
    assert len({sha(p) for p in grouped}) == 1
    explicit = write(folder, "old/library.dat", seal(dict(raw, use_bundle=False)))
    bundled = write(folder, "new/library-017.dat", seal(dict(raw, use_bundle=True)))
    source_cases = []
    for label, script in (("active", THROW), ("inactive", " \r\n")):
        item = local("switch", LOCAL, enhancement=dict(script=script, rendered=profile("domain")))
        dest = write(folder, label + "/library-017.dat", seal(library(here, [item], use_bundle=True)))
        source_cases.append((label, dest))
    before = snapshot(folder)
    for label, path, fixed in (
        ("legacyName", grouped[0], False), ("priorName", grouped[1], True),
        ("currentName", grouped[2], True), ("oldExplicit", explicit, True),
        ("currentExplicit", bundled, False),
    ):
        message = case("source." + label, [LIB, path], 3 if fixed else 0)
        assert ("内核自选" if fixed else "内核随包") in message
        assert ("自选路径目前与随附内核相同" in message) == fixed
        assert "远程提供者 0" in message and "TUN 格式通过 1" in message
    for label, path in source_cases:
        active = label == "active"
        message = case("source." + label, [LIB, path], 3 if active else 0)
        assert "内核随包" in message and f"远程提供者 {int(active)}" in message
        assert f"TUN 格式通过 {int(not active)}" in message
    assert snapshot(folder) == before
    return 7


def providers(root, case):
    src = root / "m"
    config = write(src, "http.yaml", profile("domain"))
    local_cfg = write(src, "file.yaml", profile("domain", file=True))
    # There is deliberately NO MRS that could pass both length and magic.
    # All binary failures happen before batch.decode can start a converter.
    empty = write(src, "zero.mrs", b"")
    short = write(src, "small.MRS", b"\x28\xb5\x2f\xfd\0\0\0")
    assert empty.stat().st_size == 0 and short.stat().st_size == 7
    text = write(src, "manual.List", "\ufeff# sample\r\nfirst.invalid\r\n// ignored\r\nsecond.invalid\r\n")
    blank = write(src, "comments.text", "# nothing\r\n// none\r\n")
    yaml = write(src, "manual.YML", "payload: ['third.invalid']\n")
    before = snapshot(src)
    for label, doc, value, expected in (
        ("remoteList", config, text, 0), ("remoteYaml", config, yaml, 0),
        ("localList", local_cfg, text, 2), ("localYaml", local_cfg, yaml, 2),
        ("remoteEmpty", config, empty, 2), ("remoteSeven", config, short, 2),
        ("commentsOnly", config, blank, 2),
    ):
        report = case("mrs." + label, [SINGLE, doc, value], expected)
        if expected == 0:
            assert "匹配 1 个提供者" in report
    absent = src / "blocked.riverbak"
    case("mrs.localTruncated", ["--prepare-offline", local_cfg, absent, short], 2)
    assert not absent.exists() and before == snapshot(src)
    return 8


def whole(root, case, app):
    src = root / "b"
    dest = root / "new"
    dest.mkdir()
    # A remote rule, a middle profile whose stale rendering is inactive, and
    # a final profile with one node and one rule. The selection points at the
    # middle profile. The other two profiles must be converted in file order.
    first = local("A", profile("domain"), url="https://never-print.invalid/a")
    second = local("B", LOCAL, enhancement={"script": " ", "rendered": profile("domain")})
    third = local("C", profile("ipcidr", remote_nodes=True), choices={"Pick": "FinalNode"})
    data = library(app.parent / "runtime" / "mihomo.exe", [first, second, third], use_bundle=True)
    data["selected"] = 2
    db = write(src, "library-017.dat", seal(data))
    a = write(src, "hosts.TEXT", "alpha.invalid\n")
    node = write(src, "n.yaml", "proxies: [{name: FinalNode, type: http, server: 127.0.0.1, port: 30100}]\n")
    c = write(src, "last.YAML", 'payload: ["192.0.2.0/24", "2001:db8::/128"]\n')
    bad = write(src, "wrong.yml", "payload: [42]\n")
    desired = [db, a, node, c]
    before = snapshot(src)
    # A nonempty numeric YAML payload is rejected only after the earlier slots
    # have already matched. No archive may be created on validation failure.
    target = dest / "new.riverbak"
    fail = [a, node, bad]
    case("library.lastInvalidCheck", [CHECK, db, *fail], 2)
    case("library.lastInvalidSave", [SAVE, db, target, *fail], 2)
    assert not any(dest.iterdir())
    with deny_reads([c]):
        case("library.lastLocked", [SAVE, db, target, a, node, c], 2)
        assert not any(dest.iterdir())
    assert before == snapshot(src)

    checked = case("library.nonContiguous", [CHECK, *desired], 0)
    assert all(label in checked for label in ("配置 1 · 先节点 0，后规则 1", "配置 3 · 先节点 1，后规则 1",
                                              "配置 3 · 匹配提供者 3", "远程提供者 0", "TUN 格式通过 3"))
    assert "配置 2 · 先节点" not in checked
    saved = case("library.retry", [SAVE, db, target, a, node, c], 0)
    assert "已加密并回读 3" in saved
    frozen = snapshot(dest)
    assert list(frozen) == [target.name]
    items = read_generated(target.read_bytes())
    assert [entry["name"] for entry in items] == ["A", "B", "C"]
    x, y, z = [entry["yaml"] for entry in items]
    assert "alpha.invalid" in x and "FinalNode" not in x
    assert "MATCH,DIRECT" in y and "providers" not in y and "alpha.invalid" not in y
    assert all(v in z for v in ("FinalNode", "192.0.2.0/24", "2001:db8::/128"))
    assert "alpha.invalid" not in z and items[2]["choices"] == third["choices"]
    assert "never-print" not in json.dumps(items)
    for item in items:
        assert not item.get("url") and not any(item.get("enhancement", {}).values())
        # Compare field names, independent of key order and indentation.
        keys = {line.strip().partition(":")[0] for line in item["yaml"].splitlines()}
        assert keys.isdisjoint({"format", "path", "url", "header", "interval"})
    with deny_reads(desired):
        info = case("library.detached", ["--check-backup", target], 0)
        assert all(t in info for t in ("可恢复 3", "可更新 0", "远程提供者 0", "TUN 格式通过 3"))
    with deny_reads([target]):
        case("library.readLocked", ["--check-backup", target], 2)
    assert frozen == snapshot(dest) and before == snapshot(src)
    return 7
