"""0.1.7 regression cases. Synthetic data only. No direct process launches."""
import json
from .prepare_backup import deny_reads, read_generated
from .check_backup import protect
from gate import sha

CHECK = "--check-library-offline"
SAVE = "--prepare-library-offline"


def scripts():
    yield (
        "compat-prototypes",
        """function main(c){
            var o=Object.fromEntries([['__proto__',9],['a',2],['a',3]]);
            c.ok=Object.hasOwn(o,'__proto__')&&o['__proto__']===9&&
                Object.getPrototypeOf(o)===Object.prototype&&o.a===3;
            c.list=[,1,[,2,[3]]].flat(Infinity).flatMap(function(x){return [x,x+1]});
            c.last=c.list.at(-1);
            c.t='a.a'.replaceAll('.','+').padStart(4,'0');
            c.r='ab'.replaceAll('',function(m,i){return i;});return c;
        }""",
        dict(ok=True, list=[1, 2, 2, 3, 3, 4], last=4, t="0a+a", r="0a1b2"), "demo", {},
    )
    yield (
        "compat-object-values",
        """function main(){
            var a=Object.create({inherited:5}); a.x=8; a.y=2;
            Object.defineProperty(a,'secret',{value:4,enumerable:false});
            return {entries:Object.entries(a),values:Object.values(a),
                hidden:Object.hasOwn(a,'secret'), inherited:Object.hasOwn(a,'inherited')};
        }""",
        dict(entries=[["x", 8], ["y", 2]], values=[8, 2], hidden=True, inherited=False),
    )
    yield (
        "compat-strings",
        """function main(){
            return {pad:' 水  '.trimStart().trimEnd().padEnd(4,'12'), last:'上海'.at(-1),
                nan:[NaN].includes(NaN), missing:[,].includes(void 0),
                quoted:'a.ba.'.replaceAll('.', '$&$&')};
        }""",
        dict(pad="水121", last="海", nan=True, missing=True, quoted="a..ba.."),
    )
    yield "compat-non-global-regex", "function main(){return {x:'a'.replaceAll(/a/,'x')};}", None
    yield "compat-bad-entries", "function main(){return Object.fromEntries([1]);}", None


def exercise(root, app, run):
    directory = root / "0.1.7 新增"
    directory.mkdir()
    fake = directory / "来源"
    fake.mkdir()
    saved = directory / "转换"
    saved.mkdir()

    def write(name, text):
        path = fake / name
        path.parent.mkdir(exist_ok=True, parents=True)
        with path.open("x", encoding="utf-8", newline="\n") as fp:
            fp.write(text)
        return path

    def stamp(folder):
        return {p: sha(p) for p in folder.rglob("*") if p.is_file()}

    hidden = "enable_auto_launch: true\nenable_tun_mode: true\nsecret: never-print\n"
    for case, header, expected in (
        ("sysMinimum", "theme_mode: system\nverge_mixed_port: 1024\n", 0),
        ("sysMaximum", "theme_mode: system\nverge_mixed_port: 65535\n", 0),
        ("sysNull", "theme_mode: system\nverge_mixed_port: null\n", 0),
        ("sysLower", "theme_mode: system\nverge_mixed_port: 1023\n", 2),
        ("sysUpper", "theme_mode: system\nverge_mixed_port: 65536\n", 2),
        ("sysQuoted", "theme_mode: system\nverge_mixed_port: '1024'\n", 2),
        ("sysPadded", "theme_mode: ' system '\n", 2),
        ("sysCapital", "theme_mode: SYSTEM\n", 2),
        ("sysNested", "nested: {theme_mode: system}\n", 3),
        ("sysWrongType", "theme_mode: false\nverge_mixed_port: 12345\n", 2),
    ):
        path = write(case + "/verge.yml", header + hidden)
        before = sha(path)
        msg = run(case, app, ["--check-preferences", path], expected)
        assert before == sha(path) and list(path.parent.iterdir()) == [path]
        if expected == 0:
            assert "跟随系统" in msg and "外观 可用" in msg
            assert ("混合端口 跳过" if case == "sysNull" else "混合端口 可用") in msg

    short = (
        "proxies: [{name: Demo, type: http, server: 127.0.0.1, port: 32100}]\n"
        "proxy-groups: [{name: Pick, type: select, proxies: [Demo]}]\n"
        "rules: [\"MATCH,Pick\"]\n"
    )
    # In the first profile only the saved rendering contains the two providers.
    # The original base is a different document; the script must never be run.
    remote = (
        "proxy-providers: {pp: {type: http, url: https://never-print.invalid/node, "
        "header: {Authorization: [never-print]}, path: never-print.yml}}\n"
        "rule-providers: {r: {type: http, behavior: classical, url: https://never-print.invalid/list}}\n"
        "rules: [\"RULE-SET,r,REJECT\",\"MATCH,DIRECT\"]\n"
    )
    script = "throw new Error('never-print')"
    enhanced = dict(name="前项", yaml=short, updated=123, url="https://never-print.invalid/get",
                    snapshots=[dict(kind="script", source=script)],
                    usage=dict(upload=1024, download=2048),
                    enhancement=dict(script=script, rendered=remote),
                    refresh=dict(agent="never-print/1", minutes=180, enabled=True),
                    schedule=dict(minutes=180, pending="never-print", last_attempt=41,
                                  received=37, failed=True, adjusted_update=72))
    local = dict(name="后项", yaml=short, updated=789, choices={"Pick": "Demo"},
                 overrides=["DOMAIN,priority.invalid,DIRECT"])
    base = dict(port=1023, exe=r"C:\never-print\River-v0.1.5-x64\runtime\mihomo.exe",
                profiles=[enhanced, local], selected=0, use_bundle=False, dark=True,
                follow_system=True, hide_on_close=True)
    nodes = write("节点.yaml", "proxies: [{name: OfflineA, type: http, server: 127.0.0.1, port: 32001}]\n")
    rules = write("规则.LIST", "DOMAIN,primary.invalid\n")
    text = write("备用.text", "\ufeffDOMAIN,secondary.invalid\n")
    mrs = write("故障.mrs", "DOMAIN,unsupported.invalid\n")
    remote_file = write("恢复.yaml", remote)
    bad_nodes = write("旧版本.yaml", "proxies: [{name: bad, type: ssh, private-key: never-print.key}]\n")

    def library(name, content, filename="library-017.dat"):
        folder = fake / name
        folder.mkdir()
        p = folder / filename
        p.write_bytes(protect(content).removeprefix(b"RiverBackup\x01\r\n"))
        # A corrupt sibling should not override a file explicitly chosen by path.
        (folder / ("library.dat" if filename != "library.dat" else "library-017.dat")).write_bytes(b"never-print")
        return p

    legacy_script = library("整库旧脚本", base)
    # The cached script output is now quarantined. Keep the original negative
    # case, then exercise the same conversion and ordering with declarative YAML.
    enhanced = dict(enhanced, enhancement=dict(merge=remote, rendered=remote))
    base = dict(base, profiles=[enhanced, local])
    db = library("整库", base)
    plain = dict(base, profiles=[local], selected=1, port=15432)
    legacy = library("旧库自选", plain, "library.dat")
    legacy_clash = library("旧原路径", dict(plain, exe=r"C:\Program Files\Clash Verge\verge-mihomo.exe"),
                           "library.dat")
    legacy_bundled = library("旧库随包", dict(plain, use_bundle=True, exe=r"C:\never-print\chosen.exe"),
                             "library.dat")
    prior = library("上版", dict(plain, use_bundle=True), "library-016.dat")
    current = library("本版", dict(plain, use_bundle=True), "LIBRARY-017.DAT")
    double = library("双份", dict(base, profiles=[enhanced, dict(enhanced, name="另一项")], selected=2))
    other_nodes = write("乙.yml", "proxies: [{name: OfflineB, type: http, server: 127.0.0.1, port: 32102}]\n")
    no_selection = library("空库", dict(base, profiles=[]))
    missing = library("坏扩展", dict(base, profiles=[local, dict(enhanced, enhancement=dict(script=script))]))
    at_limit = library("恰好上限", dict(base, profiles=[dict(local, name=f"Demo{i}") for i in range(256)]))
    too_many = library("超限", dict(base, profiles=[dict(local, name=f"Demo{i}") for i in range(257)]))
    dangling = library("坏前置", dict(base, profiles=[dict(local, overrides=["RULE-SET,none,REJECT"])]))
    invalid = library("未选中的坏配置", dict(base, selected=1, profiles=[local, dict(local, yaml="broken: [")]))
    examples = {
        "danglingUse": short.replace("proxies: [Demo]", "proxies: [Demo], use: [absent]"),
        "wrongUseType": short.replace("proxies: [Demo]", "proxies: [Demo], use: absent"),
        "wrongUseName": short.replace("proxies: [Demo]", "proxies: [Demo], use: [123]"),
        "danglingRule": short.replace("MATCH,Pick", "RULE-SET,none,Pick"),
        "danglingSub": short + "sub-rules: {a: ['RULE-SET,none,REJECT']}\n",
        "wrongSubType": short + "sub-rules: {a: [123]}\n",
        "missingLogical": short.replace("MATCH,Pick", "AND,((RULE-SET,none),(NETWORK,TCP)),Pick"),
        "missingDeep": short.replace("MATCH,Pick", "OR,((DST-PORT,80),(NOT,((RULE-SET,none,no-resolve)))),Pick"),
        "missingBranch": short.replace("MATCH,Pick", "SUB-RULE,(NETWORK,TCP),none"),
        "missingBranchRef": short.replace("MATCH,Pick", "SUB-RULE,(RULE-SET,none),a") + "sub-rules: {a: ['MATCH,DIRECT']}\n",
        "brokenLogic": short.replace("MATCH,Pick", "AND,((NETWORK,TCP),(RULE-SET,p),Pick"),
        "wrongMap": short + "sub-rules: [a]\n",
        "badNot": short.replace("MATCH,Pick", "NOT,((NETWORK,TCP),(NETWORK,UDP)),Pick"),
        "tooDeep": short.replace("MATCH,Pick", "NOT,(("*33 + "NETWORK,TCP" + "))"*33 + ",Pick"),
    }
    absent = {key: write(key + ".yaml", value) for key, value in examples.items()}
    suffix = ("rule-providers: {r: {type: inline, behavior: classical, payload: ['DOMAIN,x.invalid']}}\n"
              "sub-rules: {a: ['RULE-SET,r,DIRECT', 'MATCH,REJECT']}\n")
    valid_logic = {k:write(k+".yaml", short.replace("MATCH,Pick",v)+suffix) for k,v in (
        ("branchRef","SUB-RULE,(RULE-SET,r),a"),
        ("nestedRefs","AND,((RULE-SET,r),(OR,((NOT,((RULE-SET,r,no-resolve))),(NETWORK,TCP)))),Pick"),
        ("embeddedRegex","AND,((DOMAIN-REGEX,^(RULE-SET,absent)$),(RULE-SET,r)),Pick"),
        ("wideLogic","OR,(RULE-SET,r),(NETWORK,TCP),Pick"),
        ("depth32","NOT,(("*32+"NETWORK,TCP"+"))"*32+",Pick"),
    )}
    no_target = write("缺目标.yaml", remote.replace("RULE-SET,r,REJECT", "RULE-SET,r"))
    unchanged = stamp(fake)

    for key, source, code in (
        ("legacyExplicit", legacy, 3), ("legacyVergeExplicit", legacy_clash, 3),
        ("legacyBundle", legacy_bundled, 0), ("v017Bundle", current, 0),
    ):
        msg = run(key, app, ["--check-library", source], code)
        assert ("内核自选" if code == 3 else "内核随包") in msg
    for key, file in absent.items():
        run(key, app, ["--check-offline", file], 2)
    for key, file in valid_logic.items():
        run(key, app, ["--check-offline", file], 0)
    run("noRuleTarget", app, ["--check-offline", no_target, nodes, rules], 2)
    for key, file in [("listExt", rules), ("textExt", text)]:
        run(key, app, ["--check-offline", remote_file, nodes, file])
    for key, source in [("old", legacy), ("prev", prior), ("current", current)]:
        msg = run("freezeCheck." + key, app, [CHECK, source])
        assert "配置 1" in msg and "匹配提供者 0" in msg
    msg = run("freezeCheck.limit", app, [CHECK, at_limit])
    assert "配置 256" in msg and "TUN 格式通过 256" in msg

    msg = run("freezeCheck.remote", app, [CHECK, db.relative_to(root), nodes, rules.relative_to(root)])
    assert all(marker in msg for marker in ["配置 2", "匹配提供者 2", "远程提供者 0", "TUN 格式通过 2"])
    archive = saved / "全库.riverbak"
    msg = run("freezeSave.remote", app, [SAVE, db, archive, nodes, rules])
    assert "已加密并回读 2" in msg
    a, b = read_generated(archive.read_bytes())
    assert [(v["name"], v["updated"]) for v in (a, b)] == [("前项", 123), ("后项", 789)]
    assert all(t in a["yaml"] for t in ("inline", "OfflineA", "primary.invalid"))
    assert all(t not in a["yaml"] for t in ("Demo", "Authorization", "never-print"))
    assert b["choices"] == local["choices"] and b["overrides"] == local["overrides"]
    assert "priority.invalid" not in b["yaml"]
    for entry in (a, b):
        assert not (set(entry) & {"exe", "port", "selected", "use_bundle", "hide_on_close", "dark", "follow_system"})
        assert not any(entry.get(field) for field in ("url", "usage", "refresh", "snapshots"))
        assert not any(entry.get("enhancement", {}).values())
        assert not any(entry.get("schedule", {}).values())
        assert "never-print" not in json.dumps(entry)
    with deny_reads([db, nodes, rules]):
        msg = run("freezeRead.locked", app, ["--check-backup", archive])
        assert all(t in msg for t in ("可恢复 2", "可更新 0", "扩展草稿 0", "远程提供者 0", "TUN 格式通过 2"))
    multi = saved / "双远程.riverbak"
    run("freezeSave.order", app, [SAVE, double, multi.relative_to(root), nodes, rules, other_nodes, text])
    first, second = read_generated(multi.read_bytes())
    assert "OfflineA" in first["yaml"] and "primary.invalid" in first["yaml"] and "OfflineB" not in first["yaml"]
    assert "OfflineB" in second["yaml"] and "secondary.invalid" in second["yaml"] and "OfflineA" not in second["yaml"]

    created = stamp(saved)
    assert len(created) == 2
    target = saved / "不应写入.riverbak"
    for key, source, args in (
        ("legacyScript", legacy_script, [nodes, rules]),
        ("empty", no_selection, []), ("missing", db, [nodes]), ("order", db, [rules, nodes]),
        ("extra", db, [nodes, rules, text]), ("badNodes", db, [bad_nodes, rules]),
        ("mrs", db, [nodes, mrs]), ("absent", db, [nodes, fake / "absent.txt"]),
        ("missingRendering", missing, []), ("limit", too_many, []),
        ("override", dangling, []), ("unselected", invalid, []),
        ("multiOrder", double, [nodes, other_nodes, text, rules]),
        ("multiPartial", double, [nodes, rules, other_nodes]),
    ):
        run("freezeInvalid.check." + key, app, [CHECK, source, *args], 2)
        run("freezeInvalid.save." + key, app, [SAVE, source, target, *args], 2)
        assert created == stamp(saved)
    for key, args in (
        ("overwrite", [SAVE, db, archive, nodes, rules]),
        ("input", [SAVE, db, db, nodes, rules]),
        ("noCheckFile", [CHECK]), ("noSaveFile", [SAVE, db]),
        ("mixed", [SAVE, db, target, nodes, "--check-runtime"]),
    ):
        msg = run("freezeInvalid." + key, app, args, 2)
        if key == "mixed":
            assert "用法" in msg
    with deny_reads([nodes]):
        run("freezeLocked.node", app, [SAVE, db, target, nodes, rules], 2)
    with deny_reads([db]):
        run("freezeLocked.db", app, [CHECK, db, nodes, rules], 2)
    assert unchanged == stamp(fake) and created == stamp(saved)
