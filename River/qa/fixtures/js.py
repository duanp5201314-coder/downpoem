"""Only JS data and expected results. The QA runner owns all launches."""
import json

SOURCE = "RVR_FIXTURE_SOURCE_42"
NAME = "RVR_FIXTURE_NAME_42"
DATA = "RVR_FIXTURE_DATA_42"
ERROR = "RVR_FIXTURE_THROW_42"
LOG = "RVR_FIXTURE_LOG_42"
MARKERS = tuple(
    value.encode(codec)
    for value in (SOURCE, NAME, DATA, ERROR, LOG, "function main")
    for codec in ("utf-8", "utf-16-le", "utf-16-be")
)


def encode(value):
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, allow_nan=False
    ).encode("utf-8")


def fixtures():
    yield (
        "mutation",
        "function main(c,n){ c.items.push(n); c.enabled=true; } //",
        {"items": ["甲", "乙"], "enabled": True},
        "乙",
        {"items": ["甲"], "enabled": False},
    )
    yield (
        "replacement",
        "function main(c,n){ c.old=1; return {label:n, n:c.list.length}; }",
        {"label": "样例", "n": 3},
        "样例",
        {"list": [None, False, 2]},
    )
    text = "汉字𠮷🌊"
    name = "引号'\"和反斜线\\\n\u2028\u2029\x00尾"
    doc = {"text": text, "__proto__": {"literal": True}}
    yield (
        "utf16-and-literals",
        "\ufefffunction main(c,n){"
        " c.name=n; c.units=c.text.length; c.same=c.text==='汉字𠮷🌊';"
        " c.own=Object.prototype.hasOwnProperty.call(c,'__proto__');"
        " c.inherited=typeof c.literal; return undefined; }",
        dict(doc, name=name, units=len(text.encode("utf-16-le")) // 2,
             same=True, own=True, inherited="undefined"),
        name,
        doc,
    )
    yield (
        "console",
        "console.log('" + LOG + "'); function main(){"
        " console.error('" + LOG + "'); return {ok:true}; }",
        {"ok": True},
    )
    # 在顶层和 main 中都只检查名称是否存在，不访问任何外部资源。
    host_names = (
        "process require module exports Buffer Deno Bun WScript ActiveXObject "
        "GetObject Windows WinRT WSH System Host FileSystemObject "
        "window document navigator location fetch XMLHttpRequest WebSocket "
        "Worker importScripts setTimeout setInterval readFile writeFile "
        "loadScript quit print"
    ).split()
    absent = " && ".join("typeof " + key + "==='undefined'" for key in host_names)
    yield (
        "host-globals",
        "var clean=(" + absent + "); function main(){"
        " return {outer:clean, inner:(" + absent + ")}; }",
        {"outer": True, "inner": True},
    )
    for label, source in (
        ("throw", "function main(){ throw new Error('" + ERROR + "'); }"),
        ("top-level-throw", "throw '" + ERROR + "'; function main(c){return c;}"),
        ("syntax", "function main( {"),
        ("missing-main", "function other(c){return c;}"),
        ("nul-source", "function main(c){return c;}\x00"),
        ("array", "function main(){return [];}"),
        ("null", "function main(){return null;}"),
        ("number", "function main(){return 1;}"),
        ("thenable", "function main(){return {then:function(){}};}"),
        ("cycle", "function main(c){c.self=c;}"),
    ):
        yield label, source, None


