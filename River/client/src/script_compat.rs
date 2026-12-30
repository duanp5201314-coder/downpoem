// Loaded only by the bounded script worker, before invoking the user's
// function. Use ES5 syntax here so older System32 Chakra builds can parse it.
// No host callbacks. The helper scope is separate from the profile script.
const SCRIPT_COMPAT: &str = r#"
(function () {
    "use strict";
    var define = Object.defineProperty, isArray = Array.isArray;
    var own = Function.prototype.call.bind(Object.prototype.hasOwnProperty);
    var enumerable = Function.prototype.call.bind(Object.prototype.propertyIsEnumerable);
    var tag = Function.prototype.call.bind(Object.prototype.toString);
    var call = Function.prototype.call.bind(Function.prototype.call);
    var names = Object.getOwnPropertyNames, asObject = Object;
    var ownSymbols = Object.getOwnPropertySymbols, create = Object.create;
    var str = Function.prototype.call.bind(String.prototype.concat, "");
    var symbols = typeof Symbol === "function" && Symbol;
    function expose(owner, name, fn) {
        if (typeof owner[name] !== "function")
            define(owner, name, {value: fn, writable: true, configurable: true});
    }
    function requireValue(value) {
        if (value == null) throw new TypeError();
        return value;
    }
    function object(value) { return asObject(requireValue(value)); }
    function integer(value) {
        var n = +value;
        return n !== n ? 0 : n < 0 ? Math.ceil(n) : Math.floor(n);
    }
    function length(value) {
        return Math.min(9007199254740991, Math.max(0, integer(value)));
    }
    function data(obj, key, value) {
        define(obj, key, {
            value: value, writable: true, configurable: true, enumerable: true
        });
    }
    function entries(input, includeKeys) {
        var obj = object(input), keys = names(obj), out = [];
        for (var i = 0; i < keys.length; ++i) {
            var key = keys[i];
            if (enumerable(obj, key))
                data(out, out.length, includeKeys ? [key, obj[key]] : obj[key]);
        }
        return out;
    }
    expose(Object, "entries", function (source) { return entries(source, true); });
    expose(Object, "values", function (source) { return entries(source, false); });
    expose(Object, "hasOwn", function (source, key) { return own(object(source), key); });
    function pair(out, item) {
        if (object(item) !== item) throw new TypeError();
        // Define a data property even when key is "__proto__" or "constructor".
        data(out, item[0], item[1]);
    }
    function eachItem(input, consume) {
        if (!symbols || !symbols.iterator) {
            if (typeof input === "string") {
                for (var pos = 0; pos < input.length;) {
                    var start = pos, first = input.charCodeAt(pos++);
                    if (first >= 0xd800 && first <= 0xdbff) {
                        var second = input.charCodeAt(pos);
                        if (second >= 0xdc00 && second <= 0xdfff) ++pos;
                    }
                    consume(input.slice(start, pos));
                }
                return;
            }
            if (!isArray(input)) throw new TypeError();
            for (var i = 0; i < input.length; ++i) consume(input[i]);
        } else {
            var iterator = input[symbols.iterator]();
            if (object(iterator) !== iterator) throw new TypeError();
            var next = iterator.next;
            while (true) {
                var step = call(next, iterator);
                if (object(step) !== step) throw new TypeError();
                if (step.done) break;
                var item = step.value;
                try {
                    consume(item);
                } catch (error) {
                    try {
                        var close = iterator["return"];
                        if (close != null) call(close, iterator);
                    } catch (ignored) {}
                    throw error;
                }
            }
        }
    }
    expose(Object, "fromEntries", function (source) {
        var out = {};
        eachItem(requireValue(source), function (item) { pair(out, item); });
        return out;
    });
    function propertyKey(raw) {
        if (typeof raw === "string" || typeof raw === "symbol") return raw;
        if (asObject(raw) !== raw) return str(raw);
        // Let the runtime perform ToPropertyKey once, including a boxed
        // Symbol or a custom conversion with observable side effects.
        var tmp = create(null);
        data(tmp, raw, true);
        var keys = names(tmp);
        return keys.length ? keys[0] : ownSymbols(tmp)[0];
    }
    expose(Object, "groupBy", function (source, select) {
        requireValue(source);
        if (typeof select !== "function") throw new TypeError();
        var groups = create(null), index = 0;
        eachItem(source, function (item) {
            if (index >= 9007199254740991) throw new TypeError();
            var key = propertyKey(select(item, index++));
            if (!own(groups, key)) data(groups, key, []);
            var group = groups[key];
            data(group, group.length, item);
        });
        return groups;
    });

    function collect(out, src, count, depth, map, that) {
        for (var i = 0; i < count; ++i) {
            if (!(i in src)) continue;
            var value = src[i];
            if (map) value = call(map, that, value, i, src);
            if (depth > 0 && isArray(value)) {
                collect(out, value, length(value.length), depth - 1);
            } else {
                data(out, out.length, value);
            }
        }
        return out;
    }
    expose(Array.prototype, "flat", function () {
        var src = object(this), n = length(src.length);
        var depth = arguments[0] === undefined ? 1 : integer(arguments[0]);
        return collect([], src, n, depth);
    });
    expose(Array.prototype, "flatMap", function (fn) {
        var src = object(this), n = length(src.length);
        if (typeof fn !== "function") throw new TypeError();
        return collect([], src, n, 1, fn, arguments[1]);
    });
    expose(Array.prototype, "includes", function (value) {
        var src = object(this), n = length(src.length);
        if (!n) return false;
        var start = integer(arguments[1]);
        for (var i = start < 0 ? Math.max(0, n + start) : start; i < n; ++i) {
            var item = src[i];
            if (item === value || (item !== item && value !== value)) return true;
        }
        return false;
    });
    function at(src, offset) {
        var n = length(src.length), i = integer(offset);
        if (i < 0) i += n;
        return i < 0 || i >= n ? undefined : src[i];
    }
    expose(Array.prototype, "at", function (offset) { return at(object(this), offset); });
    function fromEnd(src, test, that, returnIndex) {
        var n = length(src.length);
        if (typeof test !== "function") throw new TypeError();
        // findLast visits holes, unlike flatMap. Read once before the
        // callback so a mutation cannot change the selected return value.
        while (n > 0) {
            var value = src[--n];
            if (call(test, that, value, n, src)) return returnIndex ? n : value;
        }
        return returnIndex ? -1 : undefined;
    }
    expose(Array.prototype, "findLast", function (test) {
        return fromEnd(object(this), test, arguments[1], false);
    });
    expose(Array.prototype, "findLastIndex", function (test) {
        return fromEnd(object(this), test, arguments[1], true);
    });
    expose(Array.prototype, "toReversed", function () {
        var src = object(this), n = length(src.length);
        if (n > 4294967295) throw new RangeError();
        var out = [];
        for (var i = 0; i < n; ++i) data(out, i, src[n - i - 1]);
        return out;
    });
    expose(Array.prototype, "with", function (offset, replacement) {
        var src = object(this), n = length(src.length), index = integer(offset);
        if (index < 0) index += n;
        if (index < 0 || index >= n || n > 4294967295) throw new RangeError();
        var out = [];
        for (var i = 0; i < n; ++i) data(out, i, i === index ? replacement : src[i]);
        return out;
    });
    expose(String.prototype, "at", function (offset) {
        return at(str(requireValue(this)), offset);
    });
    function pad(value, size, fill, start) {
        var s = str(requireValue(value)), extra = length(size) - s.length;
        if (extra <= 0) return s;
        var part = fill === undefined ? " " : str(fill);
        if (part === "") return s;
        if (extra > 16777216) throw new RangeError();
        while (part.length < extra) part += part.slice(0, extra - part.length);
        part = part.slice(0, extra);
        return start ? part + s : s + part;
    }
    expose(String.prototype, "padStart", function (size) {
        return pad(this, size, arguments[1], true);
    });
    expose(String.prototype, "padEnd", function (size) {
        return pad(this, size, arguments[1], false);
    });
    // Avoid backtracking through long runs of spaces in the legacy regexp
    // engine. Use ECMAScript whitespace and line terminators (not U+180E).
    function space(c) {
        return (c >= 9 && c <= 13) || c === 32 || c === 160 || c === 0x1680 ||
            (c >= 0x2000 && c <= 0x200a) || c === 0x2028 || c === 0x2029 ||
            c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff;
    }
    expose(String.prototype, "trimStart", function () {
        var s = str(requireValue(this)), i = 0;
        while (i < s.length && space(s.charCodeAt(i))) ++i;
        return s.slice(i);
    });
    expose(String.prototype, "trimEnd", function () {
        var s = str(requireValue(this)), i = s.length;
        while (i && space(s.charCodeAt(i - 1))) --i;
        return s.slice(0, i);
    });
    expose(String.prototype, "replaceAll", function (search, replacement) {
        var value = requireValue(this);
        if (search != null) {
            var marker = symbols && symbols.match ? search[symbols.match] : undefined;
            var regex = marker === undefined ? tag(search) === "[object RegExp]" : !!marker;
            if (regex) {
                var flags = "flags" in object(search)
                    ? str(requireValue(search.flags)) : search.global ? "g" : "";
                if (flags.indexOf("g") < 0)
                    throw new TypeError();
            }
            if (symbols && symbols.replace) {
                var replacer = search[symbols.replace];
                if (replacer != null) return call(replacer, search, value, replacement);
            } else if (regex) {
                return str(value).replace(search, replacement);
            }
        }
        var s = str(value), needle = str(search);
        var fn = typeof replacement === "function";
        var template = fn ? "" : str(replacement);
        var expand = template.indexOf("$") >= 0;
        if (!fn && !needle.length && !template.length) return s;
        function substitute(token, key) {
            if (key === "$") return "$";
            if (key === "&") return needle;
            if (key === "\x60") return s.slice(0, pos);
            return s.slice(pos + needle.length);
        }
        var pos = 0, cursor = 0, out = "";
        // Unlike a RegExp, a plain search string is literal. An empty search
        // visits the n+1 UTF-16 boundaries, including the trailing boundary.
        while (pos <= s.length) {
            if (needle.length) pos = s.indexOf(needle, pos);
            if (pos < 0) break;
            out += s.slice(cursor, pos);
            out += fn ? str(replacement(needle, pos, s))
                      : expand ? template.replace(/\$([$&\x60'])/g, substitute) : template;
            if (out.length > 16777216) throw new RangeError();
            cursor = pos + needle.length;
            pos = needle.length ? cursor : pos + 1;
        }
        return out + s.slice(cursor);
    });
})();
"#;
