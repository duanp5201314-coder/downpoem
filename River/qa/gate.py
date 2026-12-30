"""One launch site, restricted to the verified production desktop's offline entry points.

No PATH lookup, shell, output replay, registry changes, build tools or user profile.
The input tree and executable are verified separately by verify.py.
"""
from __future__ import annotations

import ctypes as c
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess as sp
import time

from fixtures import js

if not __debug__:
    raise RuntimeError("The offline gate requires assertions.")


FLAGS = frozenset((
    "--check-runtime", "--check-profile", "--check-import", "--check-offline",
    "--check-migration", "--check-backup", "--check-library", "--check-preferences",
    "--prepare-migration", "--prepare-library", "--prepare-offline",
    "--check-library-offline", "--prepare-library-offline",
))
CHILD = "--river-js-stdio"
DIR_KEYS = ("USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "TEMP", "TMP")
SECRET_MARKERS = tuple(
    marker.encode(codec)
    for marker in ("never-print", "127.0.0.1", "proxy.invalid")
    for codec in ("utf-8", "utf-16-le", "utf-16-be")
)


def sha(path):
    dig = sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            dig.update(chunk)
    return dig.hexdigest()


def local_directory(input_name, *, new=False):
    """Reject UNC, drive-relative, reparse, device and nonlocal paths before use."""
    p = Path(input_name)
    if not p.drive and not p.root:
        p = Path.cwd() / p
    assert p.is_absolute() and re.fullmatch(r"[A-Za-z]:", p.drive), "local drive only"
    assert c.windll.kernel32.GetDriveTypeW(c.c_wchar_p(p.anchor)) == 3, "fixed disk only"
    parts = p.parts[1:]
    assert parts and ".." not in parts and all(
        ":" not in x and not x.endswith((" ", ".")) for x in parts
    )
    parent = p.parent if new else p
    for part in (*reversed(parent.parents), parent):
        assert not (part.lstat().st_file_attributes & 0x400), "reparse point"
    assert parent.is_dir() and parent.resolve(strict=True) == parent, "plain existing parent required"
    return p


def plain_file(f):
    assert not (f.lstat().st_file_attributes & 0x400) and f.is_file() and f.resolve(strict=True) == f
    return f


def environment(root):
    private = root / "empty-environment"
    private.mkdir()
    system = local_directory(os.environ["SystemRoot"])
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "NUMBER_OF_PROCESSORS")
           if k in os.environ}
    env["PATH"] = os.pathsep.join(map(str, (system / "System32", system)))
    for key in DIR_KEYS:
        child = private / key
        child.mkdir()
        env[key] = str(child)
    return env


def checked_args(case, args, expected, root, cwd):
    # The sole mixed-case first argument is a historical, explicitly rejected
    # spelling. The production parser treats it as a malformed prepare request.
    assert args and isinstance(args[0], str)
    first = args[0]
    malformed = (case == "convert_fail_case" and first == "--PREPARE-MIGRATION"
                 and expected == 2 and len(args) == 3)
    if first not in FLAGS and not malformed:
        raise ValueError("unknown command")
    assert expected in (0, 2, 3, 4)
    assert cwd.is_relative_to(root)
    for arg in args[1:]:
        value = os.fspath(arg)
        assert value and "\0" not in value
        if value.startswith("-"):
            assert (value in FLAGS and expected == 2
                    or value == "--with-extras" and first == "--prepare-migration"
                    or value == "--with-extras-more" and case == "convert_fail_switch" and expected == 2)
            continue
        # Keep '..' and reserved-device *negative* tests lexical. Never stat,
        # open or resolve one of the malformed paths in the Python runner.
        p = Path(value)
        assert not p.drive and not p.root or p.is_absolute() and p.drive == root.drive
        assert all(":" not in part for part in p.parts[1:] if p.is_absolute())
        if not p.is_absolute():
            assert ":" not in value
        absolute = p if p.is_absolute() else cwd / p
        assert absolute.is_relative_to(root)
        assert Path(os.path.normpath(absolute)).is_relative_to(root)
        assert ".." not in absolute.parts or expected == 2
        here = root
        for part in absolute.relative_to(root).parts:
            if part == "..":
                assert case in {"offlineParent", "backup_parents", "convert_fail_relativeParent",
                                "store_fail_parent"}
                here = here.parent
                assert here.is_relative_to(root)
                continue
            if re.fullmatch(r"(?i)(?:NUL|CON|PRN|AUX|COM[1-9]|LPT[1-9])(?:\..*)?", part):
                assert (part == "NUL.riverbak" and expected == 2
                        and case in {"convert_fail_device", "store_fail_device"})
                break
            here = here / part
            try:
                attributes = here.lstat().st_file_attributes
            except FileNotFoundError:
                break
            assert not (attributes & 0x400), "fixture reparse point"


class Runner:
    def __init__(self, root, app, digest, *, isolation=None):
        self.root = root
        self.digest = digest
        self.apps = {app}
        if isolation is not None:
            assert local_directory(isolation).is_relative_to(root)
        self.env = environment(isolation or root)
        self.current = "start"
        self.last_result = None
        self.codes = []
        self.scripts = []
        self._names = set()

    def permit_copy(self, app):
        assert app.is_relative_to(self.root) and app.name == "River.exe"
        assert sha(plain_file(app)) == self.digest
        self.apps.add(app)

    def _launch(self, app, args, cwd, name, expected, packet=None, timeout=45):
        self.current = name
        self.last_result = None
        if app not in self.apps or app.name != "River.exe":
            raise ValueError("unapproved production executable")
        if packet is None:
            checked_args(name, args, expected, self.root, cwd)
        else:
            assert tuple(args) == (CHILD,) and type(packet) is bytes and 0 < len(packet) <= 24 * 1024**2
            assert cwd == self.root and name.startswith("script.")
        assert cwd == cwd.resolve(strict=True) and cwd.is_dir()
        if sha(plain_file(app)) != self.digest:
            raise RuntimeError("executable changed")
        before = time.monotonic()
        proc = sp.run(
            [str(app), *map(os.fspath, args)], executable=str(app),
            cwd=cwd, env=self.env, shell=False, creationflags=sp.CREATE_NO_WINDOW,
            input=packet, stdin=sp.DEVNULL if packet is None else None,
            stdout=sp.PIPE, stderr=sp.PIPE, check=False, timeout=timeout,
        )
        elapsed = time.monotonic() - before
        self.last_result = (name, proc.returncode, expected)
        assert not any(m in proc.stdout or m in proc.stderr for m in SECRET_MARKERS)
        return proc, elapsed

    def run(self, name, app, args, code=0, *, cwd=None):
        assert name not in self._names and re.fullmatch(r"[A-Za-z0-9_.-]+", name)
        self._names.add(name)
        proc, elapsed = self._launch(app, args, cwd or self.root, name, code)
        streams = proc.stdout + proc.stderr
        text = streams.decode("utf-8")
        assert str(self.root).casefold() not in text.casefold(), "path in diagnostic"
        assert proc.returncode == code, (name, proc.returncode, code)
        assert text.strip(), "empty diagnostic"
        self.codes.append(dict(name=name, flag=args[0], code=proc.returncode, ok=True,
                               elapsed=round(elapsed, 4)))
        return text

    def script_cases(self, app, cases, *, watchdog=False):
        for label, fragment, expected, *parameters in cases:
            name = parameters[0] if parameters else js.NAME
            doc = parameters[1] if len(parameters) > 1 else {"fixture": js.DATA}
            packet = js.encode([fragment + "\n/* " + js.SOURCE + " */", name, doc])
            case = "script." + label
            assert case not in self._names and re.fullmatch(r"[A-Za-z0-9_.-]+", case)
            self._names.add(case)
            proc, elapsed = self._launch(app, [CHILD], self.root, case, None, packet, timeout=10)
            assert proc.returncode == 1 and not proc.stdout
            assert proc.stderr.decode("utf8").strip() == "此版本已停用 JavaScript 扩展。"
            assert not any(m in proc.stdout or m in proc.stderr for m in js.MARKERS)
            assert elapsed < 3.4, "retired JS entry did not fail promptly"
            self.scripts.append(dict(name=label, code=proc.returncode, elapsed=round(elapsed, 4)))
        if watchdog:
            name = "script.watchdog"
            assert name not in self._names
            self._names.add(name)
            packet = js.encode(["function main(c){ while(true){} }", js.NAME, {"test": js.DATA}])
            proc, elapsed = self._launch(app, [CHILD], self.root, name, None, packet, timeout=8)
            assert proc.returncode == 1 and not proc.stdout
            assert proc.stderr.decode("utf8").strip() == "此版本已停用 JavaScript 扩展。"
            assert not any(m in proc.stdout or m in proc.stderr for m in js.MARKERS)
            assert elapsed < 3.4, "retired JS entry did not fail promptly"
            self.scripts.append(dict(name="watchdog", code=proc.returncode, elapsed=round(elapsed, 4)))

    def finish(self):
        self.current = "isolation"
        private = self.root / "empty-environment"
        assert {p.name for p in private.iterdir()} == set(DIR_KEYS)
        assert all(p.is_dir() and not any(p.iterdir()) for p in private.iterdir()), "user directory write"
        assert all(sha(plain_file(p)) == self.digest for p in self.apps)
