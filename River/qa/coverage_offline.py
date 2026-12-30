"""Extra formal binary checks. Use local synthetic data only; no core or GUI."""
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import argparse
import ctypes
import json
import os
from gate import Runner, local_directory, plain_file, sha
from verify import preflight, read_json
from fixtures.check_backup import protect
from extra_inputs import seal


def run(args):
    assert __debug__ and os.name == 'nt'
    assert not ctypes.windll.shell32.IsUserAnAdmin()
    assert 'RIVER_TEST_INSTALLED_SERVICE' not in os.environ
    build = local_directory(args.build)
    candidate = local_directory(args.candidate) if args.candidate else build
    source = local_directory(args.source or HERE.parent / 'client')
    out = local_directory(args.out, new=True)
    assert not any(out.is_relative_to(p) for p in (candidate, build, source, HERE))
    app, pins, count = preflight(build, candidate, source)
    files = {k: plain_file(HERE / 'fixtures' / (k + '.json'))
             for k in ('preference_cases', 'script_cases', 'readiness')}
    cases = {k: read_json(path) for k, path in files.items()}
    out.mkdir()
    gate = Runner(local_directory(out), app, pins['River.exe'])
    key = 'init'
    tested = []
    try:
        table = cases['readiness']
        assert len(table['cases']) == 7
        for case in table['cases']:
            for target, extension, encrypt in [('library', 'library-016.dat', seal),
                                               ('backup', 'fresh.riverbak', protect)]:
                key = target + '_' + case['id']
                folder = out / key
                assert folder.parent == out and key.isascii()
                folder.mkdir()
                path = folder / extension
                inputs = {**table[target], 'profiles': case['profiles']}
                path.write_bytes(encrypt(inputs))
                before = sha(path)
                msg = gate.run(key, app, ['--check-' + target, path], case['code'])
                assert not any(s in msg for s in table['forbidden_output']), key
                expected = case['contains'] + case.get(target + '_contains', [])
                excluded = case.get('excludes', []) + case.get(target + '_excludes', [])
                for j, phrase in enumerate(expected):
                    if phrase not in msg:
                        raise AssertionError((key, 'missing', j))
                for j, phrase in enumerate(excluded):
                    if phrase in msg:
                        raise AssertionError((key, 'unexpected', j))
                assert sha(path) == before and list(folder.iterdir()) == [path]
                tested.append(dict(id=key, assertions=len(expected) + len(excluded), preserved=True))
        for key, body, code, *view in cases['preference_cases']:
            folder = out / key
            assert folder.parent == out and key.isascii()
            folder.mkdir()
            path = folder / 'verge.yaml'
            path.write_text(body, encoding='utf8')
            before = sha(path)
            output = gate.run(key, app, ['--check-preferences', path], code)
            if view:
                theme, port = view
                assert ('外观 可用' if theme else '外观 跳过') in output
                assert ('混合端口 可用' if port else '混合端口 跳过') in output
            assert sha(path) == before and list(folder.iterdir()) == [path]
        for case in cases['script_cases']:
            key = case[0]
            gate.script_cases(app, [case])
        assert len(gate.codes) == 21 and len(gate.scripts) == 24
        gate.finish()
        assert read_json(build / 'artifacts.json') == pins
        report = dict(version='0.1.7',app=pins['River.exe'],extracted=bool(args.candidate),
                      source_files=count,cli=gate.codes,scripts=gate.scripts,
                      checks=tested,fixture_hashes={k:sha(v) for k,v in files.items()},live=False)
        with (out / 'checks.json').open('x',encoding='utf8') as fp:
            json.dump(report, fp, ensure_ascii=False, indent=2)
        print('PASS. Readiness 14, preference 7, scripts 24')
    except Exception as error:
        print('Failed synthetic case', key, gate.current, type(error).__name__, flush=True)
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', required=True)
    parser.add_argument('--out', required=True)
    parser.add_argument('--candidate')
    parser.add_argument('--source')
    run(parser.parse_args())
