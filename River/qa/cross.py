"""Offline wiring checks for the direct network owner and replacement desktop."""
from pathlib import Path


def check(source):
    def rust(file):
        return ''.join((source/file).read_text(encoding="utf8").split())

    def ordered(text, *items):
        for step in items:
            _, found, text = text.partition(''.join(step.split()))
            assert found, ('missing or out-of-order cross-directory step', step)

    main = rust('main.rs')
    for mode in ('--check-cross', '--check-cross-source', '--check-cross-target', '--check-cross-recover'):
        assert f'"{mode}"' in main, f'Missing offline entry {mode}'
    assert main.index('"--check-cross"') < main.index('platform::single_instance(')
    host = rust('continuity/owner.rs')
    assert host.count('Worker::monitored(') == 1, 'a single long-lived worker is required'
    cross = rust('continuity/direct.rs')
    assert 'cross::verify(' in cross and 'source_matches(' in cross
    ordered(cross, 'cross::verify(', 'source_matches(', 'pins.recheck()?', 'Desktop::open(', '.arm(', 'pins.recheck()?')
    for bad in ('Command::Start', 'Command::Stop', 'Command::Takeover', 'Worker::new(',
                'Worker::monitored(', 'Proxy::recover(', '.set_value(', 'StartServiceW(',
                'ControlService(', 'std::process::Command', 'TcpStream::connect', 'std::env::var('):
        assert bad not in cross, ('unexpected operation in handover', bad)
    child = rust('continuity/child.rs')
    ordered(child, 'trusted_predecessor(', 'Library::open_desktop(', 'library_id(', 'READY,', 'BEGIN', 'Link::connect(', 'snapshot.attach(')
    assert 'link.switch_directory(' in child
    assert 'platform::cross_notice::take()' in rust('release_update.rs') or 'cross_notice::take()' in rust('release_update/directory.rs')
    assert rust('app.rs').count('exe:self.session_core()') == 4
    assert 'worker_wire' not in rust('platform/cross_notice.rs')
    assert 'Command::Takeover' not in rust('login_tun.rs')
    print('Direct owner isolation checks OK')


if __name__ == '__main__':
    assert __debug__
    check(Path(__file__).resolve().parents[1]/'client/src')
