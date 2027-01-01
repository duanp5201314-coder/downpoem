"""Offline-only wiring checks for the explicitly requested Verge transfer."""
from pathlib import Path

def check(source):
    def code(file):
        return (source / file).read_text(encoding='utf8')
    desktop = code('app.rs')
    worker = code('worker.rs')
    assert 'Command::Takeover' in worker, 'No separate user-requested transfer command'
    assert 'Command::Takeover' in desktop and 'Command::Takeover' not in code('login_tun.rs')
    assert 'takeover::offline_check' in code('main.rs')
    assert 'takeover_preflight(' in code('tunnel.rs')
    assert 'takeover_released(' in code('tunnel.rs')
    assert 'guard::check_meta()?' in code('tunnel.rs')
    assert 'adapter_up("Meta")? != Some(true)' in code('tunnel/host.rs')
    assert 'adapter_up("Meta")? != Some(true)' in code('engine/readiness.rs')
    assert 'Event::Takeover' in worker and 'Event::Takeover' in desktop
    assert 'Action::Confirm' in desktop and 'Action::Probe' in desktop
    assert 'Action::Confirm' not in code('login_tun.rs')
    assert 'takeover' not in code('platform/end_session.rs')

    # The simulated controller exercises state changes. Check the bridge to
    # the production worker, where we must never run a real service in QA.
    def ordered(text, *steps):
        rest = ''.join(text.split())
        for step in steps:
            _, found, rest = rest.partition(''.join(step.split()))
            assert found, ('missing or out-of-order takeover step', step)

    ordered(worker, 'takeover::prepare(', 'Ok(Some(offer))', 'transfer = Some(offer)',
            'tun: true, allow_lan: false', 'tx.release(&launch)?', 'tx.start_tun(',
            'api.version()', 'tx.verify(&launch)?', 'api.commit_takeover()?',
            'running = Some(Runtime', 'emit(Event::Ready(', 'TransferStatus::Connected')
    ordered(worker, 'if let Err(e) = result', 'TransferStatus::Recovering',
            'if running.is_none() { tx.rollback() }', 'takeover::Recovery::Uncertain',
            'TransferStatus::Failed(result)')
    for call in ('tx.release(', 'tx.start_tun(', 'tx.rollback(', 'api.commit_takeover('):
        assert worker.count(call) == 1, ('unexpected worker call count', call)

    flow = code('takeover/flow.rs')
    assert flow.count('http::set_tun(') == 2
    ordered(flow, 'self.phase == Phase::Confirmed', 'self.phase = Phase::Sent',
            'http::set_tun(&mut self.io, false, deadline)?', 'self.phase = Phase::Acknowledged',
            'self.phase = Phase::Released', 'fn restore_checked(', 'self.io.released(self.attempt)?',
            'self.io.released(TakeoverAttempt::Idle)?', 'http::set_tun(&mut self.io, true, deadline)')
    pipe = code('takeover/pipe.rs')
    assert pipe.count('open_local(') == 2 and 'Self::open_local(&self.name(key)?)' in pipe
    assert 'takeover-ui' in code('main.rs')

    for path in (source/'takeover').rglob('*.rs'):
        data=path.read_text(encoding='utf8')
        for bad in ('StartServiceW(', 'ControlService(', 'TerminateProcess(',
                    'SetIpForwardEntry', 'DeleteIpForwardEntry', 'Command::new(',
                    'TcpStream::connect', '.set_value(', 'std::env::var('):
            assert bad not in data,(path.name,bad)
    print('Transfer isolation gates OK')

if __name__=='__main__':
    assert __debug__
    check(Path(__file__).resolve().parents[1]/'client/src')
