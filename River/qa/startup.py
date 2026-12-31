"""Exercise release-only state checks. Optional local read, never start a session."""
import argparse, ctypes, json, os, subprocess, sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from gate import environment,local_directory,plain_file,sha
from verify import preflight

def main(args):
    assert __debug__ and os.name=='nt' and not ctypes.windll.shell32.IsUserAnAdmin()
    assert 'RIVER_TEST_INSTALLED_SERVICE' not in os.environ
    build=local_directory(args.build)
    candidate=local_directory(args.candidate or args.build)
    src=local_directory(args.source or HERE.parent/'client')
    out=local_directory(args.out,new=True)
    assert not out.is_relative_to(candidate) and not out.is_relative_to(src)
    app,digests,source_count=preflight(build,candidate,src)
    main=plain_file(src/'src/main.rs').read_text('utf8')
    code=main[main.index('fn main()'):main.index('tunnel::bootstrap()')]
    pure=code[code.index('"--check-tun-state"'):code.index('"--tun-status"')]
    observe=code[code.index('"--tun-status"'):code.index('"--check-activity"')]
    for block in [pure,observe]:
        assert block.index('args.len() != 1') < block.index('exit(2)') < block.index('exit(0)')
        assert 'client.start(' not in block and 'install(' not in block and 'load(' not in block
    assert 'guard::offline_check' in pure and 'worker::check_start_state' in pure and 'app::River::check_start_state' in pure
    assert 'guard::report()' in observe and 'guard::report()' not in pure
    # Confirm the simulation still guards the only production start call.
    tunnel = plain_file(src/'src/tunnel.rs').read_text('utf8')
    worker = plain_file(src/'src/worker.rs').read_text('utf8')
    ui = plain_file(src/'src/app.rs').read_text('utf8')
    assert tunnel.count('StartServiceW(') == 1
    request = tunnel[tunnel.index('impl Session {'):tunnel.index('StartServiceW(')]
    # The final Meta + SCM read must run inside the same deadline after both
    # clean samples. No further work may follow the atomic commit before SCM.
    assert request.rstrip().endswith('check.preflight(|| guard::before_service_start(&svc, check))?;\n        let ok = unsafe {')
    guard = plain_file(src/'src/tunnel/guard.rs').read_text('utf8')
    observing = guard[guard.index('pub(super) fn before_service_start'):guard.index('fn stable_release(')]
    watcher = guard[guard.index('pub(crate) fn watch_release'):guard.index('pub(super) fn before_service_start')]
    assert 'observe_service(&svc, check, Window::Watch)' in watcher and 'SERVICE_QUERY_STATUS' in watcher
    assert 'observe_service(svc, check, Window::Final)' in observing
    assert 'service_window(\n        window,' in observing
    assert observing.index('service_window(') < observing.index('check.checking()?') < observing.index('adapter_up("Meta")?') < observing.index('svc.status()?')
    assert all(key in observing for key in ('dwCurrentState', 'dwWin32ExitCode', 'dwServiceSpecificExitCode', 'pinned_snapshot()?', 'start.elapsed()'))
    terminal = guard[guard.index('if ok && clear && waited <= limit'):guard.index('if waited >= limit')]
    checks = ['read()?', 'ensure_meta_free(meta)?', 'latest.0 == SERVICE_STOPPED', 'latest == initial', 'elapsed().saturating_sub(since) <= limit', 'return Ok(())']
    positions = [terminal.index(s) for s in checks]
    assert sorted(positions) == positions
    assert 'guard::check_meta()?' in tunnel[tunnel.index('impl Control {'):]
    assert 'tun.then_some(launch.as_ref())' in worker
    shutdown = worker[worker.index('impl Drop for Worker'):worker.index('fn finish_user_stop')]
    assert shutdown.index('launch.close()') < shutdown.index('Command::Quit') < shutdown.index('task.join()')
    assert 'self.worker.launch.cancel()' in ui and 'self.worker.launch.close()' in ui
    assert ui.count('Tray::poll') == 1 and 'match self.action()' in ui
    close = ui[ui.index('pub fn close_requested('):ui.index('pub fn action(')]
    assert 'park_on_close' in close and 'launch.close' not in close
    exit_codes=None
    if args.observe:
        if os.environ.get('RIVER_QA_LINK')=='verge':
            from original_guard import state,status
            exit_codes=status('RiverTun',include_exit=True)[3:]
        else:
            from online_guard import state
        before=state()
    out.mkdir(exist_ok=False)
    env=environment(out)
    rows=[]
    cases=[('policy',['--check-tun-state'],0),('badPolicy',['--check-tun-state','extra'],2),
           ('badRead',['--tun-status','extra'],2),('policyAgain',['--check-tun-state'],0),
           ('updater',['--check-updater'],0),('badUpdater',['--check-updater','extra'],2),
           ('handover',['--check-seamless'],0), ('badHandover',['--check-seamless','extra'],2),
           ('noOwner',['--river-desktop-v1'],2), ('noPipe',['--check-seamless-peer'],2),
           ('exchange',['--check-seamless-files'],0), ('badExchange',['--check-seamless-files','extra'],2)]
    if args.observe: cases.append(('readOnly',['--tun-status'],0))
    for name,options,expected in cases:
        assert sha(plain_file(app))==digests['River.exe']
        local_env=env if name!='exchange' else dict(env,TEMP=str(out.resolve()),TMP=str(out.resolve()))
        result=subprocess.run([app,*options],cwd=out,env=local_env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,creationflags=subprocess.CREATE_NO_WINDOW,timeout=25)
        if args.observe: assert state()==before, 'Connectivity changed'
        assert result.returncode==expected,(name,result.returncode,result.stderr[:256] if name in ('policy','handover','exchange') else '')
        stdout=result.stdout.decode('utf8').strip()
        assert not result.stderr
        if name=='readOnly':
            assert 'RiverTun' in stdout and 'River' in stdout
            if os.environ.get('RIVER_QA_LINK')=='verge':
                assert 'Meta' in stdout and '已停止' in stdout
                assert '阻止重复开启' in stdout and '未发现占用中的 River 网卡' in stdout
                assert status('RiverTun',include_exit=True)[3:]==exit_codes
                win32,detail=exit_codes
                assert ('上次退出记录' in stdout)==bool(win32)
                if win32: assert f'Windows {win32}' in stdout
                if win32==1066:
                    assert f'服务 {detail}（' in stdout
                    assert ('未标明失败阶段' in stdout)==(detail not in range(1101,1111))
            assert not any(token in stdout for token in ['://','\\','@','{','private-marker'])
            print('Read-only:',stdout)
        elif name=='handover':
            assert stdout=='River · offline handover OK'
        elif name=='exchange':
            assert stdout=='River · offline exchange OK'
        elif name=='updater':
            assert stdout=='River · offline updater OK'
        elif expected==0:
            assert stdout=='River 0.1.7 · offline TUN state OK'
        else:
            assert not stdout
        rows.append(dict(name=name,code=result.returncode))
    assert not any(f.is_file() for f in (out/'empty-environment').rglob('*'))
    report=dict(app=digests['River.exe'],service=None,sources=source_count,
                extracted=bool(args.candidate),checks=rows,observed=args.observe,live_start=False,
                service_exit=exit_codes)
    with (out/'startup.json').open('x',encoding='utf8') as f: json.dump(report,f,indent=2)
    print('Startup state checks OK',len(rows),'launches, 0 TUN starts')
if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for k in ['build','out','source','candidate']:parser.add_argument('--'+k,required=k in ['build','out'])
    parser.add_argument('--observe',action='store_true')
    main(parser.parse_args())
