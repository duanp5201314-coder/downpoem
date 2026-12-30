"""Exercise only the signed-off diagnostic command paths in a staged release.
Comparison includes a private memory DC. Timings exclude GDI and all modes
exclude OS window events, proxy and service IO.
"""
from pathlib import Path
import ctypes as C, statistics as st, os, json, sys, argparse, subprocess as sp
sys.path.insert(0,str(Path(__file__).resolve().parent))
from gate import environment, local_directory, plain_file, sha
from verify import preflight, check_render_frame
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--build',required=True)
    p.add_argument('--candidate')
    p.add_argument('--source')
    p.add_argument('--out',required=True)
    p.add_argument('--rounds',type=int,choices=[0,1,2,4,8],default=4)
    a=p.parse_args()
    assert __debug__ and not C.windll.shell32.IsUserAnAdmin()
    build=local_directory(a.build)
    candidate=local_directory(a.candidate) if a.candidate else build
    src=local_directory(a.source or Path(__file__).resolve().parents[1]/'client')
    app,hashes,_=preflight(build,candidate,src)
    dest=local_directory(a.out,new=True)
    assert not dest.is_relative_to(candidate) and not dest.is_relative_to(src)
    dest.mkdir()
    env=environment(dest)
    def invoke(args,expect=0):
        assert sha(plain_file(app))==hashes['River.exe'] and app.name=='River.exe'
        assert args[0] in ('--check-render','--check-activity') and len(args)<=2
        r=sp.run([app,*args],executable=str(app),cwd=dest,env=env,stdin=sp.DEVNULL,
                 stdout=sp.PIPE,stderr=sp.PIPE,creationflags=sp.CREATE_NO_WINDOW,timeout=45)
        if r.returncode!=expect:
            print(args[0],r.returncode,'expected',expect,flush=True)
            if args[0]=='--check-render':print(r.stderr.decode('utf8',errors='replace')[:112])
            raise RuntimeError('unexpected return')
        if expect:return
        if args[0]=='--check-activity':
            assert b'offline activity OK' in r.stdout
            return
        data=json.loads(r.stdout)
        assert data['app']=='0.1.7' and data['offline'] and data['gdi']==(len(args)==1)
        assert data['render']==(args[1] if len(args)==2 else 'compare')
        assert data['watch_changes']==(34 if len(args)==1 else 0)
        assert data['rule_loads']==(7 if len(args)==1 else 0)
        for d in data['frames']:
            check_render_frame(d,data['render'],timing=True)
        return data
    invoke(['--check-activity'])
    invoke(['--check-activity','invalid'],2)
    invoke(['--check-render','invalid'],2)
    check=invoke(['--check-render'])
    frames=check['frames']
    assert len(frames)==78 and len({(m['w'],m['h'],m['scale']) for m in frames})==7
    assert sum(m['h']*m['w'] for m in frames[:70])==84211770
    proof=check['damage_check']
    fonts=proof['fonts']
    assert fonts['latin'] is True and fonts['truncated_rejected']==fonts['embedded']>0
    assert isinstance(fonts['cjk'],bool) and isinstance(fonts['icons'],bool)
    assert proof['compared']==156 and proof['pixels']==156*763*563
    assert proof['partial']>=64 and proof['identical']>=4 and proof['failures_injected']==4
    assert 12<=proof['sparse']<=proof['partial'] and proof['rows_omitted_from_envelope']>0
    # Include four failed transfers in the attempted rows. Six frames in
    # each of four scale groups must draw the entire surface.
    attempts=proof['compared']+proof['failures_injected']
    assert proof['partial']+proof['identical']<=attempts-4*6
    assert 0<proof['copied_rows']<=((attempts-proof['identical'])*563-proof['rows_omitted_from_envelope'])
    edge=proof['boundaries']
    assert proof['scheduling_checked'] is True and proof['full_recoveries']==4
    assert proof['recovery_rows']==4*563 and proof['recovered_pixels']==4*763*563
    assert proof['textures']==dict(compared=7,pixels=7*17*13,rejected=2)
    chain=proof['pair_chains']
    assert chain['compared']==5 and chain['index_only_changes']==2 and chain['overflow_split'] is True
    assert chain['pixels']==5*1024*256 and chain['extra_sparse_pixels']==1024*256
    assert edge['compared']==10 and edge['pixels']==10*257*576
    assert edge['full_recoveries']==7 and edge['recovery_calls']==14
    assert edge['invalid']==7 and edge['calls']==9*2+16
    (dest/'comparison.json').write_text(json.dumps(check),encoding='utf8')
    stats={'app':hashes['River.exe'],'compared_frames':len(frames),'same_pixels':sum(m['h']*m['w'] for m in frames),
           'activity':True,'damage_check':proof,'gdi_memory':True,'invalid_args':2,'hits':sum(m['hit'] for m in frames),'records':[]}
    print('Checks OK',stats['compared_frames'],stats['same_pixels'],'cache hits',stats['hits'],flush=True)
    for i in range(a.rounds):
        for mode in (('full','strips','bands') if i%4 in (0,3) else ('bands','strips','full')):
            data=invoke(['--check-render',mode])
            (dest/f'{i+1}-{mode}.json').write_text(json.dumps(data),encoding='utf8')
            assert len(data['frames'])==120
            assert all((q['full_buffer']>0)==(mode=='full') and (q['band_buffer']>0)==(mode!='full') for q in data['frames'])
            rows=data['frames'][10:]
            rec=dict(block=i+1,mode=mode,used=len(rows),skipped=sum(q['hit'] for q in rows),
                     rows=sum(q['rows'] for q in rows),partial=sum(0<q['rows']<q['h'] for q in rows),
                     paint=sum(q['raster_cycles'] for q in rows),layout=sum(q['layout_cycles'] for q in rows),
                     elapsed_us=sum(q['elapsed_us'] for q in rows),p95_us=sorted(q['elapsed_us'] for q in rows)[104],
                     avg_pws=st.mean(q['pws'] for q in rows),peak_pws=max(q['pws'] for q in rows),
                     avg_commit=st.mean(q['private_bytes'] for q in rows),
                     peak_scratch=max(q['cache_bytes']+q['full_buffer']+q['band_buffer'] for q in rows))
            rec['cycles']=rec['paint']+rec['layout']
            stats['records'].append(rec)
    for mode in ('full','strips','bands'):
        records=[r for r in stats['records'] if r['mode']==mode]
        if not records:continue
        stats[mode]={k:st.mean(r[k] for r in records) for k in records[0] if k not in ('mode','block')}
        print(mode,'hits',stats[mode]['skipped'],'cycles(M)',round(stats[mode]['cycles']/1e6,2),
            'PWS(MiB)',round(stats[mode]['avg_pws']/1048576,3),'scratch(KiB)',round(stats[mode]['peak_scratch']/1024,3))
    (dest/'display.json').write_text(json.dumps(stats,indent=2),encoding='utf8')
if __name__=='__main__':main()
