"""Only synthetic data made in the current smoke directory. No live libraries."""
from .prepare_backup import deny_reads,read_generated
from .check_backup import protect

def exercise(root,app,run,sha,multi,nodes,rules,invalid_nodes):
    dest=root/'离线 移交'
    dest.mkdir()
    folder=root/'配置库副本'
    local=multi.parent
    def db(key):
        if key=='unknown':return folder/key/'never-print.dat'
        return folder/key/('library.dat'if key in ('legacy','customLegacy','folderLegacy')else 'library-016.dat')
    custom=folder/'advanced'
    custom.mkdir()
    group='proxies: [{name: Demo, type: http, server: 127.0.0.1, port: 32100}]\nproxy-groups: [{name: Pick, type: select, proxies: [Demo]}]\nrules: ["MATCH,Pick"]\n'
    advanced=dict(name='never-print',yaml=group,updated=123,url='https://never-print.invalid/get',
        choices={'Pick':'Demo'},refresh=dict(minutes=180,enabled=True,agent='never-print/1'),
        schedule=dict(minutes=180,pending='never-print'))
    both=dict(port=23456,exe=r'C:\never-print.exe',profiles=[advanced,dict(name='local',yaml=group,updated=1)],selected=1,dark=True,hide_on_close=True,use_bundle=False)
    db('advanced').write_bytes(protect(both).removeprefix(b'RiverBackup\x01\r\n'))
    def stamp():
        return {p:sha(p)for f in [folder,local]for p in f.rglob('*')if p.is_file()}
    pre=stamp()
    bak='--prepare-library'
    file='--prepare-offline'
    check='--check-backup'
    for key in ['legacy','customLegacy','current','explicitCustom','lowPort','advanced']:
        src=db(key)
        target=dest/(key+'.riverbak')
        out=run('move_'+key,app,[bak,src.relative_to(root),target.relative_to(root)])
        entries=read_generated(target.read_bytes())
        assert len(entries)==(2 if key=='advanced'else 1)
        assert '已加密并回读' in out and '内核路径' in out
        assert all(not (set(e)&{'exe','port','selected','dark','hide_on_close','use_bundle'})for e in entries)
        assert all(not e.get('schedule',{}).get('pending')and not e.get('schedule',{}).get('minutes')and not e.get('refresh',{}).get('enabled')for e in entries)
        assert entries[0]['url']=='https://never-print.invalid/get'
        if key=='advanced':
            assert entries[0]['choices']=={'Pick':'Demo'}and entries[0]['refresh']['agent']=='never-print/1'
            assert not entries[1].get('url')and entries[1]['name']=='local'
        with deny_reads([src]):
            text=run('move_locked_'+key,app,[check,target])
            assert f'可恢复 {len(entries)}'in text and '可更新 1'in text and '远程提供者 0'in text
    for key,src,extra in [('two',multi,[nodes,rules]),('ref',local/'provider.yaml',[]),('yaml',multi,[nodes,local/'规则.yml'])]:
        target=dest/(key+'.riverbak')
        out=run('store_'+key,app,[file,src,target,*extra])
        assert '静态离线副本'in out
        entry,=read_generated(target.read_bytes())
        assert entry['name']=='离线副本'and not entry.get('url')
        assert all(v in entry['yaml']for v in ['inline','127.0.0.1','example.invalid'])
        assert all(v not in entry['yaml']for v in ['never-print.invalid/node','Authorization','site.txt','nodes.yml','C:/never-print','never-print.invalid/rules'])
        with deny_reads([p for p in pre if p.parent==local]):
            text=run('store_locked_'+key,app,[check,target])
            assert all(v in text for v in ['可恢复 1','可更新 0','远程提供者 0','TUN 格式通过 1'])
    sig={p:sha(p)for p in dest.iterdir()}
    assert len(sig)==9
    invalid=dest/'never-print.riverbak'
    prev=dest/'legacy.riverbak'
    for key in ['server','badYaml','builtin','damaged','unknown','badIndex','badChoices','badHeader','portZero']:
        run('move_fail_'+key,app,[bak,db(key),invalid],2)
    for key,args in [
        ('overwrite',[file,multi,prev,nodes,rules]),
        ('ext',[file,multi,dest/'never-print.txt',nodes,rules]),
        ('overwriteDb',[bak,db('legacy'),prev]),
        ('overDb',[bak,db('legacy'),db('legacy')]),
        ('extra',[bak,db('legacy'),invalid,rules]),
        ('clash',[bak,db('legacy'),invalid,'--check-runtime']),
        ('mix',[file,multi,invalid,'--check-runtime']),
        ('device',[file,multi,dest/'NUL.riverbak',nodes,rules]),
        ('parent',[file,multi,dest/'..'/dest.name/invalid.name,nodes,rules]),
        ('empty',[bak]),('short',[file,multi]),('missing',[file,multi,invalid,nodes]),
        ('order',[file,multi,invalid,rules,nodes]),
        ('badNodes',[file,multi,invalid,invalid_nodes,rules]),
        ('missingDb',[bak,folder/'library.dat',invalid])]:
        run('store_fail_'+key,app,args,2)
    with deny_reads([db('legacy'),nodes]):
        run('move_fail_locked',app,[bak,db('legacy'),invalid],2)
        run('store_fail_locked',app,[file,multi,invalid,nodes,rules],2)
    assert pre==stamp() and sig=={p:sha(p)for p in dest.iterdir()}
