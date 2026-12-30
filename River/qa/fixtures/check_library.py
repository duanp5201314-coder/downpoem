"""Use new, fake library files only. No reads of live user data."""
from .check_backup import protect

def exercise(root,app,run,sha):
    folder=root/'配置库副本'
    folder.mkdir()
    default=r'C:\Program Files\Clash Verge\verge-mihomo.exe'
    custom=r'C:\never-print\my custom\verge-mihomo.exe'
    short='proxies: [{name: Demo, type: http, server: 127.0.0.1, port: 33031}]\nrules: ["MATCH,DIRECT"]\n'
    web='rule-providers: {site: {type: http, behavior: domain, url: https://never-print.invalid/list}}\nrules: ["MATCH,REJECT"]\n'
    record=dict(name='never-print',url='https://never-print.invalid/get',yaml=short,updated=123,
        schedule=dict(minutes=60,pending='never-print'))
    settings=dict(port=15436,exe=default,profiles=[record],selected=1,dark=True,hide_on_close=True)
    old='library.dat'
    new='library-016.dat'
    base=dict(settings,use_bundle=True,exe=custom)
    for key,filename,val,code in [
        ('legacy',old,settings,0),
        ('folderLegacy',old,dict(settings,exe=r'C:\never-print\River-v0.1.5-x64\runtime\mihomo.exe'),0),
        ('customLegacy',old,dict(settings,exe=custom),3),
        ('oldCustomName',old,dict(settings,exe=r'C:\never-print\River-custom\runtime\mihomo.exe'),3),
        ('current',new,base,0),
        ('lowPort',new,dict(base,port=1023),3),
        ('validPort',new,dict(base,port=1024),0),
        ('server',new,dict(base,profiles=[dict(record,yaml=web)]),3),
        ('explicitCustom',new,dict(settings,use_bundle=False),3),
        ('builtin',new,dict(base,selected=0,profiles=[]),0),
        ('uppercase',new.upper(),base,0),
        ('unknown','never-print.dat',base,2),
        ('portZero',new,dict(base,port=0),2),
        ('badIndex',new,dict(base,selected=2),2),
        ('badYaml',new,dict(base,profiles=[dict(record,yaml='broken: [never-print')]),2),
        ('badHeader',new,dict(base,profiles=[dict(record,refresh={'agent':'never-print\nBad: marker'})]),2),
        ('badChoices',new,dict(base,profiles=[dict(record,choices={'':'never-print'})]),2),
        ('damaged',new,None,2),
    ]:
        place=folder/key
        place.mkdir()
        p=place/filename
        data=b'never-print'if val is None else protect(val).removeprefix(b'RiverBackup\x01\r\n')
        p.write_bytes(data)
        # A second file with a different name must not take precedence.
        (place/(new if filename==old else old)).write_bytes(b'never-print')
        def state():return {x:sha(x)for x in place.iterdir()}
        pre=state()
        out=run('library_'+key,app,['--check-library',p.relative_to(root)if key=='legacy'else p],code)
        if code==0:
            assert '内核随包' in out
            if key=='builtin':assert '本机直连' in out
            else:assert '已启用定时 1' in out and '可更新 1' in out
        if key in ('customLegacy','explicitCustom','oldCustomName'):assert '内核自选' in out
        if key=='server':assert '远程提供者 1' in out
        if key=='lowPort':assert '端口不符合' in out
        assert pre==state()
    run('library_missing',app,['--check-library',folder/new],2)
    run('library_badArgs',app,['--check-library','--check-runtime'],2)
