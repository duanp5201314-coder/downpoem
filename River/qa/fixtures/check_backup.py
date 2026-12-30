"""Create only opaque local test backups of hardcoded synthetic data.
No reads of user profiles or backups, no network, no service or registry writes.
"""
from pathlib import Path
import ctypes as c
import json

class Data(c.Structure):
    _fields_ = [('cb', c.c_uint32), ('buf', c.c_void_p)]

def protect(sample):
    data=json.dumps(sample,ensure_ascii=False).encode('utf8')
    raw=c.create_string_buffer(data)
    src=Data(len(data),c.addressof(raw))
    out=Data()
    fun=c.WinDLL('crypt32',use_last_error=True).CryptProtectData
    fun.argtypes=[c.POINTER(Data),c.c_wchar_p,c.POINTER(Data),c.c_void_p,c.c_void_p,c.c_uint32,c.POINTER(Data)]
    fun.restype=c.c_int
    free=c.WinDLL('kernel32',use_last_error=True).LocalFree
    free.argtypes=[c.c_void_p]
    free.restype=c.c_void_p
    if not fun(c.byref(src),None,None,None,None,1,c.byref(out)):
        raise c.WinError(c.get_last_error())
    try:
        return b'RiverBackup\x01\r\n'+c.string_at(out.buf,out.cb)
    finally:
        free(out.buf)

def exercise(root,app,run,sha):
    directory=root/'模拟备份'
    directory.mkdir()
    simple='proxies: [{name: Demo, type: http, server: 127.0.0.1, port: 33031}]\nproxy-groups: [{type: select, name: Pick, proxies: [Demo, DIRECT]}]\nrules: ["MATCH,Pick"]\n'
    web='rule-providers: {site: {type: http, behavior: domain, url: https://never-print.invalid/list}}\nrules: ["MATCH,REJECT"]\n'
    warning="throw new Error('never-print')"
    item=dict(name='never-print',url='https://never-print.invalid/get',yaml=simple,updated=123)
    entry=dict(item,choices={'Pick':'Demo'},snapshots=[dict(kind='script',source=warning)],
               schedule=dict(minutes=60,pending='never-print'),enhancement=dict(script=warning,rendered=simple))
    def pack(vals,version='river/profiles/v1',**more):return protect(dict(format=version,profiles=vals,**more))
    stable=pack([entry,dict(item,url=None,overrides=['DOMAIN,never-print.invalid,DIRECT'])])
    for key,content,expected in [
        ('complete',stable,3),('relative',stable,3),
        ('legacy',pack([item]),0),
        ('hints',pack([dict(item,refresh=dict(agent='never-print',enabled=True,minutes=47))]),0),
        ('invalidAgent',pack([dict(item,refresh=dict(agent='never-print\r\nX: fake'))]),2),
        ('missingAgent',pack([dict(item,refresh=dict(enabled=True))]),2),
        ('invalidHint',pack([dict(item,refresh=dict(minutes=3))]),2),
        ('localHints',pack([dict(item,url=None,refresh=dict(minutes=90))]),2),
        ('remote',pack([dict(item,yaml=web)]),3),
        ('mixed',pack([entry,dict(item,yaml='never-print: [')]),2),
        ('invalidChoice',pack([dict(item,choices={'Pick':'Pick'})]),2),
        ('lostUpdate',pack([dict(item,url='http://never-print.invalid/get')]),2),
        ('badSnapshot',pack([dict(item,snapshots=entry['snapshots']*2)]),2),
        ('uncooked',pack([dict(item,enhancement=dict(script=warning))]),2),
        ('empty',pack([]),2),
        ('wrongVersion',pack([item],version='river/profiles/unknown'),2),
        ('unknownField',pack([item],auto_start=True),2),
        ('truncated',stable[:len(stable)//2],2),
        ('wrongHeader',b'invalid'+stable,2),
        ('wrongSuffix',stable,2),
    ]:
        path=directory/(key+('.txt' if key=='wrongSuffix' else '.riverbak'))
        with path.open("xb")as f:f.write(content)
        before=sha(path)
        out=run("backup_"+key,app,['--check-backup',path.relative_to(root)if key=='relative'else path],expected)
        if key=='hints':assert '可选标识 1' in out and '建议间隔 1' in out
        if key in ('complete','relative'):
            assert all(t in out for t in ('可恢复 2','可更新 1','已记节点 1','扩展草稿 1','远程提供者 0','TUN 格式通过 1','含已停用的脚本'))
        assert sha(path)==before
    run('backup_missing',app,['--check-backup',directory/'never-print.riverbak'],2)
    run('backup_noFile',app,['--check-backup'],2)
    run('backup_mixedArgs',app,['--check-backup','--check-runtime'],2)
    run('backup_parents',app,['--check-backup',Path('模拟备份/../模拟备份/complete.riverbak')],2)
    assert len(list(directory.iterdir()))==20
