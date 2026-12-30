"""Synthetic provider data for the regular release's offline commands.
No desktop test target. The core is invoked in its standalone file conversion
mode with a new destination, no configuration, controller or daemon.
"""
import copy, json, subprocess as sp
from gate import Runner,sha,plain_file
from fixtures.check_backup import protect

PIN="ab30f18dbe4daa7923ce119287e6493c190a63eb18ca12ecbc00ab2549ae7a89"

def produce(root,sources,app,app_sha,core,remote,nodes,expected,save,guard):
    check=root/'供应文件 场景'
    check.mkdir()
    src=sources/'手选 规则'
    src.mkdir()
    gate=Runner(root,app,app_sha,isolation=check)
    def check_args(name,*args,error=0):
        text=gate.run("provider."+name,app,args,error,cwd=check)
        assert not any(s in text for s in ('sample.invalid','never-fetch','手选 规则','missing-read','leaf.example'))
    def convert(kind,name,value):
        assert sha(plain_file(core))==PIN
        assert kind in ('domain','ipcidr')
        seed=src/(name+'.txt')
        out=src/(name+'.mrs')
        with seed.open('x',encoding='utf-8',newline='\n') as f:f.write(value+'\n')
        assert not out.exists()
        r=sp.run([core,'convert-ruleset',kind,'text',seed,out],executable=core,stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.PIPE,
                 cwd=check,env=gate.env,timeout=15,creationflags=sp.CREATE_NO_WINDOW)
        assert r.returncode==0 and out.exists(),(kind,'file generation',r.returncode)
        data=plain_file(out).read_bytes()
        assert data[:4]==b'\x28\xb5\x2f\xfd' and 8<len(data)<4096
        guard()
        return out
    ip=convert('ipcidr','地址 范围','127.0.0.1/32')
    domain=convert('domain','域名 示例','leaf.example')
    corrupt=src/'bad.mrs'
    corrupt.write_bytes(b"not a compressed file")
    short=src/'cut.mrs'
    short.write_bytes(domain.read_bytes()[:8])
    wrong=src/'unsupported.yaml'
    a=copy.deepcopy(remote)
    a['rule-providers']['R'].update(format='mrs')
    cfg=src/'remote.yaml'
    save(cfg,a)
    b=copy.deepcopy(a)
    # Rules precede nodes. Both paths are deliberately absent. The first
    # and third MRS entries are local, separated by one HTTP rule slot.
    b['rule-providers']={
      'Domains':dict(type='file',format='mrs',behavior='domain',path='missing-read-1.mrs'),
      'R':a['rule-providers']['R'],
      'More':dict(type='file',format='mrs',behavior='ipcidr',path='missing-read-2.mrs')}
    b={'rule-providers':b.pop('rule-providers'),**b}
    b['rules'].insert(0,'RULE-SET,Domains,REJECT')
    mixed=src/'mixed.yaml'
    save(mixed,b)
    unsupported=copy.deepcopy(a)
    unsupported['rule-providers']['R']['behavior']='classical'
    save(wrong,unsupported)
    plain=src/'plain.yaml'
    save(plain,remote)
    regular=src/'regular.yaml'
    local=copy.deepcopy(b)
    local['rule-providers']['R'].update(type='file',path='missing-read-3.mrs')
    local['rule-providers']['R'].pop('url')
    save(regular,local)
    invalid=src/'badpath.yaml'
    local['rule-providers']['R']['path']='../missing-read-4.mrs'
    save(invalid,local)
    library=src/'library-016.dat'
    meta=dict(port=12345,profiles=[dict(name='OfflineSet',yaml=json.dumps(a),updated=1)],
              selected=1,exe=r'C:\never-print.exe',dark=True,hide_on_close=True,use_bundle=False)
    library.write_bytes(protect(meta).removeprefix(b'RiverBackup\x01\r\n'))
    existing={p:sha(p)for p in src.iterdir()}
    # No configuration can opt into reading MRS paths implicitly.
    check_args('implicit','--check-import',mixed,error=2)
    for key,base,files in [
      ('missing',cfg,[nodes]),('extra',cfg,[nodes,ip,ip]),
      ('node',cfg,[domain,ip]),('type',wrong,[nodes,ip]),
      ('declaration',plain,[nodes,ip]),('magic',cfg,[nodes,corrupt]),
      ('cut',cfg,[nodes,short]),('mismatch',cfg,[nodes,domain]),
      ('mixedOrder',mixed,[nodes,ip,domain,ip]),('absentLocal',mixed,[nodes,ip]),
      ('unsupportedPath',invalid,[nodes,domain,ip,ip])]:
        check_args(key,'--check-offline',base,*files,error=2)
    destination=check/'failed.riverbak'
    check_args('atomic','--prepare-offline',cfg,destination,nodes,short,error=2)
    assert not destination.exists()
    check_args('allLocal','--check-offline',regular,nodes,domain,ip,ip)
    guard()
    expect_mixed=copy.deepcopy(expected)
    expect_mixed['rule-providers'].update(
        Domains=dict(type='inline',behavior='domain',payload=['leaf.example']),
        More=dict(type='inline',behavior='ipcidr',payload=['127.0.0.1/32']))
    expect_mixed['rules']=b['rules']
    cases=[]
    for name,first,base,files,want in [('provider','offline',cfg,[nodes,ip],expected),
                ('mixed','offline',mixed,[nodes,domain,ip,ip],expect_mixed),
                ('catalog','library-offline',library,[nodes,ip],expected)]:
        bak=check/(name+'.riverbak')
        check_args(name+'.check','--check-'+first,base,*files)
        check_args(name+'.prepare','--prepare-'+first,base,bak,*files)
        assert sha(bak) and not any(x in bak.read_bytes()for x in (b'never-fetch',b'127.0.0.1',b'leaf.example'))
        cases.append((name,bak,want))
        guard()
    assert existing=={p:sha(p)for p in src.iterdir()}
    assert all(not list(d.iterdir())for d in (check/'empty-environment').iterdir()if d.name not in ['TMP','TEMP'])
    return cases,gate.codes
