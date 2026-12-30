"""Synthetic dispatch from the stable 0.1.6 release checks, with an injected runner."""


def exercise(root, app, run, h):
    run('runtime',app,['--check-runtime'])
    for name,text,code in [
        ('local','proxies: [{name: a, type: http, server: 127.0.0.1, port: 33031}]',0),
        ('remote','rules: ["MATCH,REJECT"]\nrule-providers: {p: {type: http, url: https://never-print.invalid/secret, behavior: domain}}',3),
        ('missingref','rules: ["MATCH,REJECT"]\nrule-providers: {p: {type: file, path: ../never-print.yml, behavior: domain}}',2),
        ('invalid','proxies: [never-print-',2),
        ('literalPassword',"proxies: [{name: 'file:线路', type: http, server: 127.0.0.1, port: 33031, username: 'file:u', password: 'file:never-print'}]",0),
        ('labelMember',"proxies: [{name: 'file:线路', type: http, server: 127.0.0.1, port: 33031}]\nproxy-groups: [{name: 'file:选择', type: select, proxies: ['file:线路']}]",0),
        ('dnsFile',"rules: ['MATCH,DIRECT']\ndns: {nameserver: ['file:never-print']}",2),
        ('nestedKey',"proxies: [{name: a, type: http, tls: {ca: 'C:/never-print.key'}}]",2),
        ('badKey',"proxies: [{name: a, type: http, !tag headers: 1}]",2),
        ('credential','proxies: [{name: a, type: ssh, private-key: C:/never-print.key}]',2)
    ]:
        path=root/(name+'-本地.yaml')
        path.write_text(text,encoding='utf-8')
        run(name,app,['--check-profile',path],code)
    run('mixed',app,['--check-runtime','invalid'],2)
    run('missingfile',app,['--check-profile'],2)
    run('conflict',app,['--check-profile','--check-runtime'],2)
    run('bad_import',app,['--check-import','--check-profile'],2)
    folder=root/'本地引用'
    folder.mkdir()
    (folder/'nodes.yml').write_text('proxies: [{name: sample, type: http, server: 127.0.0.1, port: 32100}]',encoding='utf8')
    (folder/'site.txt').write_text("DOMAIN,example.invalid\nDOMAIN-SUFFIX,never-print.invalid\n",encoding='utf8')
    import base64
    link='anytls://never-print%40demo@server.invalid:443?sni=example.invalid&fp=chrome#any-demo'
    for name,data,code in [
        ('anytls',link,0),
        ('b64',base64.b64encode(link.encode()).decode(),0),
        ('invalidnode','anytls://never-print@fake.invalid',2),
        ('badlist',link+'\nno-such://never-print',2),
    ]:
        file=folder/(name+'.txt')
        file.write_text(data,encoding='utf8')
        run(name,app,['--check-import',file],code)
    rules='rules: ["RULE-SET,r,REJECT","MATCH,DIRECT"]\n'
    base='proxy-providers: {pp: {type: file, path: nodes.yml}}\nrule-providers: {r: {type: file, path: site.txt, behavior: classical, format: text}}\n'+rules
    for name,data,code in [
        ('provider',base,0),
        ('traversal',base.replace('site.txt','../never-print.txt'),2),
        ('missing',base.replace('site.txt','never-print.txt'),2),
        ('unsupported',base.replace('format: text','format: mrs'),2),
        ('oversize','x'*(8*1024*1024+1),2),
        ('provider_remote','rule-providers: {r: {type: http, url: https://never-print.invalid/x, behavior: domain}}\n'+rules,3),
    ]:
        p=folder/(name+'.yaml')
        p.write_text(data,encoding='utf8')
        run(name,app,['--check-import',p],code)
    run('no_implicit_read',app,['--check-profile',folder/'provider.yaml'],2)
    multi=folder/'双提供者.yaml'
    multi.write_text("proxy-providers: {pp: {type: http, url: https://never-print.invalid/node, path: C:/never-print.yaml, header: {Authorization: [never-print]}}}\nrule-providers: {r: {type: http, behavior: classical, url: https://never-print.invalid/rules}}\n"+rules,encoding="utf8")
    nodefile=folder/'nodes.yml'
    rulefile=folder/'site.txt'
    rawrules=folder/'规则.yml'
    rawrules.write_text('payload: ["DOMAIN,example.invalid"]',encoding='utf8')
    invalid_nodes=folder/'不合格节点.yaml'
    invalid_nodes.write_text('proxies: [{name: A, type: hysteria2, ca: C:/never-print.key}]',encoding='utf8')
    sentinel={p:h(p) for p in folder.glob('*') if p.is_file()}
    for key,args,code in [
        ('offlineText',[multi,nodefile,rulefile],0),
        ('offlineRelative',[p.relative_to(root) for p in (multi,nodefile,rawrules)],0),
        ('offlineMixedPaths',[multi,nodefile.relative_to(root),rulefile],0),
        ('offlineParent',[multi,nodefile,folder/'..'/folder.name/rulefile.name],2),
        ('offlineYaml',[multi,nodefile,rawrules],0),
        ('offlineRef',[folder/'provider.yaml'],0),
        ('offlineMissing',[multi,nodefile],2),
        ('offlineExtra',[multi,nodefile,rulefile,rawrules],2),
        ('offlineOrder',[multi,rulefile,nodefile],2),
        ('offlineSecret',[multi,invalid_nodes,rulefile],2),
        ('offlineInvalid',[multi,nodefile,folder/'never-print.mrs'],2),
        ('offlineMixed',[multi,'--check-runtime'],2),
        ('offlineAbsent',[multi,nodefile,folder/'never-print.txt'],2)]:
        run(key,app,['--check-offline',*args],code)
    assert sentinel=={p:h(p) for p in folder.glob('*') if p.is_file()}
    from fixtures.check_migration import exercise
    exercise(root,app,run,h)
    from fixtures.check_backup import exercise as exercise_backup
    exercise_backup(root,app,run,h)
    from fixtures.prepare_backup import exercise as convert
    convert(root,app,run,h)
    from fixtures.check_library import exercise as check_library
    check_library(root,app,run,h)
    from fixtures.check_preferences import exercise as check_preferences
    check_preferences(root,app,run,h)
    from fixtures.prepare_local import exercise as prepare_local
    prepare_local(root,app,run,h,multi,nodefile,rulefile,invalid_nodes)
