"""Synthetic offline test data for the explicit backup inspection command."""
def exercise(root,app,run,sha):
    simple='proxies: [{name: Demo, type: http, server: 127.0.0.1, port: 33031}]\nproxy-groups: [{type: select, name: Pick, proxies: [Demo, DIRECT]}]\nrules: ["MATCH,Pick"]\n'
    link="  - {uid: R, type: remote, file: R.yaml, name: never-print, url: 'https://never-print.invalid/get', selected: [{name: Pick, now: Demo}], option: {script: JS}}\n"
    script="  - {uid: JS, type: script, file: old.js}\n"
    local="  - {uid: L, type: local, file: Local.YAML, name: '旧配置'}\n"
    file_yaml='proxy-providers: {pp: {type: file, path: dep.yml}}\nrules: ["MATCH,DIRECT"]\n'
    web='rule-providers: {site: {type: http, behavior: domain, url: https://never-print.invalid/rule}}\nrules: ["MATCH,REJECT"]\n'
    settings={
        'refresh':("user_agent: 'never-print/3.1', update_interval: 90",0,1,1),
        'keepOff':("user_agent: 'never-print', update_interval: 60, allow_auto_update: false",0,1,0),
        'credential':('user_agent: "never-print\\r\\nX: secret", update_interval: 20',3,0,1),
        'unicode':("user_agent: 'never-print中文', update_interval: 10080",3,0,1),
        'large':("user_agent: '"+'x'*257+"'",3,0,0),
        'maximum':("user_agent: '"+'x'*256+"', update_interval: 15",0,1,1),
        'tooSoon':('update_interval: 14',3,0,0),
        'tooLate':('update_interval: 10081',3,0,0),
        'disabled':('update_interval: 0',0,0,0),
        'unknown':('update_interval: [never-print]',3,0,0),
        'danger':('danger_accept_invalid_certs: true',3,0,0),
        'proxy':('with_proxy: true, self_proxy: true, update_interval: 120',3,0,1),
    }
    for key,items,code in [
        *((key,link.replace('script: JS','script: JS, '+opt)+script,code) for key,(opt,code,_,_)in settings.items()),
        ('ok',link+script+local,0),
        ('relative',link+script+local,0),
        ('lostUrl',link.replace('https://','http://')+script,3),
        ('remoteProvider',link+script,3),
        ('missingJs',link,2),
        ('noJsFile',link+script.replace('old.js','missing.js'),2),
        ('badLink',link+script.replace('old.js','../old.js'),2),
        ('badName',local+link.replace('R.yaml','../R.yaml')+script,2),
        ('missingPrimary',local+link.replace('R.yaml','missing.yaml')+script,2),
        ('badYaml',link+script,2),
        ('badProvider',local,2),
        ('device',local.replace('Local.YAML','COM1.yaml'),2),
        ('double',link+script+script,2),
        ('wrongIndex',link+script,2),
        ('noEntry',script,2),
        ('onlyLocal',local,0),
        ('duplicatePrimary',local+local.replace('uid: L','uid: L2'),2),
        ('caseDuplicate',local+local.replace('uid: L','uid: L2').replace('Local.YAML','local.yaml'),2),
        ('incompatibleLink',link.replace('option: {script: JS}',"option: {script: [bad]}")+script,2),
        ('tooMany',local*257,2),
        ('all', ''.join(f"  - {{uid: L{i}, type: local, file: item{i}.yaml}}\n"for i in range(256)),0),
    ]:
        top=root/('离线备份-'+key)
        profiles=top/'profiles'
        profiles.mkdir(parents=True)
        index=top/('other.yaml' if key=='wrongIndex' else 'profiles.yaml')
        index.write_text("items:\n"+items,encoding='utf-8-sig')
        files={'R.yaml':web if key=='remoteProvider' else 'broken: [never-print' if key=='badYaml' else simple,
               'Local.YAML':file_yaml.replace('dep.yml','../dep.yml') if key=='badProvider' else file_yaml,
               'dep.yml':'proxies: [{name: FromFile, type: http, server: 127.0.0.1, port: 33030}]',
               'old.js':"throw new Error('never-print');"}
        if key=='all':files.update({f'item{i}.yaml':simple for i in range(256)})
        for name,body in files.items():(profiles/name).write_text(body,encoding='utf8')
        def stamps():return {p:sha(p)for p in top.rglob('*')if p.is_file()}
        before=stamps()
        out=run('catalog_'+key,app,['--check-migration',index.relative_to(root) if key=='relative' else index],code)
        if key in settings:
            opt,expected_code,agents,intervals=settings[key]
            assert code==expected_code
            for expected in [f'可选标识 {agents}',f'建议间隔 {intervals}',f'更新需复核 {int(code==3)}']:
                assert expected in out,(key,expected)
        if key=='all':
            for expected in ['可复制 256','未通过 0','已记节点 0','扩展草稿 0','可更新 0','TUN 格式通过 256']:
                assert expected in out,(key,expected)
        if key in ('ok','relative'):
            for expected in ['可复制 2','未通过 0','已记节点 1','扩展草稿 1','可更新 1','TUN 格式通过 2']:
                assert expected in out,(key,expected)
        assert before==stamps(),key
    run('catalog_conflict',app,['--check-migration','--check-import'],2)
    run('catalog_extra',app,['--check-migration','profiles.yaml','--check-runtime'],2)
