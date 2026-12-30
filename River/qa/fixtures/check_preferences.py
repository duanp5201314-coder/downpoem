"""Explicit settings file, strict types, no raw input or side effects."""
def exercise(root,app,run,sha):
    directory=root/'外观与端口'
    directory.mkdir()
    private='never-print'
    hidden=f'enable_auto_launch: true\nenable_tun_mode: true\nsecret: {private}\nproxy: "http://{private}.invalid/"\n'
    fixtures=[
        ('light','theme_mode: light\n',0,True,False),
        ('dark','\ufefftheme_mode: dark\nverge_mixed_port: 1024\n',0,True,True),
        ('port','verge_mixed_port: 65535\n',0,False,True),
        ('system','theme_mode: system\n',0,True,False),
        ('systemPort','theme_mode: system\nverge_mixed_port: 7897\n',0,True,True),
        ('skip','theme_mode: null\nverge_mixed_port: null\n',3),
        ('ignored','',3),
        ('nested','nested: {theme_mode: dark, verge_mixed_port: 7897}\n',3),
        ('merge','<<: {theme_mode: dark, verge_mixed_port: 7897}\n',3),
        ('unknown','theme_mode: never-print\n',2),
        ('notString','theme_mode: true\n',2),
        ('notMap','[light, 7890]\n',2),
        ('duplicate','theme_mode: dark\ntheme_mode: light\n',2),
        ('dupPort','verge_mixed_port: 7897\nverge_mixed_port: 7898\n',2),
        ('low','verge_mixed_port: 1023\n',2),
        ('negative','verge_mixed_port: -1\n',2),
        ('high','verge_mixed_port: 65536\n',2),
        ('float','verge_mixed_port: 7897.0\n',2),
        ('quoted',"verge_mixed_port: '7897'\n",2),
        ('many','theme_mode: dark\n---\ntheme_mode: light\n',2),
        ('large','theme_mode: dark\n#'+'x'*(512*1024)+'\n',2),
        ('max','theme_mode: light\n#',0,True,False),
        ('encoding',b'\xff\xfe\x7f\x00',2),
        ('filename','theme_mode: light\n',2)
    ]
    for key,body,expected,*view in fixtures:
        folder=directory/key
        folder.mkdir()
        path=folder/('other.yaml' if key=='filename' else 'VERGE.YML' if key=='port' else 'verge.yaml')
        if key=='max':body=body.ljust(512*1024,'x')
        elif isinstance(body,str) and key!='notMap':body+=hidden
        path.write_bytes(body.encode('utf8') if isinstance(body,str)else body)
        before=sha(path)
        out=run('prefs_'+key,app,['--check-preferences',path],expected)
        assert sha(path)==before and list(folder.iterdir())==[path] and private not in out
        if view:
            a,b=view
            assert ('外观 可用' if a else '外观 跳过')in out
            assert ('混合端口 可用' if b else '混合端口 跳过')in out
    run('prefs_none',app,['--check-preferences'],2)
    run('prefs_mixed',app,['--check-preferences',directory/'dark'/'verge.yaml','--check-runtime'],2)
    run('prefs_flag',app,['--check-preferences','--check-runtime'],2)
