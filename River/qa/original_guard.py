"""Read-only safety check for this session's existing Verge/Meta connection.
No service start rights. The River-only guard remains separate and unchanged.
"""
import ctypes as c, os, winreg
from ctypes import wintypes as win
import online_guard as g

def status(name, *, include_exit=False):
    connect=g.function(g.security,'OpenSCManagerW',win.HANDLE,win.LPCWSTR,win.LPCWSTR,g.u32)
    get=g.function(g.security,'OpenServiceW',win.HANDLE,win.HANDLE,win.LPCWSTR,g.u32)
    query=g.function(g.security,'QueryServiceStatusEx',win.BOOL,win.HANDLE,g.u32,c.c_void_p,g.u32,c.POINTER(g.u32))
    close=g.function(g.security,'CloseServiceHandle',win.BOOL,win.HANDLE)
    scm=connect(None,None,1)
    assert scm
    try:
        svc=get(scm,name,4)
        assert svc
        try:
            data, size = (g.u32*9)(),g.u32()
            assert query(svc,0,data,c.sizeof(data),c.byref(size))
            return tuple(data[i] for i in ((0,1,7,3,4) if include_exit else (0,1,7)))
        finally:
            close(svc)
    finally:
        close(scm)

def graph():
    target={'clash-verge.exe','clash-verge-service.exe','verge-mihomo.exe'}
    forbidden={'river.exe','rivertun.exe','mihomo.exe','verge-mihomo-alpha.exe'}
    selected={}
    h=g.snapshot(2,0)
    assert h and h!=win.HANDLE(-1).value
    try:
        e=g.Entry()
        e.size=c.sizeof(e)
        assert g.first(h,c.byref(e))
        while True:
            name=e.name.lower()
            assert name not in forbidden, 'Unexpected River/Mihomo process'
            if name in target:
                assert name not in selected, 'Duplicate client, service or core'
                selected[name]=(e.pid,e.parent)
            if not g.advance(h,c.byref(e)):
                assert c.get_last_error()==18
                break
    finally:
        g.close(h)
    assert selected.keys()==target
    pid=selected['clash-verge-service.exe'][0]
    assert selected['verge-mihomo.exe'][1]==pid
    assert status('clash_verge_service')==(16,4,pid)
    assert status('RiverTun')==(16,1,0)
    return tuple(sorted(selected.items()))

def state(*,split=False):
    assert __debug__ and not c.windll.shell32.IsUserAnAdmin()
    assert 'RIVER_TEST_INSTALLED_SERVICE' not in os.environ and 'RIVER_GUARD_STANDBY' not in os.environ
    ids=graph()
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,r'Software\Microsoft\Windows\CurrentVersion\Internet Settings') as k:
        assert winreg.QueryValueEx(k,'ProxyEnable')[0]==0
    p=c.c_void_p()
    assert g.table(c.byref(p))==0 and p.value
    try:
        n=g.u32.from_address(p.value).value
        assert 0<n<=65536
        rows=(g.Interface*n).from_address(p.value+g.Rows.first.offset)
        assert not any(a.alias.casefold()=='river' for a in rows)
        assert sum(a.alias=='Meta' and a.oper==a.admin==1 for a in rows)==1
    finally:
        g.release(p)
    a=g.read_adapter('Meta')
    assert a.oper==a.admin==1
    idx=g.u32()
    assert g.best(0x01010101,c.byref(idx))==0 and idx.value==a.idx
    base=ids,a.luid,a.idx,a.mtu
    return base+(a.inErr,a.outErr,a.inDrop,a.outDrop) if split else base

if __name__=='__main__':
    state()
    print('One existing Meta route; Verge owns the core; RiverTun stopped.')
