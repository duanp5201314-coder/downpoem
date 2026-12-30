"""Read-only pre/postconditions for the optional, loopback-only integration run.

For the already-running River installation on this host. No service controls,
settings writes, process control or network requests. No stored PIDs or paths.
"""
import ctypes as c
from ctypes import wintypes as w
import os
import winreg

if not __debug__ or os.name != 'nt' or c.windll.shell32.IsUserAnAdmin():
    raise RuntimeError('Requires a normal, non-optimized Windows process')

kernel = c.WinDLL('kernel32', use_last_error=True)
security = c.WinDLL('advapi32', use_last_error=True)
network = c.WinDLL('iphlpapi', use_last_error=True)
u64 = c.c_uint64
u32 = w.DWORD


def function(module, name, result, *arguments):
    f = getattr(module, name)
    f.restype, f.argtypes = result, arguments
    return f


class Entry(c.Structure):
    _fields_ = [('size', u32), ('usage', u32), ('pid', u32), ('heap', c.c_size_t),
                ('module', u32), ('threads', u32), ('parent', u32), ('priority', w.LONG),
                ('flags', u32), ('name', c.c_wchar * 260)]


class Interface(c.Structure):
    _fields_ = [('luid', u64), ('idx', u32), ('guid', c.c_byte * 16),
                ('alias', c.c_wchar * 257), ('desc', c.c_wchar * 257),
                ('length', u32), ('addresses', c.c_byte * 64),
                ('mtu', u32), ('types', u32 * 6), ('flags', c.c_byte),
                ('oper', u32), ('admin', u32), ('media', u32),
                ('network', c.c_byte * 16), ('kind', u32)]
    _fields_ += [(s, u64) for s in ('txSpeed rxSpeed rx rxu rxn inDrop inErr unknown '
                                   'rxuo rxmo rxbo tx txu txn outDrop outErr txuo txmo txbo qlen').split()]


snapshot = function(kernel, 'CreateToolhelp32Snapshot', w.HANDLE, u32, u32)
first = function(kernel, 'Process32FirstW', w.BOOL, w.HANDLE, c.POINTER(Entry))
advance = function(kernel, 'Process32NextW', w.BOOL, w.HANDLE, c.POINTER(Entry))
close = function(kernel, 'CloseHandle', w.BOOL, w.HANDLE)
open_pid = function(kernel, 'OpenProcess', w.HANDLE, u32, w.BOOL, u32)
get_token = function(security, 'OpenProcessToken', w.BOOL, w.HANDLE, u32, c.POINTER(w.HANDLE))
token_info = function(security, 'GetTokenInformation', w.BOOL, w.HANDLE, c.c_int, c.c_void_p, u32, c.POINTER(u32))
alias = function(network, 'ConvertInterfaceAliasToLuid', u32, w.LPCWSTR, c.POINTER(u64))
get_row = function(network, 'GetIfEntry2', u32, c.POINTER(Interface))
best = function(network, 'GetBestInterface', u32, u32, c.POINTER(u32))
table = function(network, 'GetIfTable2', u32, c.POINTER(c.c_void_p))
release = function(network, 'FreeMibTable', None, c.c_void_p)


class Rows(c.Structure):
    _fields_ = [('length', u32), ('first', Interface)]


def standby(pid, parent, river_parent, parents):
    """Read-only, explicitly opted-in check of a pre-existing Verge helper.

    An extra core, Verge GUI or any child of the helper always fails the guard.
    The helper is a distinct service process, never part of a River total.
    """
    assert parent == river_parent and pid not in parents, 'Unexpected helper process tree'
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r'SYSTEM\CurrentControlSet\Services\clash_verge_service') as k:
        for key, expected in [('Type',16),('Start',2),('ObjectName','LocalSystem'),
                              ('ImagePath',r'C:\ProgramData\clash-verge-service\bin\clash-verge-service.exe')]:
            assert winreg.QueryValueEx(k,key)[0] == expected, 'Unexpected helper registration'
    connect = function(security, 'OpenSCManagerW', w.HANDLE, w.LPCWSTR, w.LPCWSTR, u32)
    get_service = function(security, 'OpenServiceW', w.HANDLE, w.HANDLE, w.LPCWSTR, u32)
    query = function(security, 'QueryServiceStatusEx', w.BOOL, w.HANDLE, u32, c.c_void_p, u32, c.POINTER(u32))
    finish = function(security, 'CloseServiceHandle', w.BOOL, w.HANDLE)
    scm = connect(None,None,1)  # SC_MANAGER_CONNECT
    assert scm
    try:
        service = get_service(scm,'clash_verge_service',4)  # SERVICE_QUERY_STATUS
        assert service
        try:
            fields, needed = (u32*9)(), u32()
            assert query(service,0,fields,c.sizeof(fields),c.byref(needed))
            assert (fields[0],fields[1],fields[7]) == (16,4,pid), 'Standby service identity changed'
        finally:
            finish(service)
    finally:
        finish(scm)


def roles():
    handle = snapshot(2, 0)  # TH32CS_SNAPPROCESS
    assert handle and handle != w.HANDLE(-1).value
    known = {'river.exe': 'river', 'rivertun.exe': 'tun_svc',
             'clash-verge.exe': 'original', 'clash-verge-service.exe': 'service',
             'verge-mihomo.exe': 'core', 'verge-mihomo-alpha.exe': 'core', 'mihomo.exe': 'core'}
    selected = {}
    parents = set()
    try:
        e = Entry()
        e.size = c.sizeof(e)
        assert first(handle, c.byref(e))
        while True:
            role = known.get(e.name.lower())
            parents.add(e.parent)
            if role:
                assert role not in selected, 'Extra client, service or core'
                selected[role] = e.pid, e.parent
            if not advance(handle, c.byref(e)):
                assert c.get_last_error() == 18  # ERROR_NO_MORE_FILES
                break
    finally:
        close(handle)
    required = {'river', 'tun_svc', 'core'}
    if os.environ.get('RIVER_GUARD_STANDBY') == '1':
        required.add('service')
    assert set(selected) == required, 'Unexpected River or Verge processes'
    if 'service' in required:
        standby(*selected['service'],selected['tun_svc'][1],parents)
    assert selected['core'][1] == selected['tun_svc'][0], 'Unexpected core owner'
    process = open_pid(0x1000, False, selected['river'][0])  # query limited information
    assert process
    try:
        token = w.HANDLE()
        assert get_token(process, 8, c.byref(token))
        try:
            flag, length = u32(), u32()
            assert token_info(token, 20, c.byref(flag), 4, c.byref(length))
            assert length.value == 4 and flag.value == 0, 'Elevated client'
        finally:
            close(token)
    finally:
        close(process)
    return {v[0]: ('new_kernel' if k == 'core' else k) for k, v in selected.items()}


def read_adapter(name):
    luid = u64()
    result = alias(name, c.byref(luid))
    if name == 'Meta' and result:
        # This host also returns ERROR_INVALID_PARAMETER for absent names.
        # Require an independent, successful enumeration before assuming absence.
        data = c.c_void_p()
        assert table(c.byref(data)) == 0 and data.value
        try:
            count = u32.from_address(data.value).value
            assert 0 < count <= 65536
            rows = (Interface * count).from_address(data.value + Rows.first.offset)
            assert any(r.alias == 'River' and r.oper == 1 for r in rows)
            assert not any(r.alias.casefold() == name.casefold() for r in rows)
        finally:
            release(data)
        return None
    assert result == 0, 'Adapter state unavailable'
    row = Interface()
    row.luid = luid.value
    assert get_row(c.byref(row)) == 0 and row.luid == luid.value and row.alias == name
    return row


def state(*, split=False):
    ids = roles()
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                        r'Software\Microsoft\Windows\CurrentVersion\Internet Settings') as k:
        assert winreg.QueryValueEx(k, 'ProxyEnable')[0] == 0
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Services\RiverTun') as k:
        for name, expected in [('ImagePath', r'"C:\Program Files\RiverTun\RiverTun.exe" --tun-service'),
                               ('ObjectName', 'LocalSystem'), ('Type', 16), ('Start', 3),
                               ('Environment', ['GOMAXPROCS=4'])]:
            value, kind = winreg.QueryValueEx(k, name)
            assert value == expected and (name != 'Environment' or kind == winreg.REG_MULTI_SZ), 'Unexpected registration'
    row = read_adapter('River')
    other = read_adapter('Meta')
    assert row.oper == row.admin == 1 and (other is None or other.oper != 1)
    index = u32()
    # Query local routing tables only. No packet is sent.
    assert best(0x01010101, c.byref(index)) == 0 and index.value == row.idx
    if split:
        return ids, row.luid, row.idx, row.mtu, row.inErr, row.outErr, row.inDrop, row.outDrop
    return ids, row.luid, row.inErr + row.outErr, row.inDrop + row.outDrop


if __name__ == '__main__':
    state()
    print('River guard OK')
