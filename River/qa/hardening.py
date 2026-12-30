"""Read-only release checks for our two Windows x64 builds. Never load the image."""
import struct
import xml.etree.ElementTree as ET

def inspect_image(image, *, desktop):
    assert __debug__
    def u16(n): return struct.unpack_from("<H",image,n)[0]
    def u32(n): return struct.unpack_from("<I",image,n)[0]
    def u64(n): return struct.unpack_from("<Q",image,n)[0]
    base=u32(60)
    assert image[:2]==b'MZ' and image[base:base+4]==b'PE\0\0'
    assert u16(base+4)==0x8664
    op=base+24
    assert u16(op)==0x20b and u32(op+108)>=11
    flags=u16(op+70)
    assert flags&0x4160==0x4160, "CFG / NX / ASLR / high-entropy flags missing"
    st=op+u16(base+20)
    ranges=[(u32(p+12),u32(p+16),u32(p+20)) for p in range(st,st+40*u16(base+6),40)]
    def ptr(rva):
        loc,=[start+rva-va for va,size,start in ranges if va<=rva<va+size]
        assert 0<loc<len(image)
        return loc
    def table(entry):
        return ptr(u32(op+112+8*entry))
    lc=table(10)
    assert u32(lc)>=148
    assert u16(lc+78)==0x800, "initial imports must use System32"
    assert u32(lc+144)&0x500==0x500 and u64(lc+128)>0 and u64(lc+136)>0, "missing CF instrumentation/table"
    assert u64(lc+112) or u64(lc+120)
    # Decode RT_MANIFEST / CREATEPROCESS_MANIFEST_RESOURCE_ID / language.
    root=table(2)
    def entries(node):
        ids=u16(node+12)
        return {u32(node+16+8*i):u32(node+20+8*i) for i in range(ids,ids+u16(node+14))}
    node=root
    for num in (24,1):
        offset=entries(node)[num]
        assert offset&0x80000000
        node=root+(offset&0x7fffffff)
    raw,=entries(node).values()
    assert not raw&0x80000000
    pos=ptr(u32(root+raw))
    man=ET.fromstring(image[pos:pos+u32(root+raw+4)].rstrip(b'\x00'))
    rel,=man.findall(".//{*}requestedExecutionLevel")
    assert rel.get("level")=='asInvoker' and rel.get('uiAccess')=='false'
    assert man.findtext(".//{*}longPathAware")=='true'
    # Resolve actual imported symbols rather than testing for mere string presence.
    imports=set()
    dlls=set()
    p=table(1)
    while u32(p+12):
        name=ptr(u32(p+12))
        dlls.add(image[name:image.index(0,name)].lower())
        tab=ptr(u32(p) or u32(p+16))
        while u64(tab):
            v=u64(tab)
            if not (v>>63):
                start=ptr(v)+2
                imports.add(image[start:image.index(0,start)])
            tab+=8
        p+=20
    assert b'SetDefaultDllDirectories' in imports
    assert b'chakra.dll' not in dlls
    if desktop:
        assert b'chakra.dll' not in image.lower()
        assert 'chakra.dll'.encode('utf-16-le') not in image.lower()
        assert {b'CreateServiceW',b'ChangeServiceConfigW',b'ChangeServiceConfig2W'}.isdisjoint(imports)
        assert b'runas\0' not in image.lower() and 'runas\0'.encode('utf-16-le') not in image.lower()
    return dict(cfg=True,cfg_entries=u64(lc+136),load_flags=hex(u16(lc+78)),dll_policy=True,
                manifest='asInvoker',uiAccess=False,longPath=True,
                embedded_certificate_entry=bool(u32(op+112+8*4)),imports=len(imports))
