import struct, sys, os, glob

def parse_imports(path):
    data = open(path, 'rb').read()
    e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
    coff = e_lfanew + 4
    nsect = struct.unpack_from('<H', data, coff+2)[0]
    opt_size = struct.unpack_from('<H', data, coff+16)[0]
    opt = coff + 20
    magic = struct.unpack_from('<H', data, opt)[0]
    pe32plus = magic == 0x20b
    dd = opt + (112 if pe32plus else 96)
    imp_rva = struct.unpack_from('<I', data, dd+8)[0]
    sect = opt + opt_size
    secs = []
    for i in range(nsect):
        s = sect + i*40
        vsize = struct.unpack_from('<I', data, s+8)[0]
        vaddr = struct.unpack_from('<I', data, s+12)[0]
        rsize = struct.unpack_from('<I', data, s+16)[0]
        raddr = struct.unpack_from('<I', data, s+20)[0]
        secs.append((vaddr, vsize, raddr, rsize))
    def rva2off(rva):
        for vaddr, vsize, raddr, rsize in secs:
            if vaddr <= rva < vaddr + max(vsize, rsize):
                return raddr + (rva - vaddr)
        return None
    def cstr(off):
        end = data.index(b'\0', off)
        return data[off:end].decode('latin1')
    result = {}
    off = rva2off(imp_rva)
    while True:
        entry = data[off:off+20]
        if len(entry) < 20 or entry == b'\0'*20:
            break
        oft, tds, fc, nameRva, ft = struct.unpack('<IIIII', entry)
        if nameRva == 0: break
        dll = cstr(rva2off(nameRva))
        thunk_rva = oft if oft else ft
        toff = rva2off(thunk_rva)
        funcs = []
        sz = 8 if pe32plus else 4
        while True:
            val = struct.unpack_from('<Q' if pe32plus else '<I', data, toff)[0]
            if val == 0: break
            if val & (1 << (63 if pe32plus else 31)):
                funcs.append(('ord', val & 0xffff))
            else:
                funcs.append(('name', cstr(rva2off((val & 0x7fffffff) + 2))))
            toff += sz
        result.setdefault(dll, []).extend(funcs)
        off += 20
    return result

def exports_of(path):
    data = open(path, 'rb').read()
    e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
    coff = e_lfanew + 4
    nsect = struct.unpack_from('<H', data, coff+2)[0]
    opt_size = struct.unpack_from('<H', data, coff+16)[0]
    opt = coff + 20
    magic = struct.unpack_from('<H', data, opt)[0]
    pe32plus = magic == 0x20b
    dd = opt + (112 if pe32plus else 96)
    exp_rva = struct.unpack_from('<I', data, dd)[0]
    if exp_rva == 0:
        return set(), set()
    sect = opt + opt_size
    secs = []
    for i in range(nsect):
        s = sect + i*40
        vsize = struct.unpack_from('<I', data, s+8)[0]
        vaddr = struct.unpack_from('<I', data, s+12)[0]
        rsize = struct.unpack_from('<I', data, s+16)[0]
        raddr = struct.unpack_from('<I', data, s+20)[0]
        secs.append((vaddr, vsize, raddr, rsize))
    def rva2off(rva):
        for vaddr, vsize, raddr, rsize in secs:
            if vaddr <= rva < vaddr + max(vsize, rsize):
                return raddr + (rva - vaddr)
        return None
    eoff = rva2off(exp_rva)
    # IMAGE_EXPORT_DIRECTORY
    (characteristics, tstamp, maj, minr, nameRva, base, nfuncs, nnames, addrFuncs, addrNames, addrOrds) = struct.unpack_from('<IIHHIIIIIII', data, eoff)
    names = set()
    noff = rva2off(addrNames)
    for i in range(nnames):
        nameRva = struct.unpack_from('<I', data, noff + i*4)[0]
        o = rva2off(nameRva)
        end = data.index(b'\0', o)
        names.add(data[o:end].decode('latin1'))
    ords = set()
    ooff = rva2off(addrOrds)
    for i in range(nnames):
        ords.add(struct.unpack_from('<H', data, ooff + i*2)[0] + base)
    return names, ords

sysdir = r'C:\Windows\System32'
imports = parse_imports(sys.argv[1])
missing = []
for dll, funcs in sorted(imports.items()):
    # locate dll
    p = os.path.join(sysdir, dll)
    if not os.path.exists(p):
        # case-insensitive
        cand = glob.glob(os.path.join(sysdir, dll))
        if not cand:
            lo = os.path.join(sysdir, dll.lower())
            p = lo if os.path.exists(lo) else None
        else:
            p = cand[0]
    if not p or not os.path.exists(p):
        missing.append((dll, 'DLL-NOT-FOUND', ''))
        continue
    try:
        names, ords = exports_of(p)
    except Exception as e:
        missing.append((dll, 'PARSE-ERR', str(e)))
        continue
    for kind, fn in funcs:
        if kind == 'name':
            if fn not in names:
                missing.append((dll, fn, ''))
        else:
            if fn not in ords:
                missing.append((dll, 'ord#%d' % fn, ''))

if not missing:
    print('ALL IMPORTS RESOLVE ON THIS SYSTEM')
else:
    for dll, fn, extra in missing:
        print(f'MISSING {dll} :: {fn} {extra}')
