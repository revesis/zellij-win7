import ctypes, struct, sys

def parse_imports(path):
    data = open(path, 'rb').read()
    e = struct.unpack_from('<I', data, 0x3C)[0]
    coff = e + 4
    nsect = struct.unpack_from('<H', data, coff+2)[0]
    opt_size = struct.unpack_from('<H', data, coff+16)[0]
    opt = coff + 20
    plus = struct.unpack_from('<H', data, opt)[0] == 0x20b
    dd = opt + (112 if plus else 96)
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
    def r2o(rva):
        for va, vs, ra, rs in secs:
            if va <= rva < va + max(vs, rs):
                return ra + (rva - va)
        return None
    def cstr(o):
        end = data.index(b'\0', o)
        return data[o:end].decode('latin1')
    out = []
    off = r2o(imp_rva)
    while True:
        entry = data[off:off+20]
        if len(entry) < 20 or entry == b'\0'*20:
            break
        oft, tds, fc, nameRva, ft = struct.unpack('<IIIII', entry)
        if nameRva == 0:
            break
        dll = cstr(r2o(nameRva))
        toff = r2o(oft if oft else ft)
        sz = 8 if plus else 4
        funcs = []
        while True:
            val = struct.unpack_from('<Q' if plus else '<I', data, toff)[0]
            if val == 0:
                break
            if val & (1 << (63 if plus else 31)):
                funcs.append(('#%d' % (val & 0xffff), True))
            else:
                funcs.append((cstr(r2o((val & 0x7fffffff) + 2)), False))
            toff += sz
        out.append((dll, funcs))
        off += 20
    return out

exe = sys.argv[1]
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.LoadLibraryA.restype = ctypes.c_void_p
k32.LoadLibraryA.argtypes = [ctypes.c_char_p]
k32.GetProcAddress.restype = ctypes.c_void_p
k32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]

missing = []
for dll, funcs in parse_imports(exe):
    h = k32.LoadLibraryA(dll.encode())
    if not h:
        err = ctypes.get_last_error()
        missing.append((dll, '<DLL LOAD FAILED>', err))
        continue
    for name, is_ord in funcs:
        if is_ord:
            continue
        p = k32.GetProcAddress(h, name.encode())
        if not p:
            missing.append((dll, name, ctypes.get_last_error()))

if missing:
    print('=== BROKEN IMPORTS (%d) ===' % len(missing))
    for dll, fn, err in missing:
        print(f'{dll} :: {fn} :: err={err}')
else:
    print('ALL IMPORTS RESOLVE VIA LOADER')
