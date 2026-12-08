import struct, sys

def parse(path):
    data = open(path, 'rb').read()
    e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
    assert data[e_lfanew:e_lfanew+4] == b'PE\0\0'
    coff = e_lfanew + 4
    nsect = struct.unpack_from('<H', data, coff+2)[0]
    opt_size = struct.unpack_from('<H', data, coff+16)[0]
    opt = coff + 20
    magic = struct.unpack_from('<H', data, opt)[0]
    pe32plus = magic == 0x20b
    dd = opt + (112 if pe32plus else 96)
    # import dir = entry 1
    imp_rva = struct.unpack_from('<I', data, dd+8)[0]
    # section headers
    sect = opt + opt_size
    secs = []
    for i in range(nsect):
        s = sect + i*40
        name = data[s:s+8].rstrip(b'\0').decode('latin1')
        vsize = struct.unpack_from('<I', data, s+8)[0]
        vaddr = struct.unpack_from('<I', data, s+12)[0]
        rsize = struct.unpack_from('<I', data, s+16)[0]
        raddr = struct.unpack_from('<I', data, s+20)[0]
        secs.append((name, vaddr, vsize, raddr, rsize))
    def rva2off(rva):
        for name, vaddr, vsize, raddr, rsize in secs:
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
        if nameRva == 0:
            break
        dll = cstr(rva2off(nameRva))
        # walk thunks
        thunk_rva = oft if oft else ft
        toff = rva2off(thunk_rva)
        funcs = []
        sz = 8 if pe32plus else 4
        while True:
            val = struct.unpack_from('<Q' if pe32plus else '<I', data, toff)[0]
            if val == 0:
                break
            if val & (1 << (63 if pe32plus else 31)):
                funcs.append(('#%d' % (val & 0xffff)))
            else:
                funcs.append(cstr(rva2off((val & 0x7fffffff) + 2)))
            toff += sz
        result[dll] = funcs
        off += 20
    return result

imports = parse(sys.argv[1])
for dll in sorted(imports):
    print(dll, len(imports[dll]))
