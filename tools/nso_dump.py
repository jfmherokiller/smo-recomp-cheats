#!/usr/bin/env python3
"""Decompress a Switch NSO into a flat memory image and dump its dynamic symbols.

Usage:
    uv run --with lz4 tools/nso_dump.py <exefs/main> <outdir>

Writes:
    <outdir>/main.bin   flat image (text at 0, rodata/data at their memory offsets)
    <outdir>/syms.tsv   offset<TAB>size<TAB>mangled<TAB>demangled  (FUNC symbols, sorted)
    <outdir>/info.txt   build id + segment layout

Offsets are relative to the module base (= .text start). That is the same convention as
Atmosphere "main+" cheats and pchtxt files with `@flag offset_shift 0x100`.
"""
import struct, subprocess, sys, os
import lz4.block

def main(path, outdir):
    d = open(path, 'rb').read()
    assert d[:4] == b'NSO0', 'not an NSO'
    flags = struct.unpack_from('<I', d, 0xC)[0]
    segs = []
    for i in range(3):
        foff, moff, msize = struct.unpack_from('<III', d, 0x10 + i * 0x10)
        csize = struct.unpack_from('<I', d, 0x60 + i * 4)[0]
        segs.append((foff, moff, msize, csize))
    bss = struct.unpack_from('<I', d, 0x3C)[0]
    build_id = d[0x40:0x60].hex().upper()
    end = segs[2][1] + segs[2][2] + bss
    img = bytearray(end)
    for i, (foff, moff, msize, csize) in enumerate(segs):
        raw = d[foff:foff + csize]
        if flags & (1 << i):
            raw = lz4.block.decompress(raw, uncompressed_size=msize)
        img[moff:moff + msize] = raw
    os.makedirs(outdir, exist_ok=True)
    open(os.path.join(outdir, 'main.bin'), 'wb').write(img)

    # MOD0 -> dynamic section
    mod0 = struct.unpack_from('<I', img, 4)[0]
    assert img[mod0:mod0 + 4] == b'MOD0'
    dyn = mod0 + struct.unpack_from('<i', img, mod0 + 4)[0]
    tags = {}
    p = dyn
    while True:
        tag, val = struct.unpack_from('<qQ', img, p); p += 16
        if tag == 0:
            break
        tags.setdefault(tag, val)
    symtab, strtab, syment = tags[6], tags[5], tags.get(11, 24)
    # DT_HASH gives nchain = symbol count; otherwise stop at strtab
    if 4 in tags:
        nsym = struct.unpack_from('<I', img, tags[4] + 4)[0]
    else:
        nsym = (strtab - symtab) // syment
    syms = []
    for i in range(nsym):
        name, info, other, shndx, value, size = struct.unpack_from('<IBBHQQ', img, symtab + i * syment)
        if (info & 0xF) == 2 and value:  # STT_FUNC
            e = img.index(b'\0', strtab + name)
            syms.append((value, size, img[strtab + name:e].decode('latin1')))
    syms.sort()
    names = '\n'.join(s[2] for s in syms)
    dem = subprocess.run(['c++filt'], input=names, capture_output=True, text=True).stdout.split('\n')
    with open(os.path.join(outdir, 'syms.tsv'), 'w') as f:
        for (v, sz, n), dn in zip(syms, dem):
            f.write(f'{v:08X}\t{sz:X}\t{n}\t{dn}\n')
    with open(os.path.join(outdir, 'info.txt'), 'w') as f:
        f.write(f'build_id {build_id}\n')
        for n, (foff, moff, msize, csize) in zip(('text', 'rodata', 'data'), segs):
            f.write(f'{n} mem 0x{moff:X} size 0x{msize:X}\n')
        f.write(f'bss 0x{bss:X}\nfunc_syms {len(syms)}\n')
    print(open(os.path.join(outdir, 'info.txt')).read())

if __name__ == '__main__':
    main(*sys.argv[1:3])
