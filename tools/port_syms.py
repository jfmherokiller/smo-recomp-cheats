#!/usr/bin/env python3
"""Port function symbols from a symbolized NSO dump to a stripped one by masked byte signatures.

Usage:
    python3 tools/port_syms.py <src work dir> <dst work dir> <demangled name> [more ...]

Both dirs come from tools/nso_dump.py. The 1.0.0 main of Super Mario Odyssey has symbols;
1.4.1 is stripped. For each named function the whole 1.0.0 body becomes a signature in
which PC-relative and address immediates are wildcarded (b/bl imm26, b.cond/cbz/tbz
offsets, adr/adrp, ldr-literal, and the lo12 of add/ldr/str right after an adrp). The
signature must match exactly once in the destination .text, at a 4-byte boundary.

Matches are merged into <dst>/syms.tsv (marked "ported" in the mangled column) so the
other tools can use the names. Functions that fail (0 or >1 matches) are reported and
left out; their callers can still be found via tools/xrefs.py on the source.
"""
import os, re, struct, sys

def load_rows(work):
    p = os.path.join(work, 'syms.tsv')
    if not os.path.exists(p):
        return []
    return [l.rstrip('\n').split('\t') for l in open(p)]

def text_size(work):
    for l in open(os.path.join(work, 'info.txt')):
        if l.startswith('text'):
            return int(l.split()[-1], 16)

def mask_of(w, prev):
    if (w >> 26) in (0x05, 0x25):            # b, bl
        return 0xFC000000
    if (w & 0xFF000010) == 0x54000000:       # b.cond
        return 0xFF00001F
    if (w & 0x7E000000) == 0x34000000:       # cbz/cbnz
        return 0xFF00001F
    if (w & 0x7E000000) == 0x36000000:       # tbz/tbnz
        return 0xFFF8001F
    if (w & 0x1F000000) == 0x10000000:       # adr/adrp
        return 0x9F00001F
    if (w & 0x3B000000) == 0x18000000:       # ldr literal
        return 0xFF00001F
    if prev is not None and (prev & 0x9F000000) == 0x90000000:
        # lo12 after adrp: add imm / ldr/str unsigned offset -> wildcard imm12
        if (w & 0x7F800000) == 0x11000000 or (w & 0x3B000000) == 0x39000000:
            return 0xFFC003FF
    return 0xFFFFFFFF

def main(src, dst, *names):
    srows = load_rows(src)
    by_name = {}
    for a, s, m, d in srows:
        by_name.setdefault(d, (int(a, 16), int(s, 16)))
    simg = open(os.path.join(src, 'main.bin'), 'rb').read()
    dimg = open(os.path.join(dst, 'main.bin'), 'rb').read()
    dn = text_size(dst) // 4
    dwords = struct.unpack_from(f'<{dn}I', dimg, 0)
    out = {r[3]: r for r in load_rows(dst)}
    for name in names:
        if name not in by_name:
            print(f'?? {name}: not in source symbols'); continue
        a, s = by_name[name]
        n = max(s, 4) // 4
        sw = struct.unpack_from(f'<{n}I', simg, a)
        masks = [mask_of(w, sw[i - 1] if i else None) for i, w in enumerate(sw)]
        want = [w & m for w, m in zip(sw, masks)]
        # anchor on the first fully fixed word for speed
        k = next((i for i, m in enumerate(masks) if m == 0xFFFFFFFF), 0)
        hits = []
        anchor = want[k]
        i = -1
        # scan via bytes.find on the anchor word
        ab = struct.pack('<I', sw[k]) if masks[k] == 0xFFFFFFFF else None
        pos = 0
        while True:
            if ab is not None:
                pos = dimg.find(ab, pos, dn * 4)
                if pos < 0: break
                if pos % 4: pos += 1; continue
                j = pos // 4 - k; pos += 4
            else:
                i += 1
                if i >= dn: break
                j = i
            if j < 0 or j + n > dn: continue
            if all((dwords[j + t] & masks[t]) == want[t] for t in range(n)):
                hits.append(j * 4)
                if len(hits) > 1: break
        if len(hits) == 1:
            print(f'ok {name}: {a:08X} -> {hits[0]:08X} ({n} words)')
            out[name] = [f'{hits[0]:08X}', f'{s:X}', 'ported', name]
        else:
            print(f'!! {name}: {len(hits)} matches')
    rows = sorted(out.values(), key=lambda r: int(r[0], 16))
    with open(os.path.join(dst, 'syms.tsv'), 'w') as f:
        for r in rows:
            f.write('\t'.join(r) + '\n')

if __name__ == '__main__':
    main(*sys.argv[1:])
