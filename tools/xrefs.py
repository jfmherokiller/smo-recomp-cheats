#!/usr/bin/env python3
"""List direct callers (bl / b) of functions in the flat main image made by nso_dump.py.

Usage:
    python3 tools/xrefs.py <work dir> <pattern-or-0xOFFSET> [more ...]

Each pattern is a demangled-name substring (every matching symbol is searched) or a hex
offset. Prints call site, kind and the containing function. Indirect calls (blr, vtables)
are not found.
"""
import bisect, os, struct, sys

def main(work, *pats):
    rows = [l.rstrip('\n').split('\t') for l in open(os.path.join(work, 'syms.tsv'))]
    rows = [(int(a, 16), int(s, 16), d) for a, s, m, d in rows]
    starts = [r[0] for r in rows]
    img = open(os.path.join(work, 'main.bin'), 'rb').read()
    text_end = int([l for l in open(os.path.join(work, 'info.txt')) if l.startswith('text')][0].split()[-1], 16)
    words = struct.unpack_from(f'<{text_end // 4}I', img, 0)
    targets = {}
    for p in pats:
        if p.startswith('0x'):
            targets[int(p, 16)] = p
        else:
            for a, s, d in rows:
                if p in d:
                    targets[a] = d
    hits = {t: [] for t in targets}
    for i, w in enumerate(words):
        op = w >> 26
        if op in (0x25, 0x05):  # bl / b
            imm = w & 0x3FFFFFF
            if imm & 0x2000000:
                imm -= 0x4000000
            t = i * 4 + imm * 4
            if t in hits:
                hits[t].append((i * 4, 'bl' if op == 0x25 else 'b'))
    for t, name in targets.items():
        print(f'== {t:08X} {name}: {len(hits[t])} direct refs')
        for site, k in hits[t]:
            j = bisect.bisect_right(starts, site) - 1
            print(f'  {site:08X} {k:2}  in {rows[j][2]}+0x{site - rows[j][0]:X}')

if __name__ == '__main__':
    main(*sys.argv[1:])
