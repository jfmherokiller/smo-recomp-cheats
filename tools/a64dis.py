#!/usr/bin/env python3
"""Disassemble functions from the flat main image made by nso_dump.py, by symbol or offset.

Usage:
    python3 tools/a64dis.py <work dir> <pattern-or-0xOFFSET> [more ...]

A pattern is a substring of the demangled name (first exact-ish match per pattern wins:
every symbol whose demangled name contains it is printed, up to 6). Calls (bl/b) are
annotated with the callee's symbol name. Run with: uv run --with capstone tools/a64dis.py ...
"""
import bisect, re, sys, os

def load(work):
    rows = [l.rstrip('\n').split('\t') for l in open(os.path.join(work, 'syms.tsv'))]
    rows = [(int(a, 16), int(s, 16), m, d) for a, s, m, d in rows]
    return rows, open(os.path.join(work, 'main.bin'), 'rb').read()

def name_at(rows, starts, addr):
    i = bisect.bisect_right(starts, addr) - 1
    if i >= 0:
        a, s, m, d = rows[i]
        if addr < a + max(s, 4):
            return d if addr == a else f'{d}+0x{addr - a:X}'
    return None

def dis(rows, starts, img, addr, size):
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for ins in md.disasm(img[addr:addr + size], addr):
        word = int.from_bytes(ins.bytes, 'little')
        txt = f'{ins.mnemonic} {ins.op_str}'
        if ins.mnemonic in ('bl', 'b'):
            m = re.match(r'#0x([0-9a-f]+)', ins.op_str)
            n = m and name_at(rows, starts, int(m.group(1), 16))
            if n:
                txt += f'    ; {n}'
        print(f'  {ins.address:08X}  {word:08X}  {txt}')

def main(work, *pats):
    rows, img = load(work)
    starts = [r[0] for r in rows]
    for p in pats:
        if p.startswith('0x'):
            a = int(p, 16); i = bisect.bisect_right(starts, a) - 1
            hits = [rows[i]]
        else:
            hits = [r for r in rows if p in r[3]][:6]
        seen = set()
        for a, s, m, d in hits:
            if a in seen: continue
            seen.add(a)
            print(f'== {a:08X} size {s:X}  {d}')
            dis(rows, starts, img, a, s or 0x40)

if __name__ == '__main__':
    main(*sys.argv[1:])