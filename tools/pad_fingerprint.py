#!/usr/bin/env python3
"""Fingerprint al::isPad* button functions by the controller field and bit they test.

Usage:
    uv run --with capstone tools/pad_fingerprint.py <work dir> <start hex> <end hex>   (stripped)
    uv run --with capstone tools/pad_fingerprint.py <work dir> --named

Each al::isPadHold/Trigger/Release/RepeatX(int) loads one controller field and tests one bit
just before returning. The pair (field offset, bit) identifies the button and the kind
(hold/trigger/...), so it maps names from 1.0.0 (which has symbols) to 1.4.1 (stripped)
even when the code differs (1.0.0: ldrb+ubfx, 1.4.1: ldr w + and/ubfx).
"""
import os, re, struct, sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

def fp(img, a, size):
    ins = list(md.disasm(img[a:a + size], a))
    load = None
    for i in ins:
        m = re.match(r'(ldrb|ldr) w8, \[x0, #(0x[0-9a-f]+)\]', f'{i.mnemonic} {i.op_str}')
        if m:
            load = (m.group(1), int(m.group(2), 16))
        if load and i.op_str.startswith('w0, w8'):
            if i.mnemonic == 'and':  # and w0, w8, #mask
                mask = int(i.op_str.split('#')[-1], 16)
                bit = mask.bit_length() - 1
            elif i.mnemonic == 'ubfx':
                bit = int(i.op_str.split('#')[1].rstrip(', '), 0)
            elif i.mnemonic == 'lsr':
                bit = int(i.op_str.split('#')[-1], 0)
            else:
                continue
            base = load[1] + (bit // 8 if load[0] == 'ldrb' else 0)
            b = bit % 8 if load[0] == 'ldrb' else bit
            # normalise to (32-bit field offset, bit in that field)
            if load[0] == 'ldrb':
                fo = load[1] & ~3; b = (load[1] - fo) * 8 + bit
            else:
                fo = load[1]; b = bit
            return fo, b
        if i.mnemonic == 'ret':
            break
    return None

def main(work, *args):
    img = open(os.path.join(work, 'main.bin'), 'rb').read()
    if args and args[0] == '--named':
        for l in open(os.path.join(work, 'syms.tsv')):
            a, s, m, d = l.rstrip('\n').split('\t')
            if re.match(r'al::isPad(Hold|Trigger|Release|Repeat)\w*\(int\)$', d):
                print(f'{a}\t{fp(img, int(a, 16), int(s, 16))}\t{d}')
        return
    # function starts in the range: the pad helpers all open with "str x19, [sp, #-0x20]!"
    a, e = int(args[0], 16), int(args[1], 16)
    for p in range(a, e, 4):
        if struct.unpack_from('<I', img, p)[0] == 0xF81E0FF3:
            print(f'{p:08X}\t{fp(img, p, 0x100)}')

if __name__ == '__main__':
    main(*sys.argv[1:])