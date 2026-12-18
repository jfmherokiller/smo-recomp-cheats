#!/usr/bin/env python3
"""Port every function symbol it can from a symbolized NSO dump to a stripped one.

Usage:
    python3 tools/port_callgraph.py <src work dir> <dst work dir> [--rounds 8]

Both dirs come from tools/nso_dump.py (Super Mario Odyssey: 1.0.0 has symbols, 1.4.1 is
stripped). Writes <dst>/syms.tsv (mangled column = "ported:<how>") and prints counts.

Method (a small BinDiff):
 1. Function starts in dst = every bl target plus its dynsym functions; a function ends at
    the next start.
 2. Seeds: a src function whose whole body, with PC-relative/address immediates masked
    (see port_syms.mask_of), equals exactly one dst function of the same length.
 3. Propagation: for every matched pair whose bl-call lists have the same length, the i-th
    callee on each side is paired; for b (tail call) the same. A pairing is accepted when it
    is unambiguous (every vote agrees and the dst function isn't claimed by another src).
    Repeats until nothing new.
Accuracy: seeds are exact; propagated names are as good as the call order, and every
cheat patch still checks the instruction it replaces before writing, so a wrong name fails
loudly instead of patching the wrong place.
"""
import bisect, collections, hashlib, os, struct, sys
sys.path.insert(0, os.path.dirname(__file__))
from port_syms import mask_of, load_rows, text_size

def words_of(work):
    img = open(os.path.join(work, 'main.bin'), 'rb').read()
    n = text_size(work) // 4
    return img, struct.unpack_from(f'<{n}I', img, 0)

def branch_target(i, w):
    op = w >> 26
    if op not in (0x05, 0x25):
        return None, None
    imm = w & 0x3FFFFFF
    if imm & 0x2000000:
        imm -= 0x4000000
    return (i + imm) * 4, ('bl' if op == 0x25 else 'b')

def reloc_pairs(work):
    """(offset, target) of every R_AARCH64_RELATIVE relocation that points into the image."""
    img = open(os.path.join(work, 'main.bin'), 'rb').read()
    mod0 = struct.unpack_from('<I', img, 4)[0]
    dyn = mod0 + struct.unpack_from('<i', img, mod0 + 4)[0]
    tags = {}; p = dyn
    while True:
        t, v = struct.unpack_from('<qQ', img, p); p += 16
        if t == 0:
            break
        tags.setdefault(t, v)
    out = []
    for i in range(tags[7], tags[7] + tags[8], 24):
        off, info, add = struct.unpack_from('<QQq', img, i)
        if info & 0xFFFFFFFF == 1027:
            out.append((off, add))
    return out

def code_ptr_runs(work, text_end):
    """Lists of code-pointer targets stored at consecutive 8-byte slots (vtables etc.)."""
    pairs = sorted((o, t) for o, t in reloc_pairs(work) if t < text_end)
    runs, cur, last = [], [], None
    for o, t in pairs:
        if last is not None and o == last + 8:
            cur.append(t)
        else:
            if len(cur) >= 2:
                runs.append(cur)
            cur = [t]
        last = o
    if len(cur) >= 2:
        runs.append(cur)
    return runs

def reloc_targets(work):
    return {t for o, t in reloc_pairs(work)}

def calls(words, start, end):
    out = []
    for i in range(start // 4, end // 4):
        t, k = branch_target(i, words[i])
        if t is not None and not (start <= t < end):
            out.append((k, t))
    return out

def sig(words, start, end):
    h = hashlib.blake2b(digest_size=16)
    prev = None
    for i in range(start // 4, end // 4):
        w = words[i]
        h.update(struct.pack('<I', w & mask_of(w, prev)))
        prev = w
    return h.digest()

def main(src, dst, rounds=8):
    _, sw = words_of(src)
    _, dw = words_of(dst)
    srows = [(int(a, 16), int(s, 16), d) for a, s, m, d in load_rows(src)]
    sfun = {}
    for a, s, d in srows:
        if a not in sfun and s >= 4:
            sfun[a] = (a + s, d)
    sstarts = sorted(sfun)

    dstarts = set()
    for i, w in enumerate(dw):
        t, k = branch_target(i, w)
        if k == 'bl' and 0 <= t < len(dw) * 4:
            dstarts.add(t)
    for a, s, m, d in load_rows(dst):
        if m != 'ported' and not m.startswith('ported:'):
            dstarts.add(int(a, 16))
    # function pointers in .data relocations (vtables, nerve tables)
    for t in reloc_targets(dst):
        if t < len(dw) * 4 and t % 4 == 0:
            dstarts.add(t)
    dstarts = sorted(dstarts)
    dend = {a: (dstarts[i + 1] if i + 1 < len(dstarts) else len(dw) * 4) for i, a in enumerate(dstarts)}
    print(f'src functions {len(sfun)}, dst function starts {len(dstarts)}')

    # seeds: src body (masked) equals the start of exactly one dst function, and the src
    # body itself is unique in src
    K = 4
    def mw(words, i, n):
        out = []; prev = words[i - 1] if i else None
        for j in range(i, i + n):
            w = words[j]; out.append(w & mask_of(w, prev)); prev = w
        return tuple(out)
    # long functions keyed by their first 12 masked words; short ones by their whole body
    # (dst end = next start, which for short functions is usually exact)
    L = 12
    didx = collections.defaultdict(list)
    for a in dstarts:
        n = (dend[a] - a) // 4
        if n >= L:
            didx[mw(dw, a // 4, L)].append(a)
        if 4 <= n < L + 4:
            didx[('short',) + mw(dw, a // 4, n)].append(a)
    sbody = collections.Counter()
    sbodies = {}
    for a in sstarts:
        e, d = sfun[a]
        if 0x10 <= e - a <= 0x4000:
            b = mw(sw, a // 4, (e - a) // 4); sbodies[a] = b; sbody[b] += 1
    match = {}   # src -> (dst, how)
    rev = {}
    for a, b in sbodies.items():
        if sbody[b] != 1:
            continue
        n = len(b)
        if n >= L:
            cands = didx.get(b[:L], ())
            if len(cands) > 64:
                continue
            hits = [d for d in cands if dend[d] - d >= n * 4 and mw(dw, d // 4, n) == b]
        else:
            hits = list(didx.get(('short',) + b, ()))
        if len(hits) == 1 and hits[0] not in rev:
            match[a] = (hits[0], 'exact'); rev[hits[0]] = a
    print(f'seeds (exact bodies): {len(match)}')

    sruns = code_ptr_runs(src, len(sw) * 4)
    druns = code_ptr_runs(dst, len(dw) * 4)
    dloc = collections.defaultdict(list)
    for j, run in enumerate(druns):
        for k, t in enumerate(run):
            dloc[t].append((j, k))
    # propagation
    for r in range(rounds):
        votes = collections.defaultdict(collections.Counter)
        for s, (d, how) in list(match.items()):
            cs = calls(sw, s, sfun[s][0])
            cd = calls(dw, d, dend.get(d, d + (sfun[s][0] - s)))
            if len(cs) != len(cd) or not cs:
                continue
            if [k for k, _ in cs] != [k for k, _ in cd]:
                continue
            for (k, ts), (_, td) in zip(cs, cd):
                if ts in sfun:
                    votes[ts][td] += 1
        # vtables / function tables: runs of consecutive code pointers in .data. A src run and
        # a dst run are aligned when two or more matched entries agree on the same shift.
        for si, run in enumerate(sruns):
            shifts = collections.Counter()
            for k, t in enumerate(run):
                if t in match:
                    for dj, dk in dloc.get(match[t][0], ()):
                        shifts[(dj, dk - k)] += 1
            if not shifts:
                continue
            (dj, sh), cnt = shifts.most_common(1)[0]
            if cnt < 2 and len(run) > 1:
                continue
            drun = druns[dj]
            for k, t in enumerate(run):
                if 0 <= k + sh < len(drun) and t in sfun:
                    votes[t][drun[k + sh]] += 1
        # layout: functions of one source file keep their order. Between two consecutive
        # matched pairs, if the gaps hold the same number of functions on both sides,
        # pair them in order.
        pairs = sorted((a, d) for a, (d, h) in match.items())
        for (s1, d1), (s2, d2) in zip(pairs, pairs[1:]):
            if d2 <= d1:
                continue
            i1 = bisect.bisect_right(sstarts, s1); i2 = bisect.bisect_left(sstarts, s2)
            j1 = bisect.bisect_right(dstarts, d1); j2 = bisect.bisect_left(dstarts, d2)
            gs, gd = sstarts[i1:i2], dstarts[j1:j2]
            if 0 < len(gs) == len(gd) <= 8:
                for a, d in zip(gs, gd):
                    votes[a][d] += 1
        new = 0
        for ts, c in votes.items():
            if ts in match:
                continue
            if len(c) != 1:
                continue
            td = next(iter(c))
            if td in rev or td not in dend:
                continue
            match[ts] = (td, f'call-r{r}'); rev[td] = ts; new += 1
        print(f'round {r}: +{new} (total {len(match)})')
        if not new:
            break

    with open(os.path.join(dst, 'syms.tsv'), 'w') as f:
        for s, (d, how) in sorted(match.items(), key=lambda x: x[1][0]):
            f.write(f'{d:08X}\t{dend[d] - d:X}\tported:{how}:{s:08X}\t{sfun[s][1]}\n')
    print(f'wrote {len(match)} names to {dst}/syms.tsv')

if __name__ == '__main__':
    a = sys.argv[1:]
    r = 8
    if '--rounds' in a:
        i = a.index('--rounds'); r = int(a[i + 1]); del a[i:i + 2]
    main(a[0], a[1], r)