#!/usr/bin/env python3
"""Build Super Mario Odyssey cheat mods (pchtxt code patches) for Super Odyssey PC Recomp.

The recomp re-lifts every game function whose bytes a mod's exefs/*.pchtxt changes, so a
pchtxt cheat behaves as it would on a Switch. Each cheat becomes its own mod folder, so the
in-game Mods menu switches it on or off. Game versions: 1.0.0 and 1.4.1 (picked from the
build id in <work>/info.txt; build both by running once per --work dir; the pchtxt files
are named by build id, so both versions can sit in the same mod folder).

Usage:
    python3 tools/build_cheats.py --work work-141 [--out mods] [--install <recompdata>/mods]
                                  [--moonjump-button L] [--moonjump-speed 20.0] [--only NAME ...]

Needs: <work>/ from tools/nso_dump.py, plus llvm-mc, ld.lld and llvm-objcopy on PATH.

Patch format: (site, expected_original_word_or_None, asm). `site` is `{alias}` from the
version's addr table (or a 0x offset), optionally `+0xOFF`. In asm, `{alias}` becomes that
address. The asm is assembled and linked at the site, so b/bl to aliases and local labels
resolve. The builder refuses to emit a patch whose original word differs from `expected`,
so a wrong game version or a wrong address fails instead of patching garbage.
Never put data (literal pools) in a patch: the recompiler lifts patched bytes as code.

1.4.1's main is stripped. Its addresses came from tools/port_callgraph.py (names ported
from 1.0.0's symbols), reading code next to ported neighbours, and tools/pad_fingerprint.py
for the al::isPadHold* buttons. NOTES.md has the details.
"""
import argparse, os, re, struct, subprocess, sys, tempfile

VERSIONS = {
    '3CA12DFAAF9C82DA064D1698DF79CDA1': dict(
        name='1.0.0',
        addr={
            'PlayerHitPointData::damage': 0x538A94,
            'GameDataFunction::subCoin': 0x529C18,
            'GameDataFile::addCoin': 0x520FCC,
            'ShopStateInShop::exeBuy': 0x318A3C,
            'ShopInfo::isEnableBuyItem': 0x209488,
            'PlayerActorHakoniwa::movement': 0x41DD34,
            'HackCap::isNoPutOnHide': 0x3FCE00,
            'al::setVelocityY': 0x8E2C08,
            # code cave: al::isPadRepeatA(int), no callers or relocations in 1.0.0 (0xA0 bytes)
            'cave': 0x85DF90,
        },
        pad={'A': 0x85F1C8, 'B': 0x85F260, 'X': 0x85F2F8, 'Y': 0x85F390, 'ZL': 0x85F428,
             'ZR': 0x85F4C0, 'L': 0x85F558, 'R': 0x85F5F0, 'Plus': 0x85FE6C, 'Minus': 0x85FF04},
        patches={
            'health': [('{PlayerHitPointData::damage}', 0xB9400C08, 'ret')],
            'nodecrease': [('{GameDataFunction::subCoin}+0x4', 0x4B0103E1, 'mov w1, wzr')],
            # coins = min(9999, 9999) instead of min(coins + n, 9999)
            'maxcoins': [('{GameDataFile::addCoin}+0xC', 0x0B010129, 'mov w9, w10')],
            'shop': [
                # the price ShopStateInShop::exeBuy charges (gold or regional coins)
                ('{ShopStateInShop::exeBuy}+0x144', 0x1A800136, 'mov w22, wzr'),
                # ShopInfo::isEnableBuyItem: "price <= balance" -> "0 <= balance"
                ('{ShopInfo::isEnableBuyItem}+0xCC', 0x6B00029F, 'cmp wzr, w0'),
                ('{ShopInfo::isEnableBuyItem}+0x188', 0x6B00029F, 'cmp wzr, w0'),
            ],
            'moonjump_hook': ('{PlayerActorHakoniwa::movement}+0x38', 0x97FF7C25),
        },
    ),
    'B424BE150A8E7D78701CBE7A439D9EBF': dict(
        name='1.4.1',
        addr={
            'PlayerHitPointData::damage': 0x4E4A80,
            'GameDataFunction::subCoin': 0x4D4F40,
            'GameDataFile::addCoin': 0x4CC1C0,
            'ShopStateInShop::exeBuy': 0x2D7E40,
            'ShopInfo::isEnableBuyItem': 0x1E4E50,
            'PlayerActorHakoniwa::movement': 0x3C06B0,
            'HackCap::isNoPutOnHide': 0x3A25F0,
            'al::setVelocityY': 0x665480,
            # code cave: an E3Sequence helper (0xB4 bytes) whose only caller is
            # E3Sequence::update; the retail game runs HakoniwaSequence, never E3Sequence
            'cave': 0x4B1BF0,
        },
        pad={'A': 0x5D0BB0, 'B': 0x5D0C60, 'X': 0x5D0D10, 'Y': 0x5D0DC0, 'ZL': 0x5D0E70,
             'ZR': 0x5D0F20, 'L': 0x5D0FD0, 'R': 0x5D1080, 'Plus': 0x5D11E0, 'Minus': 0x5D1290},
        patches={
            'health': [('{PlayerHitPointData::damage}', 0xB9400C08, 'ret')],
            'nodecrease': [('{GameDataFunction::subCoin}+0x4', 0x4B0103E1, 'mov w1, wzr')],
            'maxcoins': [('{GameDataFile::addCoin}+0x4', 0x0B010108, 'mov w8, #9999')],
            'shop': [
                ('{ShopStateInShop::exeBuy}+0x140', 0x1A800116, 'mov w22, wzr'),
                # 1.4.1 merges both coin types into one compare
                ('{ShopInfo::isEnableBuyItem}+0x80', 0x6B00029F, 'cmp wzr, w0'),
            ],
            'moonjump_hook': ('{PlayerActorHakoniwa::movement}+0x38', 0x97FF87C2),
        },
    ),
}

PAD_BUTTONS = ['L', 'R', 'ZL', 'ZR', 'A', 'B', 'X', 'Y', 'Plus', 'Minus']

def f32_bits(x):
    return struct.unpack('<I', struct.pack('<f', x))[0]

def cheats(v, opt):
    p = v['patches']
    hook_site, hook_word = p['moonjump_hook']
    fb = f32_bits(opt.moonjump_speed)
    return [
        dict(name='Infinite Health',
             about='Damage never lowers your health. Pits, drowning and other instant deaths still kill.',
             patches=p['health']),
        dict(name='Coins Never Decrease',
             about='Spending coins and dying cost nothing (GameDataFunction::subCoin subtracts 0).',
             patches=p['nodecrease']),
        dict(name='Max Coins',
             about='Any coin change (picking one up, spending) sets your coins to 9999.',
             patches=p['maxcoins']),
        dict(name='Free Shopping',
             about='Every Crazy Cap item costs 0 gold or regional coins, and the shop lets you buy '
                   'it with any balance. The moon-count gate on post-game items stays.',
             patches=p['shop']),
        dict(name=f'Moon Jump (hold {opt.moonjump_button})',
             about=f'Hold {opt.moonjump_button} to rise (vertical speed {opt.moonjump_speed}). '
                   'Runs at the start of PlayerActorHakoniwa::movement every frame.',
             patches=[
                 # the first call in PlayerActorHakoniwa::movement (x19 = the player actor)
                 # goes to the cave, which runs the moon jump and then tail-calls the original
                 (hook_site, hook_word, 'bl {cave}'),
                 ('{cave}', None, f'''
                     stp x29, x30, [sp, #-0x20]!
                     mov x29, sp
                     str x0, [sp, #0x10]
                     mov w0, #-1
                     bl {{pad}}
                     tbz w0, #0, 1f
                     mov x0, x19
                     movz w8, #{fb & 0xFFFF}
                     movk w8, #{fb >> 16}, lsl #16
                     fmov s0, w8
                     bl {{al::setVelocityY}}
                 1:  ldr x0, [sp, #0x10]
                     ldp x29, x30, [sp], #0x20
                     b {{HackCap::isNoPutOnHide}}
                 '''),
             ]),
    ]

def addr_table(v, opt):
    return dict(v['addr'], pad=v['pad'][opt.moonjump_button])

def resolve(addrs, site):
    m = re.fullmatch(r'(?:\{([^}]+)\}|(0x[0-9A-Fa-f]+))(?:\+0x([0-9A-Fa-f]+))?', site)
    if not m:
        sys.exit(f'bad site: {site}')
    base = addrs[m.group(1)] if m.group(1) else int(m.group(2), 16)
    return base + int(m.group(3) or '0', 16)

def assemble(addrs, at, asm):
    defs = {}
    def sub(m):
        n = '__a_' + re.sub(r'\W', '_', m.group(1))
        defs[n] = addrs[m.group(1)]
        return n
    body = re.sub(r'\{([^{}]+)\}', sub, asm)
    src = '.text\n.global _start\n_start:\n' + '\n'.join(l.strip() for l in body.strip().splitlines()) + '\n'
    with tempfile.TemporaryDirectory() as td:
        s, o, e, b = (os.path.join(td, x) for x in ('p.s', 'p.o', 'p.elf', 'p.bin'))
        open(s, 'w').write(src)
        subprocess.run(['llvm-mc', '-triple=aarch64', '-filetype=obj', s, '-o', o], check=True)
        cmd = ['ld.lld', '--image-base=0', f'-Ttext=0x{at:x}', '-e', '_start', '--no-relax', o, '-o', e]
        cmd += [f'--defsym={k}=0x{v:x}' for k, v in defs.items()]
        subprocess.run(cmd, check=True)
        subprocess.run(['llvm-objcopy', '-O', 'binary', '--only-section=.text', e, b], check=True)
        return open(b, 'rb').read()

def build(opt):
    info = open(os.path.join(opt.work, 'info.txt')).read()
    bid = re.search(r'build_id (\w+)', info).group(1)[:32]
    if bid not in VERSIONS:
        sys.exit(f'unknown main build id {bid}: not 1.0.0 or 1.4.1')
    v = VERSIONS[bid]
    addrs = addr_table(v, opt)
    img = open(os.path.join(opt.work, 'main.bin'), 'rb').read()
    out = []
    for c in cheats(v, opt):
        if opt.only and not any(o.lower() in c['name'].lower() for o in opt.only):
            continue
        lines = []
        for site, expect, asm in c['patches']:
            at = resolve(addrs, site)
            orig = struct.unpack_from('<I', img, at)[0]
            if expect is not None and orig != expect:
                sys.exit(f"{c['name']}: {site} @ {at:08X} holds {orig:08X}, expected {expect:08X}")
            code = assemble(addrs, at, asm)
            lines.append(f'// {site}')
            for i in range(0, len(code), 4):
                lines.append(f'{at + i:08X} {code[i:i + 4].hex().upper()}')
        out.append((c, lines))
    return bid, v, out

def write(opt, bid, v, built):
    for root in filter(None, (opt.out, opt.install)):
        for c, lines in built:
            d = os.path.join(root, f"SMO Cheat - {c['name']}", 'exefs')
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, f'{bid}.pchtxt'), 'w', newline='\n') as f:
                f.write(f'@nsobid-{bid}\n')
                f.write(f"# {c['name']} - Super Mario Odyssey {v['name']}\n# {c['about']}\n")
                f.write('# Built by smo-recomp-cheats/tools/build_cheats.py\n\n')
                f.write('@flag offset_shift 0x100\n\n')
                f.write('@enabled\n' + '\n'.join(lines) + '\n@stop\n')
            print(f"wrote {d}/{bid}.pchtxt ({v['name']})")

if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--work', default='work-141')
    ap.add_argument('--out', default='mods')
    ap.add_argument('--install', help='also write into this mods folder (e.g. <recompdata>/mods)')
    ap.add_argument('--moonjump-button', default='L', choices=PAD_BUTTONS)
    ap.add_argument('--moonjump-speed', type=float, default=20.0)
    ap.add_argument('--only', nargs='*', help='substrings of cheat names to build')
    opt = ap.parse_args()
    write(opt, *build(opt))
