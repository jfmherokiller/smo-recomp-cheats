# SMO cheats for Super Odyssey PC Recomp

Super Odyssey PC Recomp 1.4.11 applies IPS/pchtxt patches from `mods/<Mod>/exefs/` (its README
says code mods are unsupported; the binary's own Mods help text says otherwise and the log
confirms it). Patched functions are re-lifted to C and recompiled at the next start (~35 s).
Each cheat here is its own mod folder → toggle in the game's Mods menu (F1 / F8).

Atmosphere `.txt` cheats do **not** work: the public 1.0.0 ones are fixed heap addresses, and
code writes at runtime would land in guest .text that nothing executes (code is lifted C).

## Layout
- `tools/nso_dump.py`        exefs/main → flat image + FUNC symbols (`uv run --with lz4`)
- `tools/a64dis.py`          disassemble by name/offset (`uv run --with capstone`)
- `tools/xrefs.py`           direct bl/b callers
- `tools/port_callgraph.py`  port names 1.0.0 → stripped 1.4.1 (exact masked bodies, call order,
                             vtable runs, same-file layout gaps); ~15k of 66k functions
- `tools/pad_fingerprint.py` map al::isPadHold* buttons by (controller field, bit)
- `tools/build_cheats.py`    per-version address tables + cheats → `mods/` (`--install DIR`)
- `work-100/`, `work-141/`   dumps of 1.0.0 / 1.4.1 main

Rebuild: `python3 tools/build_cheats.py --work work-100; python3 tools/build_cheats.py --work work-141`
(both pchtxt files sit in each mod; the recomp picks by build id and logs the other as "left out").

## Main build ids
- 1.0.0 `3CA12DFAAF9C82DA064D1698DF79CDA1` (symbols)
- 1.4.1 `B424BE150A8E7D78701CBE7A439D9EBF` (stripped; 16-byte function alignment, udf padding)

## 1.4.1 addresses and how they were found
| what | addr | evidence |
|---|---|---|
| PlayerHitPointData::damage | 4E4A80 | after ported recover() (4E4A20); body = hp-1 clamp, kill() follows at 4E4AC0 |
| GameDataFunction::subCoin | 4D4F40 | ported; tail-calls addCoin |
| GameDataFile::addCoin | 4CC1C0 | subCoin's tail target; min(coins+n, 9999) |
| ShopStateInShop::exeBuy | 2D7E40 | subCoin caller next to ported startCameraInShop; price = csel w22 at +0x140 |
| ShopInfo::isEnableBuyItem | 1E4E50 | calls isGameClear/getTotalPayShineNum/getCoinCollectNum; getPrice = 1E5160 |
| PlayerActorHakoniwa::movement | 3C06B0 | ported; +0x38 = bl HackCap::isNoPutOnHide (3A25F0), x19 = player |
| al::setVelocityY | 665480 | exact body match |
| al::isPadHoldL etc. | 5D0FD0… | pad_fingerprint: [ctrl+0x114] bit 13 = L, 14 = R, 2 = ZL, 5 = ZR |
| code cave | 4B1BF0 | E3Sequence helper (0xB4), only caller E3Sequence::update; retail uses HakoniwaSequence |

1.0.0 cave = al::isPadRepeatA (no callers, no relocs).

## Rules learned
- No literal pools in patches: patched bytes are lifted as code. Load floats with movz/movk + fmov.
- Every patch checks the original word before writing, so a bad address fails at build time.
- ld.lld needs `--image-base=0` to link at sites below 0x200000.
- A launch with no input only proves "applied", "gamebuild done" and frames with no FATAL;
  the intro can't be skipped, so the effects need a hands-on check.
- Status: the 1.4.1 patches apply and the game runs with all of them on; in-game effects
  not yet confirmed.
