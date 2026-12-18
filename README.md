# SMO Recomp Cheats

Cheat mods for **Super Mario Odyssey** on [Super Odyssey PC Recomp](https://github.com/Simon3Sarkis/super-odyssey-pc-recomp),
as pchtxt code patches, for game **1.0.0** and **1.4.1**. Also: the tools used to make them,
and symbol documentation for both versions.

No game code or assets are included. You need your own copy of the game.

## Cheats

| Mod | Effect |
|---|---|
| Infinite Health | Damage never lowers health. Pits, drowning and other instant deaths still kill. |
| Coins Never Decrease | Buying and dying cost no coins. |
| Max Coins | Any coin change sets coins to 9999. |
| Free Shopping | Crazy Cap items cost 0 gold / regional coins and can be bought with any balance. Moon-count gates on post-game items stay. |
| Moon Jump (hold L) | Hold L to rise. |

### Install

Copy the folders from `mods/` into the recomp's `mods/` folder (next to `settings.ini`), so you get
`mods/SMO Cheat - Infinite Health/exefs/<BUILDID>.pchtxt`. Each folder carries a pchtxt for 1.0.0 and
one for 1.4.1; the recomp uses the one matching your game and logs the other as "for another version
of the game - left out". Switch cheats on and off in the in-game Mods menu (F1 / F8). The game code
is rebuilt at the next start (about half a minute).

A working install logs, in `SuperOdysseyRecomp.log`:

```
[code mods] SMO Cheat - Infinite Health: B424BE150A8E7D78701CBE7A439D9EBF.pchtxt applied - 4 bytes in 1 places
[gamebuild] done in 34s
```

Online multiplayer (SMOO-Plus) disables IPS/pchtxt patches while it is on.

Atmosphere `.txt` cheats do not work on the recomp: the game code is recompiled, and the heap is
not where it is on a Switch. Code patches like these are the way to go.

### Other moon-jump buttons or speed

```
python3 tools/build_cheats.py --work work-141 --moonjump-button ZR --moonjump-speed 30
```

Buttons: L, R, ZL, ZR, A, B, X, Y, Plus, Minus.

## Tools

Python 3; `uv` for the dependencies; `llvm-mc`, `ld.lld`, `llvm-objcopy` for building patches.

| Tool | Does |
|---|---|
| `tools/nso_dump.py` | `exefs/main` → flat image + function symbols (`uv run --with lz4 tools/nso_dump.py <exefs/main> work-141`) |
| `tools/a64dis.py` | disassemble by symbol name or offset (`uv run --with capstone`) |
| `tools/xrefs.py` | direct `bl`/`b` callers of a function |
| `tools/port_callgraph.py` | carry 1.0.0 symbol names over to the stripped 1.4.1 (masked exact bodies, call order, vtables, file layout) |
| `tools/port_syms.py` | masked-signature search for single functions |
| `tools/pad_fingerprint.py` | identify `al::isPadHold*` button functions by the controller bit they test |
| `tools/build_cheats.py` | per-version address tables + cheat assembly → pchtxt mods |

Every patch states the original instruction it replaces; the builder refuses to write a patch
when the game bytes differ, so a wrong version or address fails at build time.

## Docs

- `docs/smo-1.0.0-symbols.tsv`: every dynamic symbol of 1.0.0 `main` (functions, objects, imports), offsets from the module base.
- `docs/smo-1.4.1-ported-functions.tsv`: 1.4.1 addresses for ~15k functions, with the 1.0.0 address and how each was matched (`exact` = same code; others inferred), plus hand-verified entries.
- `NOTES.md`: how the recomp handles code mods, the 1.4.1 addresses used, and pitfalls.

Main build IDs: 1.0.0 `3CA12DFAAF9C82DA064D1698DF79CDA1`, 1.4.1 `B424BE150A8E7D78701CBE7A439D9EBF`.
